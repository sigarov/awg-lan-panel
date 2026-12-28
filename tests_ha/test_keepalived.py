from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from ha import notify
from ha.command import CommandResult
from ha.keepalived import (
    HEALTH_TRACK_FILE,
    HOLD_TRACK_FILE,
    INHIBIT_TRACK_FILE,
    ROLE_EVENTS_FILE,
    KeepalivedError,
    KeepalivedInstaller,
    RoleEvent,
    TrackFiles,
    TrackValues,
    append_role_event,
    compute_track_values,
    read_role_events,
    render_keepalived_config,
)
from ha.model import HEALTH_WEIGHT, MAX_VRRP_PRIORITY
from ha.state import AdministrativeState, HealthState, VrrpRole, evaluate_priority
from ha_fixtures import (  # noqa: F401  (pytest-Fixtures)
    make_cluster,
    make_cluster_obj,
    make_node,
    make_node_obj,
    make_probe_result,
    make_probe_round,
)


class FakeCommands:
    def __init__(self, *, test_rc: int = 0, reload_rc: int = 0) -> None:
        self.test_rc = test_rc
        self.reload_rc = reload_rc
        self.calls: list[list[str]] = []
        self.seen_candidate: str | None = None

    def __call__(self, args):
        call = list(args)
        self.calls.append(call)
        if call[:2] == ["keepalived", "--config-test"]:
            if self.test_rc == 0:
                candidate = Path(call[2].split("=", 1)[1])
                self.seen_candidate = candidate.read_text(encoding="utf-8")
            return CommandResult(self.test_rc, "", "" if self.test_rc == 0 else "config fehlerhaft")
        return CommandResult(self.reload_rc, "", "" if self.reload_rc == 0 else "reload fehlerhaft")


def test_render_contains_policy_weights_and_paths(make_node_obj, make_cluster_obj, tmp_path):
    runtime = tmp_path / "run"
    text = render_keepalived_config(
        make_cluster_obj,
        make_node_obj,
        runtime_dir=runtime,
        python="/usr/bin/python3",
        package_root="/opt/awg-lan-panel-ha",
    )
    assert "vrrp_instance AWG_HA {" in text
    assert "    state BACKUP\n" in text
    assert "    interface enp1s0\n" in text
    assert "    virtual_router_id 51\n" in text
    assert "    priority 150\n" in text
    assert "    advert_int 1\n" in text
    assert "    version 2\n" in text
    assert "192.168.10.200/24 dev enp1s0" in text
    # Global heisst der Block seit Keepalived 2.2 "track_file"; das alte
    # "vrrp_track_file" ist in 2.3.4 nur noch als Deprecation-Alias vorhanden.
    assert "\ntrack_file awg_ha_health {" in text
    assert "\ntrack_file awg_ha_hold {" in text
    assert "\ntrack_file awg_ha_inhibit {" in text
    assert "vrrp_track_file" not in text
    assert "    weight -60\n" in text
    assert "    weight 104\n" in text
    assert "    weight -254\n" in text
    assert "        awg_ha_health\n        awg_ha_hold\n        awg_ha_inhibit\n" in text
    for name in (HEALTH_TRACK_FILE, HOLD_TRACK_FILE, INHIBIT_TRACK_FILE):
        assert name in text
    assert "PYTHONPATH=" in text and "awg-lan-panel-ha" in text
    assert "/usr/bin/python3 -m ha.notify" in text
    assert "--instance AWG_HA" in text
    assert "notify \"" in text
    # Zeilenenden und Balance sind sauber
    assert text.count("{") == text.count("}")
    assert all(line == line.rstrip() for line in text.splitlines())


def test_render_weight_matches_base_priority(make_node, make_cluster_obj, tmp_path):
    low = make_node(base_priority=61)
    text = render_keepalived_config(
        make_cluster_obj, low, runtime_dir=tmp_path, python="/usr/bin/python3",
        package_root="/opt/x",
    )
    assert "    priority 61\n" in text
    assert "    weight 193\n" in text


def test_render_rejects_unsafe_values(make_node_obj, make_cluster_obj, tmp_path):
    with pytest.raises(ValueError):
        render_keepalived_config(
            make_cluster_obj, make_node_obj, runtime_dir=tmp_path / "mit leerzeichen",
            python="/usr/bin/python3", package_root="/opt/x",
        )
    with pytest.raises(ValueError):
        render_keepalived_config(
            make_cluster_obj, make_node_obj, runtime_dir=str(tmp_path) + "\n",
            python="/usr/bin/python3", package_root="/opt/x",
        )
    with pytest.raises(ValueError):
        render_keepalived_config(
            make_cluster_obj, make_node_obj, runtime_dir=tmp_path,
            python="/usr/bin/python3", package_root="/opt/x", instance="schlecht name",
        )
    with pytest.raises(ValueError):
        render_keepalived_config("kein cluster", make_node_obj, runtime_dir=tmp_path,
                                 python="/usr/bin/python3", package_root="/opt/x")


def _admin_enabled() -> AdministrativeState:
    admin = AdministrativeState()
    admin.enable()
    return admin


def test_track_values_follow_state_policy(make_node_obj, make_cluster_obj, make_cluster):
    empty = AdministrativeState()
    disabled = compute_track_values(
        node=make_node_obj, cluster=make_cluster_obj, admin=empty,
        health=HealthState.UNKNOWN, observed_role=VrrpRole.UNKNOWN, now=100.0,
    )
    assert disabled == TrackValues(health=1, hold=0, inhibit=1)

    admin = _admin_enabled()
    unknown = compute_track_values(
        node=make_node_obj, cluster=make_cluster_obj, admin=admin,
        health=HealthState.UNKNOWN, observed_role=VrrpRole.BACKUP, now=100.0,
    )
    assert unknown == TrackValues(health=1, hold=0, inhibit=0)

    no_return = make_cluster(auto_return=False)
    held = compute_track_values(
        node=make_node_obj, cluster=no_return, admin=admin,
        health=HealthState.HEALTHY, observed_role=VrrpRole.MASTER, now=100.0,
    )
    assert held == TrackValues(health=0, hold=1, inhibit=0)
    # gesunder Backup bekommt keinen Bonus
    assert compute_track_values(
        node=make_node_obj, cluster=no_return, admin=admin,
        health=HealthState.HEALTHY, observed_role=VrrpRole.BACKUP, now=100.0,
    ) == TrackValues(health=0, hold=0, inhibit=0)
    # kranker Master verliert Haltebonus und Gesundheitsgewicht
    assert compute_track_values(
        node=make_node_obj, cluster=no_return, admin=admin,
        health=HealthState.UNHEALTHY, observed_role=VrrpRole.MASTER, now=100.0,
    ) == TrackValues(health=1, hold=0, inhibit=0)
    # auto_return an: kein Haltebonus
    assert compute_track_values(
        node=make_node_obj, cluster=make_cluster_obj, admin=admin,
        health=HealthState.HEALTHY, observed_role=VrrpRole.MASTER, now=100.0,
    ) == TrackValues(health=0, hold=0, inhibit=0)
    # Wartung sperrt
    admin_maint = _admin_enabled()
    admin_maint.set_maintenance(True, now=100.0)
    assert compute_track_values(
        node=make_node_obj, cluster=make_cluster_obj, admin=admin_maint,
        health=HealthState.HEALTHY, observed_role=VrrpRole.BACKUP, now=101.0,
    ).inhibit == 1
    # Rolle FAULT/UNKNOWN: keine effektive Priorität, aber keine Sperre
    assert compute_track_values(
        node=make_node_obj, cluster=make_cluster_obj, admin=admin,
        health=HealthState.HEALTHY, observed_role=VrrpRole.FAULT, now=100.0,
    ) == TrackValues(health=0, hold=0, inhibit=0)


@pytest.mark.parametrize("base", [61, 100, 150])
@pytest.mark.parametrize("auto_return", [True, False])
@pytest.mark.parametrize("health", list(HealthState))
@pytest.mark.parametrize("role", [VrrpRole.MASTER, VrrpRole.BACKUP, VrrpRole.FAULT, VrrpRole.UNKNOWN])
def test_track_weights_reproduce_evaluate_priority(
    make_node, make_cluster, base, auto_return, health, role
):
    node = make_node(base_priority=base)
    cluster = make_cluster(auto_return=auto_return)
    admin = _admin_enabled()
    now = 500.0
    decision = evaluate_priority(
        base_priority=base, health=health, observed_role=role,
        auto_return=auto_return, admin=admin, now=now,
    )
    values = compute_track_values(
        node=node, cluster=cluster, admin=admin, health=health,
        observed_role=role, now=now,
    )
    health_weight = values.health * HEALTH_WEIGHT
    hold_weight = values.hold * (MAX_VRRP_PRIORITY - base)
    inhibit_weight = values.inhibit * -254
    # Keepalived bewertet jeden track_file einzeln: < -253 heißt FAULT.
    assert health_weight in (0, -60)
    assert 0 <= hold_weight <= 253
    assert inhibit_weight in (0, -254)
    assert values.inhibit == (0 if decision.running else 1)
    if values.inhibit:
        assert decision.effective_priority is None
        assert inhibit_weight < -253
    elif decision.effective_priority is not None:
        assert base + health_weight + hold_weight == decision.effective_priority
    else:
        assert values.hold == 0


def test_track_values_yield_expires(make_node_obj, make_cluster_obj):
    admin = _admin_enabled()
    admin.begin_manual_switch(
        now=1_000.0, role=VrrpRole.MASTER, health=HealthState.HEALTHY,
        switch_hold_seconds=15.0,
    )
    yielding = compute_track_values(
        node=make_node_obj, cluster=make_cluster_obj, admin=admin,
        health=HealthState.HEALTHY, observed_role=VrrpRole.MASTER, now=1_005.0,
    )
    assert yielding == TrackValues(health=0, hold=0, inhibit=1)
    admin.expire(1_015.0)
    after = compute_track_values(
        node=make_node_obj, cluster=make_cluster_obj, admin=admin,
        health=HealthState.HEALTHY, observed_role=VrrpRole.MASTER, now=1_015.0,
    )
    assert after == TrackValues(health=0, hold=0, inhibit=0)


def test_track_files_write_only_when_values_change(tmp_path):
    runtime = tmp_path / "run"
    tracks = TrackFiles(runtime)
    assert tracks.write(TrackValues(health=1, hold=0, inhibit=1)) is True
    assert (runtime / HEALTH_TRACK_FILE).read_text(encoding="ascii") == "1\n"
    assert (runtime / HOLD_TRACK_FILE).read_text(encoding="ascii") == "0\n"
    assert (runtime / INHIBIT_TRACK_FILE).read_text(encoding="ascii") == "1\n"
    assert tracks.write(TrackValues(health=1, hold=0, inhibit=1)) is False
    assert tracks.write(TrackValues(health=0, hold=1, inhibit=0)) is True
    assert (runtime / HOLD_TRACK_FILE).read_text(encoding="ascii") == "1\n"
    # neue Instanz liest vorhandene Werte und schreibt Unverändertes nicht neu
    resumed = TrackFiles(runtime)
    before = (runtime / HEALTH_TRACK_FILE).stat().st_mtime_ns
    assert resumed.write(TrackValues(health=0, hold=1, inhibit=0)) is False
    assert (runtime / HEALTH_TRACK_FILE).stat().st_mtime_ns == before
    assert resumed.write(TrackValues(health=1, hold=1, inhibit=0)) is True
    assert (runtime / HEALTH_TRACK_FILE).read_text(encoding="ascii") == "1\n"


def test_track_values_rejects_non_binary():
    with pytest.raises(ValueError):
        TrackValues(health=2, hold=0, inhibit=0)
    with pytest.raises(ValueError):
        TrackValues(health=True, hold=0, inhibit=0)


def test_role_events_append_and_read_with_offset(tmp_path):
    runtime = tmp_path / "run"
    assert read_role_events(runtime, 0) == ([], 0)
    append_role_event(runtime, RoleEvent(at=1.0, role=VrrpRole.BACKUP, priority=100))
    append_role_event(runtime, RoleEvent(at=2.0, role=VrrpRole.MASTER, priority=150))
    events, offset = read_role_events(runtime, 0)
    assert [event.role for event in events] == [VrrpRole.BACKUP, VrrpRole.MASTER]
    assert [event.at for event in events] == [1.0, 2.0]
    assert events[1].priority == 150
    assert events[0].instance == "AWG_HA"
    assert offset == (runtime / ROLE_EVENTS_FILE).stat().st_size
    assert read_role_events(runtime, offset) == ([], offset)
    append_role_event(runtime, RoleEvent(at=3.0, role=VrrpRole.FAULT))
    events, second = read_role_events(runtime, offset)
    assert [event.role for event in events] == [VrrpRole.FAULT]
    assert second > offset
    # Offset zu groß (Datei nach Neustart neu) → wieder von vorn
    events, reset = read_role_events(runtime, second + 100)
    assert len(events) == 3 and reset == second


def test_role_events_wait_for_complete_lines_and_skip_garbage(tmp_path):
    runtime = tmp_path / "run"
    runtime.mkdir()
    path = runtime / ROLE_EVENTS_FILE
    path.write_text(
        "kaputt\n"
        '{"at": 1, "role": "MASTER"}\n'
        '{"at": -4, "role": "BACKUP"}\n'
        '{"at": 2, "role": "BACKUP", "instance": "AWG_HA", "priority": 99}\n',
        encoding="utf-8",
    )
    events, offset = read_role_events(runtime, 0)
    assert [event.role for event in events] == [VrrpRole.MASTER, VrrpRole.BACKUP]
    assert offset == path.stat().st_size
    with path.open("ab") as handle:
        handle.write(b'{"at": 3, "role": "FAULT"')
    events, same = read_role_events(runtime, offset)
    assert events == [] and same == offset
    with path.open("ab") as handle:
        handle.write(b"}\n")
    events, advanced = read_role_events(runtime, offset)
    assert [event.role for event in events] == [VrrpRole.FAULT]
    assert advanced == path.stat().st_size
    with pytest.raises(ValueError):
        read_role_events(runtime, -1)


def test_role_events_discard_overlong_line_and_continue(tmp_path):
    runtime = tmp_path / "run"
    runtime.mkdir()
    path = runtime / ROLE_EVENTS_FILE
    event_line = json.dumps(
        RoleEvent(at=2.0, role=VrrpRole.MASTER, priority=150).to_dict(),
        separators=(",", ":"),
    ).encode("utf-8") + b"\n"

    # Zeile wächst schrittweise über das 1-MiB-Limit hinaus, ohne Newline.
    path.write_bytes(b"x" * 1_100_000)
    events, offset = read_role_events(runtime, 0)
    assert events == []
    assert offset == path.stat().st_size
    with path.open("ab") as handle:
        handle.write(b"\n" + event_line)
    events, offset = read_role_events(runtime, offset)
    assert [event.role for event in events] == [VrrpRole.MASTER]
    assert offset == path.stat().st_size

    # Überlange Zeile und gültige Zeile in einem Aufruf: Rest wird verworfen.
    path.write_bytes(b"x" * (1_048_576 + 10) + b"\n" + event_line)
    events, offset = read_role_events(runtime, 0)
    assert [event.role for event in events] == [VrrpRole.MASTER]
    assert offset == path.stat().st_size


def test_role_events_rotate_when_over_limit(tmp_path, monkeypatch):
    monkeypatch.setattr("ha.keepalived.MAX_ROLE_EVENTS_BYTES", 300)
    for index in range(1, 8):
        append_role_event(tmp_path, RoleEvent(at=float(index), role=VrrpRole.BACKUP))
    rotated = tmp_path / (ROLE_EVENTS_FILE + ".1")
    assert rotated.exists()
    assert rotated.stat().st_size > 0
    # Nach der Rotation liest der Agent ab 0: entweder leer oder nur jüngere
    # BACKUP-Ereignisse (je nachdem, bei welchem Append rotiert wurde).
    events, offset = read_role_events(tmp_path, 0)
    assert all(event.role is VrrpRole.BACKUP for event in events)
    append_role_event(tmp_path, RoleEvent(at=99.0, role=VrrpRole.MASTER))
    later, _ = read_role_events(tmp_path, offset)
    assert [event.role for event in later] == [VrrpRole.MASTER]


def test_notify_helper_parses_keepalived_arguments(tmp_path):
    runtime = str(tmp_path)
    assert notify.main([
        "--runtime-dir", runtime, "--instance", "AWG_HA",
        "INSTANCE", "AWG_HA", "MASTER", "150",
    ]) == 0
    events, offset = read_role_events(tmp_path, 0)
    assert len(events) == 1
    assert events[0].role is VrrpRole.MASTER
    assert events[0].priority == 150
    assert events[0].instance == "AWG_HA"
    assert notify.main([
        "--runtime-dir", runtime, "--instance", "AWG_HA", "INSTANCE", "AWG_HA", "FAULT", "1",
    ]) == 0
    assert notify.main(["--runtime-dir", runtime, "--role", "STOP"]) == 0
    events, _ = read_role_events(tmp_path, offset)
    assert [event.role for event in events] == [VrrpRole.FAULT, VrrpRole.UNKNOWN]
    assert notify.main(["--runtime-dir", runtime]) == 2
    assert notify.main(["--runtime-dir", runtime, "--role", "MASTER", "--priority", "999"]) == 2


def test_notify_helper_rejects_invalid_instance(tmp_path):
    runtime = str(tmp_path)
    assert notify.main([
        "--runtime-dir", runtime, "--instance", "bad name",
        "INSTANCE", "bad name", "MASTER", "150",
    ]) == 2
    events, _ = read_role_events(tmp_path, 0)
    assert events == []


def test_installer_applies_tests_and_reloads_once(tmp_path):
    config_path = tmp_path / "etc" / "keepalived.conf"
    applied_path = tmp_path / "run" / "keepalived.applied"
    fake = FakeCommands()
    installer = KeepalivedInstaller(config_path, applied_path, runner=fake)
    text = "vrrp_instance TEST {\n}\n"
    assert installer.apply(text) is True
    assert fake.calls[0][:2] == ["keepalived", "--config-test"]
    assert fake.calls[0][2].endswith(".awg-ha-candidate")
    assert fake.seen_candidate == text
    assert fake.calls[1] == ["systemctl", "reload-or-restart", "keepalived"]
    assert config_path.read_text(encoding="utf-8") == text
    assert installer.applied_digest() == hashlib.sha256(text.encode()).hexdigest()
    assert not installer.candidate_path().exists()
    assert not installer.backup_path().exists()
    assert installer.apply(text) is False
    assert len(fake.calls) == 2
    assert installer.apply(text + "# neu\n") is True
    assert len(fake.calls) == 4
    assert config_path.read_text(encoding="utf-8") == text + "# neu\n"


def test_installer_keeps_old_config_when_test_fails(tmp_path):
    config_path = tmp_path / "keepalived.conf"
    config_path.write_text("alt\n", encoding="utf-8")
    fake = FakeCommands(test_rc=1)
    installer = KeepalivedInstaller(config_path, tmp_path / "applied", runner=fake)
    with pytest.raises(KeepalivedError):
        installer.apply("neu\n")
    assert config_path.read_text(encoding="utf-8") == "alt\n"
    assert len(fake.calls) == 1  # kein Reload nach gescheitertem Test
    assert installer.applied_digest() is None
    assert not installer.candidate_path().exists()


def test_installer_restores_previous_config_on_reload_failure(tmp_path):
    config_path = tmp_path / "keepalived.conf"
    config_path.write_text("alt\n", encoding="utf-8")
    fake = FakeCommands(reload_rc=1)
    installer = KeepalivedInstaller(config_path, tmp_path / "applied", runner=fake)
    with pytest.raises(KeepalivedError):
        installer.apply("neu\n")
    # Die vorherige, live validierte Datei ist wiederhergestellt – ein Reboot
    # in diesem Fenster lädt nie die ungeprüfte neue Datei.
    assert config_path.read_text(encoding="utf-8") == "alt\n"
    assert installer.applied_digest() is None
    assert not installer.backup_path().exists()
    fake.reload_rc = 0
    assert installer.apply("neu\n") is True
    assert installer.applied_digest() is not None
    assert config_path.read_text(encoding="utf-8") == "neu\n"


def test_installer_removes_new_config_on_reload_failure_without_previous(tmp_path):
    config_path = tmp_path / "keepalived.conf"
    fake = FakeCommands(reload_rc=1)
    installer = KeepalivedInstaller(config_path, tmp_path / "applied", runner=fake)
    with pytest.raises(KeepalivedError):
        installer.apply("neu\n")
    assert not config_path.exists()
    assert installer.applied_digest() is None


def test_installer_rejects_empty_config(tmp_path):
    installer = KeepalivedInstaller(tmp_path / "k.conf", tmp_path / "applied", runner=FakeCommands())
    with pytest.raises(ValueError):
        installer.apply("")


def test_installer_ensure_running_tests_config_then_reloads(tmp_path):
    fake = FakeCommands()
    installer = KeepalivedInstaller(tmp_path / "keepalived.conf", tmp_path / "applied", runner=fake)
    assert installer.apply("gleich\n") is True
    assert len(fake.calls) == 2
    # gleicher Digest, aber Dienst soll (wieder) gestartet werden – die
    # unveränderte Datei wird vorher erneut getestet.
    assert installer.apply("gleich\n", ensure_running=True) is False
    assert len(fake.calls) == 4
    assert fake.calls[2][:2] == ["keepalived", "--config-test"]
    assert fake.calls[2][2] == f"--use-file={installer.config_path}"
    assert fake.calls[3] == ["systemctl", "reload-or-restart", "keepalived"]
    # ohne ensure_running bleibt der gleiche Digest folgenlos
    assert installer.apply("gleich\n") is False
    assert len(fake.calls) == 4
    fake.test_rc = 1
    with pytest.raises(KeepalivedError):
        installer.apply("gleich\n", ensure_running=True)
