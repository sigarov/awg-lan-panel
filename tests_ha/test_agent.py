from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from ha.agent import (
    Agent,
    AgentPaths,
    AgentSettings,
    ConfigError,
    create_agent,
    load_config_files,
)
from ha.agentstate import AgentState, StateStore
from ha.command import CommandResult
from ha.ipc import IpcError, dispatch_request
from ha.keepalived import KeepalivedInstaller, RoleEvent, TrackFiles, append_role_event
from ha.probe import ProbeResult
from ha.routing import ProbeRoute, RoutingSetup
from ha.state import HealthState, VrrpRole
from ha_fixtures import (  # noqa: F401  (pytest-Fixtures)
    make_cluster,
    make_cluster_obj,
    make_node,
    make_node_obj,
    make_probe_result,
    make_probe_round,
)

PACKAGE_ROOT = str(Path(__file__).resolve().parent.parent)


class FakeRunner:
    """Ersetzt ``ip``/``keepalived``/``systemctl`` für die Agent-Tests."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.rules: list[str] = []
        self.fail_keepalived_test = False
        self.fail_reload = False
        self.fail_ip = False

    def __call__(self, args):
        call = list(args)
        self.calls.append(call)
        if call[:4] == ["ip", "-4", "rule", "show"]:
            if self.fail_ip:
                return CommandResult(1, "", "ip nicht verfügbar")
            return CommandResult(0, "\n".join(self.rules) + ("\n" if self.rules else ""), "")
        if call[:4] == ["ip", "-4", "rule", "add"]:
            if self.fail_ip:
                return CommandResult(1, "", "ip nicht verfügbar")
            mark = call[call.index("fwmark") + 1]
            table = call[call.index("lookup") + 1]
            priority = call[call.index("priority") + 1]
            self.rules.append(f"{priority}:\tfrom all fwmark {mark} lookup {table}")
            return CommandResult(0, "", "")
        if call[:2] == ["keepalived", "--config-test"]:
            return CommandResult(1 if self.fail_keepalived_test else 0, "", "config-test")
        if call == ["systemctl", "reload-or-restart", "keepalived"]:
            return CommandResult(1 if self.fail_reload else 0, "", "reload")
        return CommandResult(127, "", f"unerwarteter Aufruf: {call!r}")


def make_host(
    tmp_path: Path,
    *,
    node,
    cluster,
    state: AgentState | None = None,
    runner: FakeRunner | None = None,
    probe_runner=None,
    clock: list[float] | None = None,
    now=None,
    monotonic=None,
    write_configs: bool = True,
):
    paths = AgentPaths(
        config_dir=tmp_path / "config",
        state_dir=tmp_path / "state",
        runtime_dir=tmp_path / "run",
        socket_path=tmp_path / "run" / "agent.sock",
        keepalived_config=tmp_path / "etc" / "keepalived.conf",
    )
    if write_configs:
        paths.config_dir.mkdir(parents=True, exist_ok=True)
        (paths.config_dir / "node.json").write_text(
            json.dumps(node.to_dict(), ensure_ascii=False), encoding="utf-8"
        )
        (paths.config_dir / "cluster.json").write_text(
            json.dumps(cluster.to_dict(), ensure_ascii=False), encoding="utf-8"
        )
    if runner is None:
        runner = FakeRunner()
    if clock is None:
        clock = [0.0]
    if monotonic is None:
        def monotonic() -> float:
            return clock[0]

    settings = AgentSettings(
        python="python3",
        package_root=PACKAGE_ROOT,
        allowed_uids=None,
    )
    store = StateStore(paths.state_dir / "state.json")
    tracks = TrackFiles(paths.runtime_dir)
    installer = KeepalivedInstaller(
        paths.keepalived_config,
        paths.runtime_dir / "keepalived.applied",
        runner=runner,
        keepalived_bin=settings.keepalived_bin,
        reload_command=settings.reload_command,
    )
    router = RoutingSetup(
        ProbeRoute(settings.probe_mark, settings.routing_table, settings.rule_priority),
        runner=runner,
    )
    if state is None:
        state = AgentState(
            node_id=node.node_id,
            cluster_id=cluster.cluster_id,
            cluster_revision=cluster.revision,
        )
    if now is None:
        now = lambda: 1_000.0  # noqa: E731
    agent = Agent(
        node=node,
        cluster=cluster,
        state=state,
        paths=paths,
        settings=settings,
        store=store,
        tracks=tracks,
        installer=installer,
        router=router,
        probe_runner=probe_runner,
        now=now,
        monotonic=monotonic,
    )
    return SimpleNamespace(
        agent=agent,
        runner=runner,
        paths=paths,
        store=store,
        settings=settings,
        clock=clock,
        tracks=tracks,
        runtime=paths.runtime_dir,
    )


def _rules_added(runner: FakeRunner) -> list[list[str]]:
    return [call for call in runner.calls if call[:4] == ["ip", "-4", "rule", "add"]]


def _keepalived_tests(runner: FakeRunner) -> list[list[str]]:
    return [call for call in runner.calls if call[:2] == ["keepalived", "--config-test"]]


def test_prepare_initialises_tracks_keepalived_and_route(tmp_path, make_node_obj, make_cluster_obj):
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    host.agent.prepare(now=1_000.0)
    runtime = host.runtime
    assert (runtime / "health.track").read_text(encoding="ascii") == "1\n"
    assert (runtime / "hold.track").read_text(encoding="ascii") == "0\n"
    assert (runtime / "inhibit.track").read_text(encoding="ascii") == "1\n"
    text = host.paths.keepalived_config.read_text(encoding="utf-8")
    assert "vrrp_instance AWG_HA" in text
    assert "    priority 150\n" in text
    assert (runtime / "keepalived.applied").exists()
    loaded = host.store.load()
    assert loaded.node_id == make_node_obj.node_id
    assert loaded.cluster_id == make_cluster_obj.cluster_id
    assert loaded.cluster_revision == make_cluster_obj.revision
    assert _rules_added(host.runner) == [ProbeRoute(0x4841, 100, 110).add_argv()]
    assert len(_keepalived_tests(host.runner)) == 1
    assert host.agent.last_errors == {
        "config": None, "keepalived": None, "routing": None, "probe": None,
    }
    # Zweiter prepare ist idempotent (keine neue Regel, kein neuer config-test)
    host.agent.prepare(now=1_001.0)
    assert len(_rules_added(host.runner)) == 1
    assert len(_keepalived_tests(host.runner)) == 1


def test_enable_probes_hysteresis_role_and_hold(tmp_path, make_node_obj, make_cluster, make_probe_round):
    cluster = make_cluster(auto_return=False)
    host = make_host(tmp_path, node=make_node_obj, cluster=cluster)
    agent = host.agent
    runtime = host.runtime
    agent.prepare(now=1_000.0)
    status = agent.handle_command("enable", {}, now=1_000.0)
    assert status["operating"] == "RUNNING"
    assert (runtime / "inhibit.track").read_text(encoding="ascii") == "0\n"

    assert agent.record_probe_round(make_probe_round(True, at=1_001.0)) is HealthState.UNKNOWN
    assert (runtime / "health.track").read_text(encoding="ascii") == "1\n"
    assert agent.record_probe_round(make_probe_round(True, at=1_002.0)) is HealthState.HEALTHY
    assert (runtime / "health.track").read_text(encoding="ascii") == "0\n"
    # Ohne bekannte Rolle gibt es keinen Haltebonus.
    assert (runtime / "hold.track").read_text(encoding="ascii") == "0\n"

    append_role_event(runtime, RoleEvent(at=1_003.0, role=VrrpRole.MASTER, priority=150))
    agent.tick(now=1_003.0)
    assert agent.state.observed_role is VrrpRole.MASTER
    assert agent.state.role_since == 1_003.0
    assert [t.current for t in agent.state.transitions] == [VrrpRole.MASTER]
    assert (runtime / "hold.track").read_text(encoding="ascii") == "1\n"

    status = agent.status(now=1_004.0)
    assert status["display_role"] == "MASTER"
    assert status["observed_role"] == "MASTER"
    assert status["health"]["state"] == "healthy"
    assert status["priority"] == {
        "base": 150,
        "health_contribution": 0,
        "hold_active": True,
        "hold_contribution": 104,
        "effective": 254,
    }
    assert status["operating"] == "RUNNING"
    assert status["last_probe"]["ok"] is True
    assert status["transitions"] == [
        {"at": 1_003.0, "previous": "UNKNOWN", "current": "MASTER"}
    ]

    loaded = host.store.load()
    assert loaded.observed_role is VrrpRole.MASTER
    assert [t.current for t in loaded.transitions] == [VrrpRole.MASTER]
    assert loaded.role_events_offset == (runtime / "role-events.jsonl").stat().st_size
    agent.tick(now=1_005.0)
    assert len(agent.state.transitions) == 1
    assert host.store.load().role_events_offset == loaded.role_events_offset


def test_manual_switch_yields_and_expires(tmp_path, make_node_obj, make_cluster_obj, make_probe_round):
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    agent = host.agent
    runtime = host.runtime
    agent.prepare(now=1_000.0)
    with pytest.raises(IpcError) as excinfo:
        agent.handle_command("switch", {}, now=1_000.0)
    assert excinfo.value.code == "invalid_state"

    agent.handle_command("enable", {}, now=1_000.0)
    agent.record_probe_round(make_probe_round(True, at=1_001.0))
    agent.record_probe_round(make_probe_round(True, at=1_002.0))
    # Ohne beobachteten Master ist der Wechsel nicht erlaubt.
    with pytest.raises(IpcError) as excinfo:
        agent.handle_command("switch", {}, now=1_002.0)
    assert excinfo.value.code == "invalid_state"

    append_role_event(runtime, RoleEvent(at=1_003.0, role=VrrpRole.MASTER, priority=150))
    agent.tick(now=1_003.0)
    status = agent.handle_command("switch", {}, now=1_004.0)
    assert status["operating"] == "YIELDING"
    assert status["display_role"] == "YIELDING"
    assert status["yield_until"] == 1_019.0
    assert status["yield_remaining_seconds"] == 15.0
    assert (runtime / "inhibit.track").read_text(encoding="ascii") == "1\n"
    assert (runtime / "hold.track").read_text(encoding="ascii") == "0\n"

    with pytest.raises(IpcError) as excinfo:
        agent.handle_command("switch", {}, now=1_005.0)
    assert excinfo.value.code == "invalid_state"

    agent.tick(now=1_018.0)
    assert agent.status(now=1_018.0)["operating"] == "YIELDING"
    agent.tick(now=1_019.0)
    status = agent.status(now=1_019.0)
    assert status["operating"] == "RUNNING"
    assert status["yield_until"] == 0.0
    assert (runtime / "inhibit.track").read_text(encoding="ascii") == "0\n"
    assert host.store.load().admin.yield_until == 0.0


def test_maintenance_and_disable_control_inhibit(tmp_path, make_node_obj, make_cluster_obj):
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    agent = host.agent
    runtime = host.runtime
    agent.prepare(now=1_000.0)
    with pytest.raises(IpcError) as excinfo:
        agent.handle_command("maintenance", {"active": True}, now=1_000.0)
    assert excinfo.value.code == "invalid_state"

    agent.handle_command("enable", {}, now=1_000.0)
    status = agent.handle_command("maintenance", {"active": True}, now=1_001.0)
    assert status["operating"] == "MAINTENANCE"
    assert status["display_role"] == "MAINTENANCE"
    assert (runtime / "inhibit.track").read_text(encoding="ascii") == "1\n"
    status = agent.handle_command("maintenance", {"active": False}, now=1_002.0)
    assert status["operating"] == "RUNNING"
    assert (runtime / "inhibit.track").read_text(encoding="ascii") == "0\n"

    with pytest.raises(IpcError) as excinfo:
        agent.handle_command("maintenance", {"active": "ja"}, now=1_003.0)
    assert excinfo.value.code == "bad_request"
    with pytest.raises(IpcError) as excinfo:
        agent.handle_command("status", {"x": 1}, now=1_003.0)
    assert excinfo.value.code == "bad_request"
    with pytest.raises(IpcError) as excinfo:
        agent.handle_command("quatsch", {}, now=1_003.0)
    assert excinfo.value.code == "unknown_command"

    status = agent.handle_command("disable", {}, now=1_004.0)
    assert status["operating"] == "DISABLED"
    assert status["enabled"] is False and status["maintenance"] is False
    assert (runtime / "inhibit.track").read_text(encoding="ascii") == "1\n"
    assert host.store.load().admin.enabled is False

    # Deaktiviert: Wartung bleibt verboten.
    with pytest.raises(IpcError) as excinfo:
        agent.handle_command("maintenance", {"active": True}, now=1_005.0)
    assert excinfo.value.code == "invalid_state"


def test_create_agent_persists_admin_and_roles_but_resets_health(
    tmp_path, make_node, make_cluster, make_probe_round
):
    node = make_node()
    cluster = make_cluster(auto_return=False)
    host = make_host(tmp_path, node=node, cluster=cluster)
    agent = host.agent
    runtime = host.runtime
    agent.prepare(now=1_000.0)
    agent.handle_command("enable", {}, now=1_000.0)
    agent.record_probe_round(make_probe_round(True, at=1_001.0))
    agent.record_probe_round(make_probe_round(True, at=1_002.0))
    append_role_event(runtime, RoleEvent(at=1_003.0, role=VrrpRole.MASTER, priority=150))
    agent.tick(now=1_003.0)
    saved = host.store.load()
    assert saved.health.state is HealthState.HEALTHY
    assert saved.observed_role is VrrpRole.MASTER
    assert (runtime / "hold.track").read_text(encoding="ascii") == "1\n"

    runner2 = FakeRunner()
    restarted = create_agent(
        host.paths, host.settings, probe_runner=agent.probe_runner, runner=runner2,
        now=lambda: 2_000.0, monotonic=lambda: 0.0,
    )
    assert restarted.state.admin.enabled is True
    assert restarted.state.observed_role is VrrpRole.MASTER
    assert [t.current for t in restarted.state.transitions] == [VrrpRole.MASTER]
    assert restarted.state.role_events_offset == saved.role_events_offset
    assert restarted.state.health.state is HealthState.UNKNOWN
    assert restarted.state.last_probe is None
    restarted.prepare(now=2_000.0)
    # Gleicher Konfig-Digest, aber der Dienst wird beim Start neu geladen/
    # gestartet – die unveränderte Datei wird vorher erneut geprüft.
    assert ["systemctl", "reload-or-restart", "keepalived"] in runner2.calls
    assert _keepalived_tests(runner2) == [
        ["keepalived", "--config-test", f"--use-file={host.paths.keepalived_config}"]
    ]
    assert (runtime / "health.track").read_text(encoding="ascii") == "1\n"
    assert (runtime / "hold.track").read_text(encoding="ascii") == "0\n"
    assert (runtime / "inhibit.track").read_text(encoding="ascii") == "0\n"
    status = restarted.status(now=2_000.0)
    assert status["health"]["state"] == "unknown"
    assert status["priority"]["hold_active"] is False
    assert host.store.load().health.state is HealthState.UNKNOWN


def test_config_change_is_picked_up_and_invalid_config_keeps_old(
    tmp_path, make_node, make_cluster, make_probe_round
):
    node = make_node()
    cluster = make_cluster()
    host = make_host(tmp_path, node=node, cluster=cluster)
    agent = host.agent
    agent.prepare(now=1_000.0)
    agent.handle_command("enable", {}, now=1_000.0)
    agent.record_probe_round(make_probe_round(True, at=1_001.0))
    agent.record_probe_round(make_probe_round(True, at=1_002.0))
    assert agent.state.health.state is HealthState.HEALTHY

    new_cluster = make_cluster(revision=4, advert_int=2.0, probe_timeout=2.5)
    (host.paths.config_dir / "cluster.json").write_text(
        json.dumps(new_cluster.to_dict()), encoding="utf-8"
    )
    tests_before = len(_keepalived_tests(host.runner))
    assert agent.tick(now=1_003.0) is True
    assert agent.cluster.revision == 4
    assert agent.cluster.advert_int == 2.0
    # Probe-relevante Änderung (probe_timeout) -> Health-Reset.
    assert agent.state.health.state is HealthState.UNKNOWN
    assert agent.state.last_probe is None
    text = host.paths.keepalived_config.read_text(encoding="utf-8")
    assert "    advert_int 2\n" in text
    assert "revision=4" in text
    assert len(_keepalived_tests(host.runner)) == tests_before + 1
    assert agent.last_errors["config"] is None
    assert (host.runtime / "health.track").read_text(encoding="ascii") == "1\n"

    (host.paths.config_dir / "cluster.json").write_text("{kaputt", encoding="utf-8")
    agent.tick(now=1_004.0)
    assert agent.cluster.revision == 4
    assert agent.last_errors["config"] is not None
    with pytest.raises(IpcError) as excinfo:
        agent.handle_command("reload", {}, now=1_004.0)
    assert excinfo.value.code == "invalid_config"

    (host.paths.config_dir / "cluster.json").write_text(
        json.dumps(new_cluster.to_dict()), encoding="utf-8"
    )
    agent.tick(now=1_005.0)
    assert agent.last_errors["config"] is None
    assert agent.tick(now=1_006.0) is False


def test_devices_only_revision_keeps_health_and_last_probe(
    tmp_path, make_node, make_cluster, make_probe_round
):
    # S5: Reine Geräteliste-/Revision-Änderungen dürfen einen gesunden Master
    # nicht in UNKNOWN (Priorität -60) werfen – sonst gibt er die VIP ohne
    # Ausfallgrund an die Gegen-Node ab.
    node = make_node()
    cluster = make_cluster()
    host = make_host(tmp_path, node=node, cluster=cluster)
    agent = host.agent
    agent.prepare(now=1_000.0)
    agent.handle_command("enable", {}, now=1_000.0)
    agent.record_probe_round(make_probe_round(True, at=1_001.0))
    agent.record_probe_round(make_probe_round(True, at=1_002.0))
    assert agent.state.health.state is HealthState.HEALTHY

    new_cluster = make_cluster(revision=4, devices=["192.168.10.50", "192.168.10.60"])
    (host.paths.config_dir / "cluster.json").write_text(
        json.dumps(new_cluster.to_dict()), encoding="utf-8"
    )
    assert agent.tick(now=1_003.0) is True
    assert agent.cluster.revision == 4
    assert agent.state.health.state is HealthState.HEALTHY
    assert agent.state.last_probe is not None
    assert (host.runtime / "health.track").read_text(encoding="ascii") == "0\n"


@pytest.mark.skipif(os.name != "posix", reason="st_ino-Wechsel ist auf Windows nicht zuverlässig")
def test_replaced_config_file_with_same_mtime_and_size_is_detected(
    tmp_path, make_node_obj, make_cluster_obj, monkeypatch
):
    # st_ino im Änderungs-Guard: eine per Backup-Restore ersetzte Datei mit
    # identischer mtime+Größe muss trotzdem geparst werden.
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    agent = host.agent
    agent.prepare(now=1_000.0)
    calls: list[int] = []
    real = load_config_files

    def counting(config_dir):
        calls.append(1)
        return real(config_dir)

    monkeypatch.setattr("ha.agent.load_config_files", counting)
    assert agent.tick(now=1_001.0) is False
    assert len(calls) == 1

    cluster_file = host.paths.config_dir / "cluster.json"
    original = cluster_file.read_text(encoding="utf-8")
    # Ersatz mit IDENTISCHER Größe und wiederhergestellter mtime: nur die
    # Inode ändert sich (Revision 3 -> 4, ein Zeichen bleibt ein Zeichen).
    replacement = tmp_path / "replacement.json"
    replacement.write_text(
        original.replace('"revision": 3', '"revision": 4', 1), encoding="utf-8"
    )
    # mtime und Größe der alten Datei exakt wiederherstellen.
    stat_before = cluster_file.stat()
    os.replace(replacement, cluster_file)
    os.utime(cluster_file, ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns))
    assert cluster_file.stat().st_size == stat_before.st_size
    assert agent.tick(now=1_002.0) is True
    assert len(calls) == 2
    assert agent.cluster.revision == 4


def test_tick_skips_unchanged_config_files(tmp_path, make_node_obj, make_cluster_obj, monkeypatch):
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    agent = host.agent
    agent.prepare(now=1_000.0)
    calls: list[int] = []
    real = load_config_files

    def counting(config_dir):
        calls.append(1)
        return real(config_dir)

    monkeypatch.setattr("ha.agent.load_config_files", counting)
    assert agent.tick(now=1_001.0) is False
    assert agent.tick(now=1_002.0) is False
    # Unveränderte Dateien werden nicht erneut geparst (mtime_ns + Größe).
    assert len(calls) == 1
    # Eine geänderte Datei wird beim nächsten Tick wieder gelesen.
    (host.paths.config_dir / "cluster.json").touch()
    assert agent.tick(now=1_003.0) is False
    assert len(calls) == 2


def test_keepalived_failure_is_reported_and_retried(tmp_path, make_node_obj, make_cluster_obj):
    runner = FakeRunner()
    runner.fail_keepalived_test = True
    clock = [0.0]
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj, runner=runner, clock=clock)
    agent = host.agent
    agent.prepare(now=1_000.0)
    assert agent.last_errors["keepalived"] is not None
    assert "config-test" in agent.last_errors["keepalived"]
    assert not host.paths.keepalived_config.exists()
    assert (host.runtime / "inhibit.track").exists()

    runner.fail_keepalived_test = False
    clock[0] = 1.0
    agent.tick(now=1_001.0)
    assert not host.paths.keepalived_config.exists()
    clock[0] = 6.0
    agent.tick(now=1_002.0)
    assert agent.last_errors["keepalived"] is None
    assert host.paths.keepalived_config.exists()
    assert host.store.load().admin.enabled is False


def test_routing_failure_is_reported_and_retried(tmp_path, make_node_obj, make_cluster_obj):
    runner = FakeRunner()
    runner.fail_ip = True
    clock = [0.0]
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj, runner=runner, clock=clock)
    agent = host.agent
    agent.prepare(now=1_000.0)
    assert agent.last_errors["routing"] is not None
    assert any(call[:4] == ["ip", "-4", "rule", "show"] for call in runner.calls)

    runner.fail_ip = False
    clock[0] = 1.0
    agent.tick(now=1_001.0)
    assert _rules_added(runner) == []
    clock[0] = 6.0
    agent.tick(now=1_002.0)
    assert agent.last_errors["routing"] is None
    assert len(_rules_added(runner)) == 1


def test_tick_survives_track_write_failure(tmp_path, make_node_obj, make_cluster_obj, monkeypatch):
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    agent = host.agent
    agent.prepare(now=1_000.0)

    def boom(_values):
        raise OSError("tmpfs voll")

    monkeypatch.setattr(host.tracks, "write", boom)
    # Kein Absturz, kein Crash-Loop: Der Tick läuft weiter.
    assert agent.tick(now=1_001.0) is False
    assert agent.last_errors["config"] is None


def test_tick_survives_state_save_failure(tmp_path, make_node_obj, make_cluster_obj, monkeypatch):
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    agent = host.agent
    agent.prepare(now=1_000.0)

    def boom(force: bool = False):
        raise OSError("Datenträger voll")

    monkeypatch.setattr(agent, "_save", boom)
    # Ein Rollen-Ereignis macht den Tick dirty und erzwingt das Speichern.
    append_role_event(host.runtime, RoleEvent(at=1_001.0, role=VrrpRole.MASTER))
    assert agent.tick(now=1_001.0) is True  # Ereignis übernommen, kein Absturz
    assert agent.state.observed_role is VrrpRole.MASTER


def test_state_write_throttle_limits_probe_round_persistence(
    tmp_path, make_node_obj, make_cluster_obj, make_probe_round, monkeypatch
):
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    agent = host.agent
    agent.prepare(now=1_000.0)
    saved: list[int] = []
    monkeypatch.setattr(host.store, "save", lambda state: saved.append(1))
    # Probe-Runden innerhalb des Fensters (monotonic bleibt 0.0) schreiben
    # state.json nicht neu – nur die Track-Dateien werden jede Runde gepflegt.
    agent.record_probe_round(make_probe_round(True, at=1_001.0))
    agent.record_probe_round(make_probe_round(True, at=1_002.0))
    assert saved == []
    # Admin-/Rollenänderungen umgehen die Drossel und persistieren sofort.
    agent.handle_command("enable", {}, now=1_003.0)
    assert len(saved) == 1


def test_serve_exits_when_ipc_server_dies(tmp_path, make_node_obj, make_cluster_obj, monkeypatch):
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    agent = host.agent
    agent._prepared = True

    class FakeServer:
        error = RuntimeError("kaputt")

        def start_listening(self):
            pass

        def start(self):
            pass

        def stop(self, timeout=2.0):
            pass

    monkeypatch.setattr("ha.agent.IpcServer", lambda *a, **kw: FakeServer())
    # systemd (Restart=on-failure) startet den Agenten mit frischem Server neu.
    with pytest.raises(RuntimeError, match="Kommando-API beendet"):
        agent.serve()


def test_dispatch_request_roundtrip_through_agent(tmp_path, make_node_obj, make_cluster_obj):
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    agent = host.agent
    agent.prepare(now=1_000.0)
    ok = dispatch_request(agent.handle_command, '{"command":"enable","args":{}}\n')
    assert ok["ok"] is True
    assert ok["result"]["operating"] == "RUNNING"
    denied = dispatch_request(agent.handle_command, '{"command":"switch"}\n')
    assert denied["ok"] is False
    assert denied["error"]["code"] == "invalid_state"
    unknown = dispatch_request(agent.handle_command, '{"command":"quatsch"}\n')
    assert unknown["error"]["code"] == "unknown_command"
    malformed = dispatch_request(agent.handle_command, b"kaputt")
    assert malformed["error"]["code"] == "bad_request"


def test_probe_round_with_multiple_targets_needs_all(
    tmp_path, make_node, make_cluster, make_probe_round
):
    url_a = "https://a.example.test/health"
    url_b = "https://b.example.test/health"
    cluster = make_cluster(
        probe_targets=[{"url": url_a}, {"url": url_b}],
        probe_rise=1, probe_fall=1,
    )
    node = make_node()
    host = make_host(tmp_path, node=node, cluster=cluster)
    agent = host.agent
    agent.prepare(now=1_000.0)
    agent.handle_command("enable", {}, now=1_000.0)
    ok_round = make_probe_round(True, at=1_001.0, targets=[(url_a, True), (url_b, True)])
    assert ok_round.ok is True
    assert agent.record_probe_round(ok_round) is HealthState.HEALTHY
    assert (host.runtime / "health.track").read_text(encoding="ascii") == "0\n"
    assert agent.state.last_probe is not None
    assert [check.url for check in agent.state.last_probe.checks] == [url_a, url_b]

    bad_round = make_probe_round(True, at=1_002.0, targets=[(url_a, True), (url_b, False)])
    assert bad_round.ok is False
    assert agent.record_probe_round(bad_round) is HealthState.UNHEALTHY
    assert (host.runtime / "health.track").read_text(encoding="ascii") == "1\n"


def test_shutdown_writes_inhibit_and_saves(tmp_path, make_node_obj, make_cluster_obj):
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    agent = host.agent
    agent.prepare(now=1_000.0)
    agent.handle_command("enable", {}, now=1_000.0)
    assert (host.runtime / "inhibit.track").read_text(encoding="ascii") == "0\n"
    agent._shutdown()
    assert (host.runtime / "inhibit.track").read_text(encoding="ascii") == "1\n"
    assert (host.runtime / "hold.track").read_text(encoding="ascii") == "0\n"
    assert host.store.load().admin.enabled is True


def test_create_agent_quarantines_corrupt_state(tmp_path, make_node, make_cluster):
    node = make_node()
    cluster = make_cluster()
    paths = AgentPaths(
        config_dir=tmp_path / "config",
        state_dir=tmp_path / "state",
        runtime_dir=tmp_path / "run",
        socket_path=tmp_path / "run" / "agent.sock",
        keepalived_config=tmp_path / "etc" / "keepalived.conf",
    )
    paths.config_dir.mkdir(parents=True)
    (paths.config_dir / "node.json").write_text(json.dumps(node.to_dict()), encoding="utf-8")
    (paths.config_dir / "cluster.json").write_text(json.dumps(cluster.to_dict()), encoding="utf-8")
    paths.state_dir.mkdir(parents=True)
    (paths.state_dir / "state.json").write_text("{kaputt", encoding="utf-8")

    settings = AgentSettings(python="python3", package_root=PACKAGE_ROOT, allowed_uids=None)
    agent = create_agent(
        paths, settings, runner=FakeRunner(), probe_runner=lambda *a, **k: None,
        now=lambda: 1_000.0, monotonic=lambda: 0.0,
    )
    assert agent.state.admin.enabled is False
    assert agent.state.node_id == node.node_id
    assert agent.state.cluster_id == cluster.cluster_id
    assert agent.state.cluster_revision == cluster.revision
    quarantined = list(paths.state_dir.glob("state.json.corrupt-*"))
    assert len(quarantined) == 1
    assert quarantined[0].read_text(encoding="utf-8") == "{kaputt"


def test_load_config_files_reports_missing_and_invalid(tmp_path, make_node, make_cluster):
    with pytest.raises(ConfigError):
        load_config_files(tmp_path)
    (tmp_path / "node.json").write_text(json.dumps(make_node().to_dict()), encoding="utf-8")
    (tmp_path / "cluster.json").write_text("{kaputt", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config_files(tmp_path)
    other = make_cluster(vrid=52)
    (tmp_path / "cluster.json").write_text(json.dumps(other.to_dict()), encoding="utf-8")
    node, cluster = load_config_files(tmp_path)
    assert node.node_id == make_node().node_id
    assert cluster.vrid == 52
    # Ungepaarte Node (Peer fehlt) wird abgelehnt
    unpaired = make_node(peer_ip=None, peer_node_id=None)
    (tmp_path / "node.json").write_text(json.dumps(unpaired.to_dict()), encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config_files(tmp_path)


def test_probe_loop_records_results_and_stops(tmp_path, make_node_obj, make_cluster_obj):
    calls: list[tuple] = []

    def probe_runner(target, *, interface, mark, timeout):
        calls.append((target.url, interface, mark, timeout))
        return ProbeResult(
            ok=True, checked_at=time.time(), latency_ms=1.0, http_status=200,
            resolved_ip="8.8.8.8", bytes_read=2,
        )

    cluster = make_cluster_obj
    host = make_host(
        tmp_path, node=make_node_obj, cluster=cluster, probe_runner=probe_runner,
        now=time.time, monotonic=time.monotonic,
    )
    agent = host.agent
    agent.prepare(now=time.time())
    agent.handle_command("enable", {}, now=time.time())
    thread = threading.Thread(target=agent._probe_loop, daemon=True)
    thread.start()
    healthy = False
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with agent._lock:
                healthy = agent.state.health.state is HealthState.HEALTHY
            if healthy:
                break
            time.sleep(0.02)
        assert healthy
        # Persistenz ist auf höchstens einen Schreib je STATE_WRITE_INTERVAL
        # gedrosselt: solange der Loop läuft, landet der gesunde Zustand
        # spätestens nach dem Fenster auf der Platte.
        persist_deadline = time.monotonic() + 10.0
        while host.store.load().health.state is not HealthState.HEALTHY:
            assert time.monotonic() < persist_deadline, \
                "Health wurde nicht innerhalb des Throttle-Fensters persistiert"
            time.sleep(0.05)
    finally:
        agent.request_stop()
        thread.join(timeout=5.0)
    assert not thread.is_alive()
    assert calls, "Probe-Runner wurde nicht aufgerufen"
    assert calls[0] == (
        cluster.probe_targets[0].url,
        make_node_obj.tunnel_interface,
        host.settings.probe_mark,
        cluster.probe_timeout,
    )
    assert (host.runtime / "health.track").read_text(encoding="ascii") == "0\n"


def test_status_model_is_json_serialisable(tmp_path, make_node_obj, make_cluster_obj):
    host = make_host(tmp_path, node=make_node_obj, cluster=make_cluster_obj)
    agent = host.agent
    agent.prepare(now=1_000.0)
    status = agent.status(now=1_000.0)
    encoded = json.dumps(status)
    assert json.loads(encoded) == status
    assert status["display_role"] == "DISABLED"
    assert status["operating"] == "DISABLED"
    assert status["observed_role"] == "UNKNOWN"
    assert status["last_probe"] is None
    assert status["errors"] == {
        "config": None, "keepalived": None, "routing": None, "probe": None,
    }
    assert status["cluster"]["vip"] == make_cluster_obj.vip
    assert status["config_hash"] == make_cluster_obj.config_hash()


def test_shutdown_closes_probe_runner(tmp_path, make_node_obj, make_cluster_obj):
    closed = []

    def probe_runner(target, *, interface, mark, timeout):
        raise AssertionError("darf beim Shutdown nicht aufgerufen werden")

    probe_runner.close = lambda: closed.append(True)
    host = make_host(
        tmp_path, node=make_node_obj, cluster=make_cluster_obj, probe_runner=probe_runner
    )
    host.agent._shutdown()
    assert closed == [True]
