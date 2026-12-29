"""Tests der Panel-Anbindung an den HA-Host-Agenten (vierte Ausbaustufe)."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import sqlite3
import sys
import time
from pathlib import Path

import pytest

from conftest import csrf

from ha import ipc as ha_ipc
from ha import panel as ha_panel
from ha.agent import AgentPaths, AgentSettings, create_agent
from ha.agentstate import ProbeCheck, ProbeRound
from ha.command import CommandResult
from ha.ipc import IpcClientError
from ha.model import MAX_DEVICES, ValidationError
from ha.probe import ProbeResult

LOCAL_ID = "a" * 32
PEER_ID = "b" * 32
CLUSTER_ID = "c" * 32
PROBE_URL = "https://status.example.test/health"
DEVICE = "192.168.10.50"


# ---------------------------------------------------------------------- helpers

def sample_form(**overrides: str) -> dict[str, str]:
    data = {
        "local_node_id": LOCAL_ID,
        "local_physical_ip": "192.168.10.11",
        "local_lan_interface": "enp1s0",
        "local_tunnel_interface": "awglan",
        "local_tunnel_file": "/etc/awg-lan-panel/awglan.conf",
        "local_base_priority": "150",
        "local_lan_cidr": "192.168.10.0/24",
        "peer_node_id": PEER_ID,
        "peer_physical_ip": "192.168.10.12",
        "peer_lan_interface": "enp1s0",
        "peer_tunnel_interface": "awglan",
        "peer_tunnel_file": "/etc/awg-lan-panel/awglan.conf",
        "peer_base_priority": "100",
        "cluster_id": CLUSTER_ID,
        "vip": "192.168.10.200",
        "vrid": "51",
        "probe_targets": PROBE_URL + " | ok",
        "probe_interval": "1.0",
        "probe_timeout": "1.5",
        "probe_fall": "2",
        "probe_rise": "2",
        "advert_int": "1.0",
        "switch_hold_seconds": "15.0",
        "auto_return": "1",
        "expected_revision": "0",
    }
    data.update(overrides)
    return data


def sample_settings(**overrides: str) -> ha_panel.HaPanelSettings:
    form = sample_form(**overrides)
    return ha_panel.form_to_settings(form, devices=[DEVICE], previous_cluster=None)


def save_form(client, **overrides: str):
    data = sample_form(**overrides)
    data["csrf_token"] = csrf(client)
    return client.post("/ha/config", data=data)


def add_client(panel, ip: str = DEVICE) -> None:
    with panel.db() as conn:
        conn.execute("INSERT OR IGNORE INTO clients(ip,created_at) VALUES(?,?)", (ip, "x"))


def write_sample_ha(panel, *, devices=(DEVICE,), **overrides: str) -> ha_panel.HaPanelSettings:
    settings = ha_panel.form_to_settings(
        sample_form(**overrides), devices=list(devices), previous_cluster=None
    )
    ha_panel.write_config_files(panel.HA_CONFIG_DIR, settings)
    panel.set_setting("ha_settings", settings.to_json())
    return settings


def fake_agent_status(settings: ha_panel.HaPanelSettings, **overrides) -> dict:
    status = {
        "now": 1000.0,
        "node": {
            "node_id": settings.local.node_id,
            "physical_ip": settings.local.physical_ip,
            "base_priority": settings.local.base_priority,
            "lan_interface": settings.local.lan_interface,
            "tunnel_interface": settings.local.tunnel_interface,
        },
        "cluster": {
            "cluster_id": settings.cluster.cluster_id,
            "revision": settings.cluster.revision,
            "vip": settings.cluster.vip,
            "vrid": settings.cluster.vrid,
            "auto_return": settings.cluster.auto_return,
            "switch_hold_seconds": settings.cluster.switch_hold_seconds,
            "probe_interval": settings.cluster.probe_interval,
            "probe_timeout": settings.cluster.probe_timeout,
            "probe_rise": settings.cluster.probe_rise,
            "probe_fall": settings.cluster.probe_fall,
        },
        "config_hash": settings.cluster.config_hash(),
        "operating": "RUNNING",
        "display_role": "MASTER",
        "observed_role": "MASTER",
        "role_since": 900.0,
        "enabled": True,
        "maintenance": False,
        "yield_until": 0.0,
        "yield_remaining_seconds": 0.0,
        "health": {
            "state": "healthy",
            "consecutive_success": 2,
            "consecutive_failure": 0,
            "last_checked_at": 999.0,
        },
        "priority": {
            "base": settings.local.base_priority,
            "health_contribution": 0,
            "hold_active": False,
            "hold_contribution": 0,
            "effective": settings.local.base_priority,
        },
        "last_probe": {
            "started_at": 995.0,
            "finished_at": 999.0,
            "ok": False,
            "checks": [
                {"url": PROBE_URL, "ok": True, "checked_at": 999.0, "latency_ms": 12.5,
                 "http_status": 200, "resolved_ip": "192.0.2.1", "bytes_read": 2,
                 "error": None},
                {"url": "https://other.example.test/", "ok": False, "checked_at": 999.0,
                 "latency_ms": 0.0, "http_status": None, "resolved_ip": None,
                 "bytes_read": 0, "error": "Timeout"},
            ],
        },
        "transitions": [
            {"at": 900.0, "previous": "BACKUP", "current": "MASTER"},
        ],
        "errors": {
            "config": None,
            "keepalived": "keepalived fehlt",
            "routing": None,
            "probe": "Zeitüberschreitung",
        },
    }
    status.update(overrides)
    return status


class FakeRunner:
    """Ersetzt ``ip``/``keepalived``/``systemctl`` für den echten Agent-Kern."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, args):
        call = list(args)
        self.calls.append(call)
        if call[:2] == ["keepalived", "--config-test"]:
            return CommandResult(0, "", "")
        if call[:3] == ["systemctl", "reload-or-restart", "keepalived"]:
            return CommandResult(0, "", "")
        if call[:4] == ["ip", "-4", "rule", "show"]:
            return CommandResult(0, "", "")
        if call[:4] == ["ip", "-4", "rule", "add"]:
            return CommandResult(0, "", "")
        return CommandResult(127, "", f"unerwartet: {call!r}")


def make_real_agent(panel, tmp_path, now: float = 1000.0):
    paths = AgentPaths(
        config_dir=panel.HA_CONFIG_DIR,
        state_dir=tmp_path / "agent-state",
        runtime_dir=tmp_path / "agent-run",
        socket_path=tmp_path / "agent-run" / "agent.sock",
        keepalived_config=tmp_path / "agent-etc" / "keepalived.conf",
    )
    runner = FakeRunner()
    agent = create_agent(
        paths,
        AgentSettings(python=sys.executable, allowed_uids=None),
        runner=runner,
        now=lambda: now,
        monotonic=lambda: 0.0,
    )
    return agent, runner


def healthy_round(at: float = 1000.0) -> ProbeRound:
    result = ProbeResult(
        ok=True, checked_at=at, latency_ms=1.0, http_status=204,
        resolved_ip="192.0.2.1", bytes_read=0, error=None,
    )
    return ProbeRound.from_results(
        started_at=at - 0.1, finished_at=at,
        checks=[ProbeCheck(url=PROBE_URL, result=result)],
    )


# ------------------------------------------------------------------ reine Logik

def test_settings_roundtrip_writes_valid_agent_files(panel, tmp_path):
    settings = sample_settings()
    assert settings.local.node_id == LOCAL_ID
    assert settings.peer.node_id == PEER_ID
    assert settings.local.peer_ip == settings.peer.physical_ip
    assert settings.local.peer_node_id == settings.peer.node_id
    assert settings.peer.peer_ip == settings.local.physical_ip
    assert settings.peer.peer_node_id == settings.local.node_id
    assert settings.cluster.revision == 1
    assert settings.cluster.devices == (DEVICE,)
    assert settings.cluster.probe_targets[0].expect_contains == "ok"

    # to_dict/from_json-Rundlauf
    assert ha_panel.HaPanelSettings.from_json(settings.to_json()) == settings

    # Formular-Rundlauf ohne Änderung -> keine neue Revision
    again = ha_panel.form_to_settings(
        ha_panel.form_values(settings), devices=[DEVICE],
        previous_cluster=settings.cluster,
    )
    assert again == settings

    directory = tmp_path / "ha"
    assert ha_panel.write_config_files(directory, settings) == ["node.json", "cluster.json"]
    assert ha_panel.write_config_files(directory, settings) == []  # unverändert: kein Schreibvorgang
    assert not list(directory.glob("*.tmp"))

    node, cluster = ha_panel.read_config_files(directory)  # genau der Agent-Leser
    assert node == settings.local and cluster == settings.cluster
    stored_node = json.loads((directory / "node.json").read_text(encoding="utf-8"))
    stored_cluster = json.loads((directory / "cluster.json").read_text(encoding="utf-8"))
    assert stored_node == settings.local.to_dict()
    assert stored_cluster == settings.cluster.to_dict()
    assert stored_node["physical_ip"] == "192.168.10.11"
    assert stored_node["peer_ip"] == "192.168.10.12"
    assert stored_cluster["revision"] == 1
    assert stored_cluster["devices"] == [DEVICE]


def test_revision_bumps_only_when_cluster_content_changes():
    previous = sample_settings().cluster

    same = ha_panel.form_to_settings(sample_form(), devices=[DEVICE], previous_cluster=previous)
    assert same.cluster.revision == previous.revision

    node_only = ha_panel.form_to_settings(
        sample_form(local_base_priority="149"), devices=[DEVICE], previous_cluster=previous
    )
    assert node_only.local.base_priority == 149
    assert node_only.cluster == previous  # Node-Feld ändert keine Revision

    for changed in (
        sample_form(probe_targets=PROBE_URL + " | up"),
        sample_form(vrid="52"),
        sample_form(auto_return=""),
        sample_form(probe_interval="2.0"),
        sample_form(ip="x"),  # ignoriert: unbekanntes Feld
    ):
        result = ha_panel.form_to_settings(changed, devices=[DEVICE], previous_cluster=previous)
        if changed.get("ip") == "x":
            assert result.cluster == previous
        else:
            assert result.cluster.revision == previous.revision + 1

    more_devices = ha_panel.form_to_settings(
        sample_form(), devices=[DEVICE, "192.168.10.51"], previous_cluster=previous
    )
    assert more_devices.cluster.revision == previous.revision + 1
    assert more_devices.cluster.devices == (DEVICE, "192.168.10.51")

    # Eine weitere Runde auf der dann gültigen Revision steigt erneut.
    second = more_devices.cluster
    third = ha_panel.form_to_settings(
        sample_form(vrid="60"), devices=list(second.devices), previous_cluster=second
    )
    assert third.cluster.revision == second.revision + 1


@pytest.mark.parametrize(
    "overrides,keyword",
    [
        ({"local_physical_ip": "192.168.11.11"}, "Diese Node"),
        ({"local_physical_ip": "192.168.10.11", "vip": "192.168.10.11"}, "VIP"),
        ({"vip": "192.168.10.12"}, "Peer"),
        ({"probe_targets": ""}, "probe_targets"),
        ({"probe_targets": "https://192.168.10.50/health"}, "öffentliche"),
        ({"vrid": "0"}, "vrid"),
        ({"local_base_priority": "abc"}, "ganze Zahl"),
        ({"peer_base_priority": "150"}, "Basisprioritäten"),
        ({"peer_node_id": LOCAL_ID}, "Peer"),
        ({"advert_int": "0.1"}, "advert_int"),
        ({"local_lan_interface": "enp1s0", "local_tunnel_interface": "enp1s0"}, "tunnel_interface"),
    ],
)
def test_invalid_forms_raise_validation_error(overrides, keyword):
    with pytest.raises(ValidationError) as info:
        ha_panel.form_to_settings(sample_form(**overrides), devices=[DEVICE])
    assert keyword.lower() in str(info.value).lower()


def test_devices_must_not_contain_node_or_peer_or_vip():
    for device in ("192.168.10.11", "192.168.10.12", "192.168.10.200"):
        with pytest.raises(ValidationError) as info:
            ha_panel.form_to_settings(sample_form(), devices=[device])
        text = str(info.value).lower()
        assert "device" in text or "vip" in text or "gerät" in text


def test_unpaired_settings_are_rejected_on_load(panel):
    raw = sample_settings().to_dict()
    raw["local"]["peer_ip"] = None
    raw["local"]["peer_node_id"] = None
    with pytest.raises(ValidationError):
        ha_panel.HaPanelSettings.from_dict(raw)
    raw = sample_settings().to_dict()
    raw["cluster"]["vip"] = raw["peer"]["physical_ip"]
    with pytest.raises(ValidationError):
        ha_panel.HaPanelSettings.from_dict(raw)
    with pytest.raises(ValidationError):
        ha_panel.HaPanelSettings.from_json("{kein json")


def test_peer_bundle_swaps_roles_and_is_validated(panel):
    settings = sample_settings()
    text = ha_panel.peer_bundle_json(settings)
    bundle = json.loads(text)
    assert bundle["format"] == ha_panel.PEER_BUNDLE_FORMAT
    assert bundle["local"]["node_id"] == PEER_ID
    assert bundle["peer"]["node_id"] == LOCAL_ID
    assert bundle["local"]["peer_ip"] == "192.168.10.11"
    assert bundle["peer"]["peer_ip"] == "192.168.10.12"

    imported = ha_panel.parse_peer_bundle(text)
    assert imported.local == settings.peer
    assert imported.peer == settings.local
    assert imported.cluster == settings.cluster

    with pytest.raises(ValidationError):
        ha_panel.parse_peer_bundle("{}")
    tampered = copy.deepcopy(bundle)
    tampered["cluster"]["vip"] = tampered["local"]["physical_ip"]
    with pytest.raises(ValidationError):
        ha_panel.parse_peer_bundle(tampered)


# -------------------------------------------------------------- Routen, Login, CSRF

def test_ha_routes_require_login(panel, client):
    for path in ("/ha", "/ha/config", "/ha/peer-bundle"):
        response = client.get(path)
        assert response.status_code == 302
        assert "/login" in response.headers["Location"]
    response = client.post("/ha/enable", data={})
    assert response.status_code == 401
    assert "Nicht angemeldet" in response.get_data(as_text=True)


def test_ha_actions_require_csrf(admin_client, panel, monkeypatch):
    called = []

    def fake_call(*args, **kwargs):  # darf ohne gültiges CSRF nie laufen
        called.append(args)
        return {}

    monkeypatch.setattr(ha_ipc, "call", fake_call)
    for path in ("/ha/enable", "/ha/disable", "/ha/switch", "/ha/reload", "/ha/probe-now"):
        response = admin_client.post(path, data={})
        assert response.status_code == 400
    assert admin_client.post("/ha/maintenance", data={"active": "on"}).status_code == 400
    assert admin_client.post("/ha/config", data=sample_form()).status_code == 400
    assert admin_client.post("/ha/import", data={"bundle": "{}"}).status_code == 400
    assert called == []
    assert not panel.HA_CONFIG_DIR.exists()


# --------------------------------------------------------------------- Konfig-UI

def test_config_form_save_writes_files_and_keeps_revision(admin_client, panel):
    add_client(panel)
    response = save_form(admin_client)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/ha/config")

    node, cluster = ha_panel.read_config_files(panel.HA_CONFIG_DIR)
    assert node.node_id == LOCAL_ID and node.peer_node_id == PEER_ID
    assert cluster.revision == 1 and cluster.devices == (DEVICE,)
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings"))
    assert stored.local == node and stored.cluster == cluster

    page = admin_client.get("/ha/config").get_data(as_text=True)
    assert "HA-Konfiguration gespeichert (Revision 1)" in page
    assert "value='51'" in page and "value='192.168.10.200'" in page
    assert "expected_revision" in page and "value='1'" in page

    # Unveränderte Inhalte: kein Bump, keine neuen Bytes
    before = {name: (panel.HA_CONFIG_DIR / name).read_bytes()
              for name in ("node.json", "cluster.json")}
    response = save_form(admin_client, expected_revision="1")
    assert response.status_code == 302
    page = admin_client.get(response.headers["Location"]).get_data(as_text=True)
    assert "Keine Änderungen" in page
    assert ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1].revision == 1
    for name, data in before.items():
        assert (panel.HA_CONFIG_DIR / name).read_bytes() == data

    # Cluster-Feld ändern -> Revision 2 und neue cluster.json
    response = save_form(admin_client, vrid="52", expected_revision="1")
    assert response.status_code == 302
    assert ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1].revision == 2
    page = admin_client.get(response.headers["Location"]).get_data(as_text=True)
    assert "Revision 2" in page

    # Nur Node-Feld ändern -> Revision bleibt (VRID bleibt auf dem neuen Wert 52)
    response = save_form(admin_client, local_base_priority="149", vrid="52",
                         expected_revision="2")
    assert response.status_code == 302
    node, cluster = ha_panel.read_config_files(panel.HA_CONFIG_DIR)
    assert node.base_priority == 149
    assert cluster.revision == 2


def test_config_validation_error_keeps_old_files(admin_client, panel):
    add_client(panel)
    page = admin_client.get("/ha/config").get_data(as_text=True)
    assert "Noch keine" not in page  # Formular ist da
    assert "Diese Node" in page and "Gegen-Node" in page and "Peer-Paket" in page

    response = save_form(admin_client, vip="192.168.10.11")
    assert response.status_code == 400
    body = response.get_data(as_text=True)
    assert "Konfiguration nicht gespeichert" in body
    assert "vip" in body.lower()
    assert not (panel.HA_CONFIG_DIR / "node.json").exists()
    assert panel.get_setting("ha_settings") == ""

    assert save_form(admin_client).status_code == 302
    before = {name: (panel.HA_CONFIG_DIR / name).read_bytes()
              for name in ("node.json", "cluster.json")}
    response = save_form(admin_client, vip="192.168.10.12", expected_revision="1")
    assert response.status_code == 400
    body = response.get_data(as_text=True)
    assert "Peer" in body
    assert "value='192.168.10.12'" in body  # eingegebene Werte bleiben stehen
    for name, data in before.items():
        assert (panel.HA_CONFIG_DIR / name).read_bytes() == data
    assert ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1].revision == 1


def test_config_revision_conflict_is_rejected(admin_client, panel):
    add_client(panel)
    assert save_form(admin_client).status_code == 302
    response = save_form(admin_client, vrid="52", expected_revision="0")
    assert response.status_code == 409
    body = response.get_data(as_text=True)
    assert "zwischenzeitlich geändert" in body
    assert ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1].revision == 1
    assert ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1].vrid == 51
    # Mit korrekter erwarteter Revision klappt es
    response = save_form(admin_client, vrid="52", expected_revision="1")
    assert response.status_code == 302
    assert ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1].revision == 2


def test_existing_agent_files_are_prefilled_when_db_settings_are_missing(admin_client, panel):
    add_client(panel)
    settings = sample_settings()
    ha_panel.write_config_files(panel.HA_CONFIG_DIR, settings)
    page = admin_client.get("/ha/config").get_data(as_text=True)
    assert "Vorhandene Agent-Dateien gefunden" in page
    assert "value='192.168.10.11'" in page
    assert "value='192.168.10.12'" in page
    assert "value='192.168.10.200'" in page
    assert "value='1'" in page  # expected_revision aus cluster.json
    # Speichern mit den vorbelegten Werten übernimmt die Dateien ohne Bump
    response = save_form(admin_client, expected_revision="1")
    assert response.status_code == 302
    assert ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1].revision == 1
    assert ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings")).local == settings.local


def test_device_add_and_remove_bump_revision_and_update_cluster(admin_client, panel, monkeypatch):
    add_client(panel)
    assert save_form(admin_client).status_code == 302
    monkeypatch.setattr(panel, "apply_rules", lambda *a, **k: None)
    monkeypatch.setattr(panel, "sample_counters", lambda: None)
    assert panel.read_list() == [DEVICE]

    response = admin_client.post("/add", data={"csrf_token": csrf(admin_client), "ip": "192.168.10.51"})
    assert response.status_code == 302
    assert panel.read_list() == [DEVICE, "192.168.10.51"]
    cluster = ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1]
    assert cluster.devices == (DEVICE, "192.168.10.51")
    assert cluster.revision == 2
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings"))
    assert stored.cluster == cluster

    # Ein Gerät, das die physische Node-IP ist, wird direkt abgelehnt
    # (parse_client_ip kennt die reservierten HA-Adressen).
    response = admin_client.post("/add", data={"csrf_token": csrf(admin_client), "ip": "192.168.10.11"})
    assert response.status_code == 400
    assert b"reserviert" in response.data
    assert panel.read_list() == [DEVICE, "192.168.10.51"]
    assert ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1].revision == 2

    response = admin_client.post("/del", data={"csrf_token": csrf(admin_client),
                                               "ip": "192.168.10.51", "confirm": "yes"})
    assert response.status_code == 302
    assert panel.read_list() == [DEVICE]
    cluster = ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1]
    assert cluster.devices == (DEVICE,) and cluster.revision == 3


def test_device_change_without_ha_settings_touches_nothing(admin_client, panel, monkeypatch):
    monkeypatch.setattr(panel, "apply_rules", lambda *a, **k: None)
    monkeypatch.setattr(panel, "sample_counters", lambda: None)
    response = admin_client.post("/add", data={"csrf_token": csrf(admin_client), "ip": "192.168.10.51"})
    assert response.status_code == 302
    assert panel.read_list() == ["192.168.10.51"]
    assert not panel.HA_CONFIG_DIR.exists()
    assert panel.get_setting("ha_settings") == ""


# ------------------------------------------------------------------------ Status

def test_status_page_shows_all_fields_and_last_probe(admin_client, panel, monkeypatch):
    add_client(panel)
    settings = write_sample_ha(panel)
    status = fake_agent_status(settings)
    calls = []

    def fake_call(socket_path, command, args=None, *, timeout=None):
        calls.append((socket_path, command, args, timeout))
        assert command == "status"
        return copy.deepcopy(status)

    monkeypatch.setattr(ha_ipc, "call", fake_call)
    response = admin_client.get("/ha")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    for expected in ("RUNNING", "MASTER", "healthy", "192.168.10.200", "50", "51",
                     "12.5 ms", "Timeout", "keepalived fehlt", "Zeitüberschreitung",
                     "BACKUP → MASTER", "Panel und Agent sind synchron",
                     "HA aktivieren", "HA deaktivieren", "Wartung starten",
                     "Konfiguration neu laden", "Probe jetzt auslösen"):
        assert expected in body, expected
    assert calls and calls[0][0] == panel.HA_SOCKET and calls[0][3] == panel.HA_IPC_TIMEOUT

    # Der zuletzt bekannte Status wurde in der Panel-DB abgelegt.
    cached = json.loads(panel.get_setting("ha_last_status"))
    assert cached["status"]["config_hash"] == status["config_hash"]

    # Master + healthy + keine Schonfrist -> Wechsel-Button ist aktiv.
    switch = re.search(r"<form method=post action='/ha/switch'[^>]*>.*?</form>", body, re.S)
    assert switch is not None and " disabled" not in switch.group(0)

    # unhealthy -> Button deaktiviert, Agent bleibt maßgeblich
    status["health"]["state"] = "unhealthy"
    body = admin_client.get("/ha").get_data(as_text=True)
    switch = re.search(r"<form method=post action='/ha/switch'[^>]*>.*?</form>", body, re.S)
    assert switch is not None and " disabled" in switch.group(0)

    # Wartung aktiv -> "Wartung beenden"
    status["maintenance"] = True
    body = admin_client.get("/ha").get_data(as_text=True)
    assert "Wartung beenden" in body and 'name=\'active\' value=\'off\'' in body


def test_status_page_handles_unreachable_agent_and_keeps_last_known_data(admin_client, panel, monkeypatch):
    add_client(panel)
    settings = write_sample_ha(panel)
    status = fake_agent_status(settings)
    mode = {"up": True}

    def fake_call(socket_path, command, args=None, *, timeout=None):
        if not mode["up"]:
            raise IpcClientError("Agent nicht erreichbar: [Errno 2] No such file or directory",
                                 code="ipc_error")
        return copy.deepcopy(status)

    monkeypatch.setattr(ha_ipc, "call", fake_call)

    # noch nie erreichbar -> Fehler, aber Seite rendert
    mode["up"] = False
    body = admin_client.get("/ha").get_data(as_text=True)
    assert "Agent nicht erreichbar" in body
    assert "Keine Statusdaten verfügbar" in body
    assert "Panel und Agent sind synchron" not in body

    # einmal erreichbar -> Status wird gespeichert
    mode["up"] = True
    body = admin_client.get("/ha").get_data(as_text=True)
    assert "RUNNING" in body and "Agent nicht erreichbar" not in body

    # danach weg -> Fehler + letzte bekannte Daten
    mode["up"] = False
    response = admin_client.get("/ha")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Agent nicht erreichbar" in body
    assert "zuletzt bekannte Stand" in body
    assert "RUNNING" in body and "MASTER" in body and "192.168.10.200" in body
    assert "Panel und Agent sind synchron" not in body

    # Aktion bei totem Agenten: Fehlermeldung, kein 500
    response = admin_client.post("/ha/enable", data={"csrf_token": csrf(admin_client)},
                                 follow_redirects=True)
    assert response.status_code == 200
    assert "Agent nicht erreichbar" in response.get_data(as_text=True)


def test_status_page_without_any_config(admin_client, panel, monkeypatch):
    monkeypatch.setattr(ha_ipc, "call", lambda *a, **k: (_ for _ in ()).throw(
        IpcClientError("Agent nicht erreichbar: kein Socket", code="ipc_error")))
    body = admin_client.get("/ha").get_data(as_text=True)
    assert "keine HA-Konfiguration gespeichert" in body
    assert "HA-Konfiguration bearbeiten" in body
    assert "Agent nicht erreichbar" in body


@pytest.mark.parametrize(
    "path,data,command,args",
    [
        ("/ha/enable", {}, "enable", {}),
        ("/ha/disable", {}, "disable", {}),
        ("/ha/maintenance", {"active": "on"}, "maintenance", {"active": True}),
        ("/ha/maintenance", {"active": "off"}, "maintenance", {"active": False}),
        ("/ha/switch", {}, "switch", {}),
        ("/ha/reload", {}, "reload", {}),
        ("/ha/probe-now", {}, "probe_now", {}),
    ],
)
def test_every_action_posts_its_ipc_command(admin_client, panel, monkeypatch,
                                              path, data, command, args):
    calls = []

    def fake_call(socket_path, command_name, command_args=None, *, timeout=None):
        calls.append((socket_path, command_name, command_args, timeout))
        if command_name == "status":
            return {"operating": "RUNNING", "enabled": True, "maintenance": False,
                    "errors": {}, "health": {}, "priority": {}, "cluster": {}}
        return {"ok": True}

    monkeypatch.setattr(ha_ipc, "call", fake_call)
    payload = dict(data)
    payload["csrf_token"] = csrf(admin_client)
    response = admin_client.post(path, data=payload, follow_redirects=True)
    assert response.status_code == 200
    commands = [call for call in calls if call[1] != "status"]
    assert commands == [(panel.HA_SOCKET, command, args, panel.HA_IPC_TIMEOUT)]
    assert "Agent nicht erreichbar" not in response.get_data(as_text=True)


def test_action_shows_invalid_state_message_from_agent(admin_client, panel, monkeypatch):
    def fake_call(socket_path, command, args=None, *, timeout=None):
        if command == "status":
            return {"operating": "RUNNING", "enabled": True, "maintenance": False,
                    "observed_role": "BACKUP", "health": {"state": "healthy"},
                    "errors": {}, "priority": {}, "cluster": {}}
        raise IpcClientError("Manueller Wechsel ist nur auf der aktuellen Master-Node möglich.",
                             code="invalid_state")

    monkeypatch.setattr(ha_ipc, "call", fake_call)
    response = admin_client.post("/ha/switch", data={"csrf_token": csrf(admin_client)},
                                 follow_redirects=True)
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "invalid_state" in body
    assert "nur auf der aktuellen Master-Node möglich" in body


def test_action_rejects_invalid_maintenance_value(admin_client, panel, monkeypatch):
    called = []

    def fake_call(socket_path, command, args=None, *, timeout=None):
        called.append(command)
        return {}

    monkeypatch.setattr(ha_ipc, "call", fake_call)
    response = admin_client.post("/ha/maintenance",
                                 data={"csrf_token": csrf(admin_client), "active": "vielleicht"},
                                 follow_redirects=True)
    assert response.status_code == 200
    assert "Ungültiger Wartungswert" in response.get_data(as_text=True)
    assert all(command == "status" for command in called)  # kein maintenance-Befehl an den Agenten


# ------------------------------------------------------------------- Peer-Paket

def test_peer_bundle_download_and_import_on_other_node(admin_client, panel):
    add_client(panel)
    assert save_form(admin_client).status_code == 302

    response = admin_client.get("/ha/peer-bundle")
    assert response.status_code == 200
    assert response.mimetype == "application/json"
    assert "attachment" in response.headers["Content-Disposition"]
    bundle = json.loads(response.get_data(as_text=True))
    assert bundle["local"]["node_id"] == PEER_ID
    assert bundle["peer"]["node_id"] == LOCAL_ID
    assert bundle["cluster"]["revision"] == 1

    # Gegen-Node simulieren: deren Panel hat noch keine Settings/Dateien.
    panel.set_setting("ha_settings", "")
    for name in ("node.json", "cluster.json"):
        (panel.HA_CONFIG_DIR / name).unlink()
    response = admin_client.post(
        "/ha/import",
        data={"csrf_token": csrf(admin_client), "bundle": json.dumps(bundle)},
        follow_redirects=True,
    )
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Peer-Paket übernommen (Revision 1)" in body
    node, cluster = ha_panel.read_config_files(panel.HA_CONFIG_DIR)
    assert node.node_id == PEER_ID
    assert node.physical_ip == "192.168.10.12"
    assert node.peer_ip == "192.168.10.11"
    assert node.peer_node_id == LOCAL_ID
    assert cluster.revision == 1 and cluster.devices == (DEVICE,)
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings"))
    assert stored.local == node and stored.peer.node_id == LOCAL_ID


def test_peer_bundle_import_accepts_upload_and_rejects_garbage(admin_client, panel):
    add_client(panel)
    assert save_form(admin_client).status_code == 302
    bundle = admin_client.get("/ha/peer-bundle").get_data()

    import io
    response = admin_client.post(
        "/ha/import",
        data={"csrf_token": csrf(admin_client), "bundle_file": (io.BytesIO(bundle), "peer.json")},
        content_type="multipart/form-data", follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Peer-Paket übernommen" in response.get_data(as_text=True)

    before = (panel.HA_CONFIG_DIR / "cluster.json").read_bytes()
    response = admin_client.post(
        "/ha/import",
        data={"csrf_token": csrf(admin_client), "bundle": "{}"},
    )
    assert response.status_code == 400
    assert "Peer-Paket" in response.get_data(as_text=True)
    assert (panel.HA_CONFIG_DIR / "cluster.json").read_bytes() == before

    response = admin_client.post(
        "/ha/import",
        data={"csrf_token": csrf(admin_client), "bundle": ""},
    )
    assert response.status_code == 400
    assert "Bitte ein Peer-Paket" in response.get_data(as_text=True)


def test_save_rolls_back_files_on_db_error_when_settings_come_from_files(
    admin_client, panel, monkeypatch
):
    # Datei-Quelle: Es gibt node.json/cluster.json, aber keinen DB-Eintrag.
    original = sample_settings()
    ha_panel.write_config_files(panel.HA_CONFIG_DIR, original)
    assert panel.get_setting("ha_settings", "") == ""
    before = {
        name: (panel.HA_CONFIG_DIR / name).read_bytes()
        for name in ("node.json", "cluster.json")
    }

    def failing_set(key, value):
        raise sqlite3.Error("database is locked")

    monkeypatch.setattr(panel, "set_setting", failing_set)
    response = save_form(
        admin_client,
        local_tunnel_file="/etc/awg-lan-panel/other.conf",
        vrid="52",
        expected_revision="1",
    )
    assert response.status_code == 500
    assert "Datenbank" in response.get_data(as_text=True)
    for name, data in before.items():
        assert (panel.HA_CONFIG_DIR / name).read_bytes() == data
    assert panel.get_setting("ha_settings", "") == ""


def test_import_rolls_back_files_on_db_error(admin_client, panel, monkeypatch):
    add_client(panel)
    assert save_form(admin_client).status_code == 302
    before = {
        name: (panel.HA_CONFIG_DIR / name).read_bytes()
        for name in ("node.json", "cluster.json")
    }
    stored_before = panel.get_setting("ha_settings", "")
    bundle = ha_panel.peer_bundle_json(sample_settings(vrid="53"))

    def failing_set(key, value):
        raise sqlite3.Error("database is locked")

    monkeypatch.setattr(panel, "set_setting", failing_set)
    response = admin_client.post(
        "/ha/import",
        data={"csrf_token": csrf(admin_client), "bundle": bundle},
    )
    assert response.status_code == 400
    assert "konnte nicht gespeichert werden" in response.get_data(as_text=True)
    for name, data in before.items():
        assert (panel.HA_CONFIG_DIR / name).read_bytes() == data
    assert panel.get_setting("ha_settings", "") == stored_before


def test_import_db_error_removes_newly_created_files(admin_client, panel, monkeypatch):
    bundle = ha_panel.peer_bundle_json(sample_settings())

    def failing_set(key, value):
        raise sqlite3.Error("database is locked")

    monkeypatch.setattr(panel, "set_setting", failing_set)
    response = admin_client.post(
        "/ha/import",
        data={"csrf_token": csrf(admin_client), "bundle": bundle},
    )
    assert response.status_code == 400
    for name in ("node.json", "cluster.json"):
        assert not (panel.HA_CONFIG_DIR / name).exists()
    assert panel.get_setting("ha_settings", "") == ""


def test_peer_bundle_without_settings_redirects_to_config(admin_client, panel):
    response = admin_client.get("/ha/peer-bundle")
    assert response.status_code == 302
    body = admin_client.get(response.headers["Location"]).get_data(as_text=True)
    assert "Peer-Paket nicht verfügbar" in body


# ------------------------------------------------------- echter Agent-Kern + Panel

def test_panel_saved_files_are_read_by_real_agent_and_revision_is_adopted(
    admin_client, panel, tmp_path, monkeypatch
):
    add_client(panel)
    assert save_form(admin_client).status_code == 302
    saved = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings"))

    agent, _runner = make_real_agent(panel, tmp_path)
    assert agent.node == saved.local and agent.cluster == saved.cluster
    assert agent.tick(1000.0) is False
    assert agent.last_errors["config"] is None
    status = agent.status(1000.0)
    assert status["config_hash"] == saved.cluster.config_hash()
    assert status["cluster"]["revision"] == 1
    assert status["cluster"]["vip"] == "192.168.10.200"
    assert status["health"]["state"] == "unknown"

    # Gesund werden lassen; eine reine VRID-Revision setzt Health NICHT
    # zurück (nur probe-relevante Änderungen tun das – S5).
    assert agent.record_probe_round(healthy_round(1000.0)).value == "unknown"
    assert agent.record_probe_round(healthy_round(1001.0)).value == "healthy"
    response = save_form(admin_client, vrid="52", expected_revision="1")
    assert response.status_code == 302
    assert agent.tick(1002.0) is True
    assert agent.cluster.revision == 2 and agent.cluster.vrid == 52
    assert agent.state.health.state.value == "healthy"
    assert agent.last_errors["config"] is None
    assert agent.status(1002.0)["config_hash"] == \
        ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings")).cluster.config_hash()

    # Geräteänderung über /add -> Revision 3 in cluster.json, Agent übernimmt
    # sie ebenfalls ohne Health-Reset (Geräte sind nicht probe-relevant).
    monkeypatch.setattr(panel, "apply_rules", lambda *a, **k: None)
    monkeypatch.setattr(panel, "sample_counters", lambda: None)
    assert agent.record_probe_round(healthy_round(1002.0)).value == "healthy"
    assert agent.record_probe_round(healthy_round(1002.5)).value == "healthy"
    response = admin_client.post("/add", data={"csrf_token": csrf(admin_client),
                                                "ip": "192.168.10.51"})
    assert response.status_code == 302
    cluster = ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1]
    assert cluster.revision == 3 and cluster.devices == (DEVICE, "192.168.10.51")
    assert agent.tick(1003.0) is True
    assert agent.cluster.revision == 3
    assert agent.cluster.devices == (DEVICE, "192.168.10.51")
    assert agent.state.health.state.value == "healthy"
    assert agent.last_errors["config"] is None

    status = agent.status(1003.0)
    assert status["config_hash"] == cluster.config_hash()
    assert status["cluster"]["revision"] == 3

    # Über /del wieder zurück -> Revision 4, auch das übernimmt der Agent.
    response = admin_client.post("/del", data={"csrf_token": csrf(admin_client),
                                               "ip": "192.168.10.51", "confirm": "yes"})
    assert response.status_code == 302
    assert agent.tick(1004.0) is True
    assert agent.cluster.revision == 4 and agent.cluster.devices == (DEVICE,)

    # Probe-relevante Änderung (probe_timeout) setzt Health dagegen zurück.
    response = save_form(admin_client, probe_timeout="2.5", expected_revision="4")
    assert response.status_code == 302
    assert agent.tick(1005.0) is True
    assert agent.cluster.revision == 5
    assert agent.state.health.state.value == "unknown"


def test_real_agent_status_is_rendered_and_actions_reach_its_handle_command(
    admin_client, panel, tmp_path, monkeypatch
):
    add_client(panel)
    assert save_form(admin_client).status_code == 302
    agent, _runner = make_real_agent(panel, tmp_path)
    calls = []

    def fake_call(socket_path, command, args=None, *, timeout=None):
        calls.append((command, args))
        return agent.handle_command(command, args or {}, now=1000.0)

    monkeypatch.setattr(ha_ipc, "call", fake_call)

    body = admin_client.get("/ha").get_data(as_text=True)
    assert "DISABLED" in body  # HA ist standardmäßig aus
    assert "Panel und Agent sind synchron" in body
    assert "value='192.168.10.200'" not in body  # Konfigwerte stehen im Konfigformular
    assert "192.168.10.200" in body

    token = csrf(admin_client)
    response = admin_client.post("/ha/enable", data={"csrf_token": token}, follow_redirects=True)
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "HA aktiviert." in body
    assert agent.state.admin.enabled is True
    assert "RUNNING" in body

    response = admin_client.post("/ha/maintenance",
                                 data={"csrf_token": token, "active": "on"},
                                 follow_redirects=True)
    assert response.status_code == 200
    assert agent.state.admin.maintenance is True
    assert "MAINTENANCE" in response.get_data(as_text=True)
    # Im Wartungsmodus lehnt der echte Agent einen Wechsel ab -> invalid_state
    response = admin_client.post("/ha/switch", data={"csrf_token": token},
                                 follow_redirects=True)
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "invalid_state" in body

    response = admin_client.post("/ha/disable", data={"csrf_token": token},
                                 follow_redirects=True)
    assert response.status_code == 200
    assert agent.state.admin.enabled is False
    assert agent.state.admin.maintenance is False
    assert calls[-1][0] == "status"  # nach der Aktion lädt die Seite den Status neu


def test_reload_command_applies_changed_files_to_real_agent(admin_client, panel, tmp_path, monkeypatch):
    add_client(panel)
    assert save_form(admin_client).status_code == 302
    agent, _runner = make_real_agent(panel, tmp_path)

    # Dateien am Panel vorbei ändern (z. B. manuell), dann reload über die Oberfläche.
    changed = sample_form(vrid="53", expected_revision="1")
    new_settings = ha_panel.form_to_settings(changed, devices=[DEVICE],
                                             previous_cluster=agent.cluster)
    assert new_settings.cluster.revision == 2
    ha_panel.write_config_files(panel.HA_CONFIG_DIR, new_settings)

    def fake_call(socket_path, command, args=None, *, timeout=None):
        return agent.handle_command(command, args or {}, now=1000.0)

    monkeypatch.setattr(ha_ipc, "call", fake_call)
    response = admin_client.post("/ha/reload", data={"csrf_token": csrf(admin_client)},
                                 follow_redirects=True)
    assert response.status_code == 200
    assert "Konfiguration neu geladen." in response.get_data(as_text=True)
    assert agent.cluster.revision == 2 and agent.cluster.vrid == 53
    assert "Revision 2" in response.get_data(as_text=True)


# ------------------------------------------------------------------ Packaging

def test_ha_panel_default_form_values_prefill():
    values = ha_panel.default_form_values(
        lan_interface="enp1s0",
        tunnel_interface="awglan",
        tunnel_file="/etc/x.conf",
        lan_cidr="192.168.10.0/24",
        probe_url="https://example.test/health",
    )
    assert values["local_lan_interface"] == "enp1s0"
    assert values["local_base_priority"] == "150"
    assert values["peer_base_priority"] == "100"
    assert values["peer_tunnel_file"] == "/etc/x.conf"
    assert values["vrid"] == "51"
    assert values["probe_targets"] == "https://example.test/health"
    assert values["auto_return"] == "1"
    assert values["expected_revision"] == "0"


def test_ha_panel_form_values_from_files_derive_peer():
    node = ha_panel.NodeConfig.from_dict({
        "node_id": LOCAL_ID,
        "physical_ip": "192.168.10.11",
        "lan_interface": "enp1s0",
        "tunnel_interface": "awglan",
        "tunnel_file": "/etc/awg-lan-panel/awglan.conf",
        "base_priority": 150,
        "lan_cidr": "192.168.10.0/24",
        "peer_ip": "192.168.10.12",
        "peer_node_id": PEER_ID,
    })
    cluster = ha_panel.ClusterConfig.from_dict({
        "cluster_id": CLUSTER_ID,
        "revision": 3,
        "vip": "192.168.10.200",
        "vrid": 51,
        "devices": [DEVICE],
        "probe_targets": [{"url": PROBE_URL, "expect_contains": "ok"}],
        "probe_interval": 1.0,
        "probe_timeout": 1.5,
        "probe_fall": 2,
        "probe_rise": 2,
        "advert_int": 1.0,
        "switch_hold_seconds": 15.0,
        "auto_return": False,
    })
    values = ha_panel.form_values_from_files(node, cluster)
    assert values["local_physical_ip"] == "192.168.10.11"
    assert values["peer_node_id"] == PEER_ID
    assert values["peer_physical_ip"] == "192.168.10.12"
    # Fehlende Gegen-Node-Felder werden mit lokalen Werten vorbelegt.
    assert values["peer_tunnel_file"] == node.tunnel_file
    assert values["peer_base_priority"] == "100"  # Gegenrichtung der lokalen 150
    assert values["auto_return"] == ""
    assert values["expected_revision"] == "3"


# ------------------------------------------------------- VIP-Pool (Feature C4)

def test_config_form_accepts_optional_vip_pool(admin_client, panel):
    response = save_form(admin_client, vip_pool_start="192.168.10.201",
                         vip_pool_end="192.168.10.205")
    assert response.status_code == 302
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings", ""))
    assert stored.vip_pool is not None
    assert (stored.vip_pool.start, stored.vip_pool.end) == ("192.168.10.201", "192.168.10.205")
    values = ha_panel.form_values(stored)
    assert values["vip_pool_start"] == "192.168.10.201"
    body = admin_client.get("/ha/config").get_data(as_text=True)
    assert "ha-vip-suggestions" in body
    assert "<option value='192.168.10.202'>" in body  # Kandidat aus dem Pool


def test_config_form_rejects_half_set_or_invalid_vip_pool(admin_client, panel):
    response = save_form(admin_client, vip_pool_start="192.168.10.201")
    assert response.status_code == 400
    assert "beide gesetzt" in response.get_data(as_text=True)
    response = save_form(admin_client, vip_pool_start="192.168.10.210",
                         vip_pool_end="192.168.10.201")
    assert response.status_code == 400
    assert "vip_pool" in response.get_data(as_text=True)


def test_config_form_without_pool_shows_no_suggestions(admin_client, panel):
    write_sample_ha(panel)
    body = admin_client.get("/ha/config").get_data(as_text=True)
    assert "ha-vip-suggestions" not in body
    assert "list='ha-vip-suggestions'" not in body


def test_config_form_with_exhausted_pool_shows_no_suggestions(admin_client, panel):
    # Der Pool enthält nur ausgeschlossene Adressen (Node/Peer/VIP/Geräte).
    write_sample_ha(panel)
    save_form(admin_client, vip_pool_start="192.168.10.200",
              vip_pool_end="192.168.10.200")
    body = admin_client.get("/ha/config").get_data(as_text=True)
    assert "ha-vip-suggestions" not in body


def test_config_form_caps_suggestions_at_eight(admin_client, panel):
    save_form(admin_client, vip_pool_start="192.168.10.201",
              vip_pool_end="192.168.10.230")
    body = admin_client.get("/ha/config").get_data(as_text=True)
    options = re.findall(r"<option value='([^']+)'></option>", body)
    assert 0 < len(options) <= 8


# ---------------------------------------------- Automatischer Panel-Abgleich

SYNC_SECRET = "test-sync-secret"


def sync_payload(
    panel,
    cluster,
    *,
    ts: int | None = None,
    secret: str = SYNC_SECRET,
    mac_override: str | None = None,
) -> dict:
    """Baut einen gültig signierten /ha/sync-Payload (wie _ha_push_sync)."""
    cluster_raw = cluster.to_dict() if hasattr(cluster, "to_dict") else dict(cluster)
    ts_value = int(time.time()) if ts is None else ts
    canonical = json.dumps(
        {"cluster": cluster_raw, "ts": ts_value},
        separators=(",", ":"), sort_keys=True, ensure_ascii=False,
    ).encode("utf-8")
    mac = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {"cluster": cluster_raw, "ts": ts_value, "mac": mac_override or mac}


def _sync_post(client, payload, *, remote="192.168.10.12", content_type=True):
    kwargs = {"json": payload} if content_type else {"data": json.dumps(payload)}
    return client.post("/ha/sync", environ_base={"REMOTE_ADDR": remote}, **kwargs)


def _mute_sync_io(panel, monkeypatch):
    """Ersetzt Regel-/Netz-IO, damit Sync-Tests nur die Logik prüfen."""
    monkeypatch.setattr(panel, "sample_counters", lambda: None)
    monkeypatch.setattr(panel, "apply_rules", lambda ips=None, **kw: None)
    monkeypatch.setattr(panel, "_write_legacy", lambda ips: None)
    monkeypatch.setattr(panel, "_write_tunnel_conf", lambda text: None)

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(panel.urllib.request, "urlopen", lambda *a, **k: FakeResponse())
    return FakeResponse


def test_ha_sync_rejects_without_shared_secret(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel)
    monkeypatch.delenv("PANEL_SYNC_SECRET", raising=False)
    monkeypatch.delenv("PANEL_SECRET", raising=False)
    payload = sync_payload(panel, settings.cluster)
    response = _sync_post(admin_client, payload)
    assert response.status_code == 403
    # Ohne Secret sendet der Sender auch nichts (fail-closed).
    calls = []
    monkeypatch.setattr(panel.urllib.request, "urlopen", lambda *a, **k: calls.append(1))
    panel._ha_push_sync(settings)
    assert calls == []


def test_ha_sync_rejects_bad_signature_and_wrong_cluster(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel)
    _mute_sync_io(panel, monkeypatch)
    # Fremde Absender-IP ist mit gültiger Signatur KEIN Grund mehr für 403
    # (hinter Port-Mappings bricht die IP-Prüfung ohnehin).
    ok = _sync_post(admin_client, sync_payload(panel, settings.cluster), remote="192.168.10.99")
    assert ok.status_code == 200
    # Falsche Signatur -> 403.
    bad_mac = _sync_post(
        admin_client, sync_payload(panel, settings.cluster, mac_override="0" * 64)
    )
    assert bad_mac.status_code == 403
    # Falsche Cluster-ID -> 403.
    foreign_cluster = panel.ClusterConfig.from_dict(
        {**settings.cluster.to_dict(), "cluster_id": "f" * 32}
    )
    wrong_cluster = _sync_post(admin_client, sync_payload(panel, foreign_cluster))
    assert wrong_cluster.status_code == 403
    # Zu alter Zeitstempel -> 403.
    stale = _sync_post(admin_client, sync_payload(panel, settings.cluster, ts=int(time.time()) - 3600))
    assert stale.status_code == 403
    # Kaputte Struktur -> 400.
    malformed = _sync_post(admin_client, {"cluster": {}, "ts": "x", "mac": "x"})
    assert malformed.status_code == 400
    # Kein JSON-Content-Type -> 400.
    no_ct = _sync_post(
        admin_client,
        sync_payload(panel, settings.cluster),
        content_type=False,
    )
    assert no_ct.status_code == 400


def test_ha_sync_adopts_newer_device_list(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel, devices=(DEVICE,))
    add_client(panel)
    _mute_sync_io(panel, monkeypatch)
    new_cluster = settings.cluster.with_devices(
        (DEVICE, "192.168.10.60"), settings.cluster.revision + 1
    )
    response = _sync_post(admin_client, sync_payload(panel, new_cluster))
    assert response.status_code == 200
    assert response.get_json()["adopted"] is True
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings", ""))
    assert list(stored.cluster.devices) == [DEVICE, "192.168.10.60"]
    assert stored.cluster.revision == settings.cluster.revision + 1
    assert panel.read_list() == [DEVICE, "192.168.10.60"]


def test_ha_sync_ignores_equal_or_older_revision(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel)
    add_client(panel)
    _mute_sync_io(panel, monkeypatch)
    # Ältere Revision -> abgelehnt.
    assert save_form(admin_client, expected_revision=str(settings.cluster.revision)).status_code == 302
    response = _sync_post(admin_client, sync_payload(panel, settings.cluster))
    assert response.status_code == 200
    assert response.get_json()["adopted"] is False
    assert panel.read_list() == [DEVICE]
    # Kleinere Geräteliste bei älterer/kleinerer Revision -> abgelehnt
    # (Tie-Break: die größere Liste gewinnt, siehe nächster Test).
    tie = panel.ClusterConfig.from_dict(
        {**settings.cluster.to_dict(), "devices": ["192.168.10.40"]}
    )
    response = _sync_post(admin_client, sync_payload(panel, tie))
    assert response.get_json()["adopted"] is False
    assert panel.read_list() == [DEVICE]


def test_ha_sync_tie_break_adopts_greater_device_list(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel, devices=(DEVICE,))
    add_client(panel)
    _mute_sync_io(panel, monkeypatch)
    # Gleiche Revision, aber lexikografisch größere Geräteliste: deterministisch
    # übernehmen und Revision um eins erhöhen (kein Ping-Pong).
    tie = panel.ClusterConfig.from_dict(
        {**settings.cluster.to_dict(), "devices": ["192.168.10.60"]}
    )
    response = _sync_post(admin_client, sync_payload(panel, tie))
    assert response.status_code == 200
    assert response.get_json()["adopted"] is True
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings", ""))
    assert list(stored.cluster.devices) == ["192.168.10.60"]
    assert stored.cluster.revision == settings.cluster.revision + 1


def test_ha_sync_adopts_higher_revision_with_same_devices(admin_client, panel, monkeypatch):
    # W6: gleiche Geräte + höhere Revision -> Revision nachziehen, ohne Regeln
    # anzufassen (dauerhafte "nicht synchron"-Drift beheben).
    settings = write_sample_ha(panel, devices=(DEVICE,))
    add_client(panel)
    applied: list[list] = []
    _mute_sync_io(panel, monkeypatch)
    monkeypatch.setattr(panel, "apply_rules", lambda ips=None, **kw: applied.append(list(ips or [])))
    newer = panel.ClusterConfig.from_dict(
        {**settings.cluster.to_dict(), "revision": settings.cluster.revision + 3}
    )
    response = _sync_post(admin_client, sync_payload(panel, newer))
    assert response.status_code == 200
    assert response.get_json()["adopted"] is True
    assert applied == []
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings", ""))
    assert stored.cluster.revision == settings.cluster.revision + 3


def test_ha_sync_adopts_cluster_changes(admin_client, panel, monkeypatch):
    # W7: der Payload trägt die volle Cluster-Konfiguration (z. B. neuer
    # probe_timeout), nicht nur Geräteliste/Revision.
    settings = write_sample_ha(panel, devices=(DEVICE,))
    add_client(panel)
    _mute_sync_io(panel, monkeypatch)
    newer = panel.ClusterConfig.from_dict(
        {**settings.cluster.to_dict(),
         "revision": settings.cluster.revision + 1,
         "probe_timeout": 2.5}
    )
    response = _sync_post(admin_client, sync_payload(panel, newer))
    assert response.status_code == 200
    assert response.get_json()["adopted"] is True
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings", ""))
    assert stored.cluster.probe_timeout == 2.5
    assert stored.cluster.revision == settings.cluster.revision + 1


def test_ha_sync_rejects_invalid_device(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel)
    add_client(panel)
    _mute_sync_io(panel, monkeypatch)
    # Gültige IP außerhalb des LAN -> Paarungsprüfung lehnt ab.
    bad = panel.ClusterConfig.from_dict(
        {**settings.cluster.to_dict(),
         "revision": settings.cluster.revision + 1,
         "devices": ["10.9.9.9"]}
    )
    response = _sync_post(admin_client, sync_payload(panel, bad))
    assert response.status_code == 400
    assert "Ungültige Cluster-Daten" in response.get_json()["error"]
    assert panel.read_list() == [DEVICE]


def test_ha_sync_rejects_duplicate_devices(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel)
    add_client(panel)
    _mute_sync_io(panel, monkeypatch)
    payload = sync_payload(
        panel, {**settings.cluster.to_dict(), "devices": [DEVICE, DEVICE]}
    )
    response = _sync_post(admin_client, payload)
    assert response.status_code == 400
    assert panel.read_list() == [DEVICE]


def test_ha_sync_limits_device_count_before_applying(admin_client, panel, monkeypatch):
    # S2: Die Längengrenze muss VOR apply_rules greifen; ein Riesen-Payload
    # darf keine Regel-Neuaufbauten auslösen.
    settings = write_sample_ha(panel)
    applied: list[list] = []
    monkeypatch.setattr(panel, "sample_counters", lambda: None)
    monkeypatch.setattr(panel, "apply_rules", lambda ips=None, **kw: applied.append(list(ips or [])))
    many = [f"192.168.10.{i}" for i in range(2, 2 + MAX_DEVICES + 1)]
    payload = sync_payload(panel, {**settings.cluster.to_dict(), "devices": many})
    response = _sync_post(admin_client, payload)
    assert response.status_code == 400
    assert applied == []


def test_ha_sync_rate_limits(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel)
    _mute_sync_io(panel, monkeypatch)
    payload = sync_payload(panel, settings.cluster)
    statuses = []
    for _ in range(panel.SYNC_RATE_MAX + 2):
        statuses.append(_sync_post(admin_client, payload).status_code)
    assert statuses[:panel.SYNC_RATE_MAX] == [200] * panel.SYNC_RATE_MAX
    assert statuses[-2:] == [429, 429]


def test_device_change_pushes_sync_to_peer(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel, devices=(DEVICE,))
    calls = []

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(request_obj, timeout=3.0):
        calls.append((request_obj.full_url, request_obj.data, request_obj.get_header("Content-type")))
        return FakeResponse()

    monkeypatch.setattr(panel.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(panel, "sample_counters", lambda: None)
    monkeypatch.setattr(panel, "apply_rules", lambda ips=None, **kw: None)
    monkeypatch.setattr(panel, "_write_legacy", lambda ips: None)
    panel._replace_clients([DEVICE], [DEVICE, "192.168.10.60"])
    assert len(calls) == 1
    url, payload_bytes, content_type = calls[0]
    assert url == f"http://{settings.peer.physical_ip}:{panel.PORT}/ha/sync"
    assert content_type == "application/json"
    sent = json.loads(payload_bytes.decode("utf-8"))
    assert sent["ts"] == int(sent["ts"])
    assert abs(time.time() - sent["ts"]) <= 5
    cluster = panel.ClusterConfig.from_dict(sent["cluster"])
    assert cluster.cluster_id == settings.cluster.cluster_id
    assert list(cluster.devices) == [DEVICE, "192.168.10.60"]
    assert cluster.revision == settings.cluster.revision + 1
    # Signatur ist über die gesendeten Felder gültig (wie der Empfänger prüft).
    canonical = json.dumps(
        {"cluster": sent["cluster"], "ts": sent["ts"]},
        separators=(",", ":"), sort_keys=True, ensure_ascii=False,
    ).encode("utf-8")
    expected = hmac.new(SYNC_SECRET.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    assert hmac.compare_digest(expected, sent["mac"])


def test_ha_config_save_pushes_sync_to_peer(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel, devices=(DEVICE,))
    calls = []

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(panel.urllib.request, "urlopen",
                        lambda *a, **k: calls.append(1) or FakeResponse())
    response = save_form(
        admin_client, probe_timeout="2.5",
        expected_revision=str(settings.cluster.revision),
    )
    assert response.status_code == 302
    assert len(calls) == 1
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings", ""))
    assert stored.cluster.revision == settings.cluster.revision + 1


def test_ha_import_pushes_sync_to_peer(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel, devices=(DEVICE,))
    calls = []

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(panel.urllib.request, "urlopen",
                        lambda *a, **k: calls.append(1) or FakeResponse())
    bundle = ha_panel.peer_bundle_json(
        ha_panel.HaPanelSettings(local=settings.peer, peer=settings.local, cluster=settings.cluster)
    )
    response = admin_client.post(
        "/ha/import", data={"csrf_token": csrf(admin_client), "bundle": bundle}
    )
    assert response.status_code == 302
    assert len(calls) == 1


def test_device_change_survives_unreachable_peer(admin_client, panel, monkeypatch):
    write_sample_ha(panel)
    monkeypatch.setattr(panel.urllib.request, "urlopen",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("offline")))
    monkeypatch.setattr(panel, "sample_counters", lambda: None)
    monkeypatch.setattr(panel, "apply_rules", lambda ips=None, **kw: None)
    monkeypatch.setattr(panel, "_write_legacy", lambda ips: None)
    panel._replace_clients([DEVICE], [DEVICE, "192.168.10.60"])
    assert panel.read_list() == [DEVICE, "192.168.10.60"]


def test_docker_packaging_contains_ha_and_wires_socket_and_config(tmp_path):
    root = Path(__file__).resolve().parents[1]
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^COPY\s+ha/\s+\./ha/\s*$", dockerfile, re.M)
    assert re.search(r"^COPY\s+app\.py\s+\./\s*$", dockerfile, re.M)
    assert re.search(r"^FROM\s+ubuntu:26\.04@sha256:[0-9a-f]{64}\s*$", dockerfile, re.M)
    assert re.search(r"amneziawg-tools=\S+", dockerfile)
    assert re.search(r"^FROM\s+golang:1\.25-bookworm@sha256:[0-9a-f]{64}\s+AS\s+awg-go-build\s*$", dockerfile, re.M)
    assert "v3.1.20261221.tar.gz" in dockerfile
    assert "f1cb0948926af76ba7883899d36dc43bb263e5ee37660b25e6270b2fc1a2bfed" in dockerfile
    assert re.search(r"COPY --from=awg-go-build\s+/src/amneziawg-go\s+/usr/local/bin/amneziawg-go", dockerfile)
    compose = (root / "compose.yaml").read_text(encoding="utf-8")
    assert "read_only: true" in compose
    assert "- /run/awg-ha-panel:/run/awg-ha-panel" in compose
    assert "AWG_HA_SOCKET: /run/awg-ha-panel/agent.sock" in compose
    assert "AWG_HA_CONFIG_DIR: /config/ha" in compose
    assert "PANEL_PORT: ${PANEL_PORT:-8080}" in compose
    assert "PANEL_PORT" in dockerfile
    assert "/etc/awg-lan-panel-ha:/config/ha" in compose
    unit = (root / "ha" / "deploy" / "awg-lan-panel-ha-agent.service").read_text(encoding="utf-8")
    assert "--socket /run/awg-ha-panel/agent.sock" in unit
    assert "RuntimeDirectory=awg-ha-panel awg-lan-panel-ha" in unit
    assert "RuntimeDirectoryPreserve=yes" in unit


# -------------------------------------------------- W11/W12 und Paket-Limit

def test_parse_client_ip_rejects_ha_reserved_addresses(panel):
    settings = write_sample_ha(panel)
    for reserved in (settings.local.physical_ip, settings.peer.physical_ip,
                     settings.cluster.vip):
        with pytest.raises(ValueError, match="reserviert"):
            panel.parse_client_ip(reserved)
    # Normale Geräte bleiben erlaubt.
    assert panel.parse_client_ip("192.168.10.92") == "192.168.10.92"


def test_parse_client_ip_rejects_lan_network_and_broadcast_without_allowed_net(panel):
    # Schutz greift auch ohne PANEL_ALLOWED_NET (aus LAN_CIDR).
    for bad in ("192.168.10.0", "192.168.10.255"):
        with pytest.raises(ValueError, match="Netzwerk- und Broadcast"):
            panel.parse_client_ip(bad)


def test_client_config_shows_vip_as_gateway_in_ha_mode(admin_client, panel, monkeypatch):
    settings = write_sample_ha(panel)
    monkeypatch.setattr(panel, "host_ip_info", lambda: ("192.168.10.97", "255.255.255.0"))
    with panel.db() as conn:
        conn.execute("INSERT INTO clients(ip,created_at) VALUES(?,?)", (DEVICE, "x"))
    body = admin_client.get(f"/client/{DEVICE}").get_data(as_text=True)
    assert settings.cluster.vip in body
    assert "192.168.10.97" not in body
    assert "HA-VIP" in body


def test_parse_peer_bundle_rejects_oversized_payload(panel):
    settings = write_sample_ha(panel)
    valid = ha_panel.peer_bundle_json(settings)
    blob = valid.rstrip()[:-1] + ", " + '"x": "' + "a" * ha_panel.PEER_BUNDLE_MAX_BYTES + '"}' + "\n"
    with pytest.raises(ValidationError, match="größer"):
        ha_panel.parse_peer_bundle(blob)


def test_parse_peer_bundle_rejects_duplicate_keys(panel):
    settings = write_sample_ha(panel)
    blob = ha_panel.peer_bundle_json(settings).rstrip()[:-1] + ', "format": "awg-lan-panel-ha-peer-bundle"}\n'
    with pytest.raises(ValidationError, match="doppelter Schlüssel"):
        ha_panel.parse_peer_bundle(blob)


# --------------------------------------------------- Eigene Gerätenamen (Option B)

def test_device_name_display_save_clear_and_escaping(admin_client, panel, monkeypatch):
    add_client(panel)
    monkeypatch.setattr(panel, "neigh", lambda: {DEVICE: "REACHABLE"})
    monkeypatch.setattr(panel, "hostname", lambda ip: "phone.fritz.box")
    monkeypatch.setattr(panel, "tunnel_info", lambda: "awglan: up")

    body = admin_client.get("/").get_data(as_text=True)
    assert "phone.fritz.box" in body  # Reverse-DNS als Fallback/Platzhalter
    assert "data-auto-refresh" in body
    assert "class=device-name-form" in body
    script = admin_client.get("/speed.js").get_data(as_text=True)
    assert "data-auto-refresh" in script and "pauseAutoRefresh" in script

    response = admin_client.post(
        "/device/name",
        data={"csrf_token": csrf(admin_client), "ip": DEVICE,
              "name": "  <b>Büro & Handy</b>  ", "period": "30d"},
    )
    assert response.status_code == 302
    assert "period=30d" in response.headers["Location"]
    assert panel.read_names() == {DEVICE: "<b>Büro & Handy</b>"}
    body = admin_client.get("/").get_data(as_text=True)
    assert "&lt;b&gt;Büro &amp; Handy&lt;/b&gt;" in body
    assert "<b>Büro & Handy</b>" not in body
    assert "Reverse-DNS: phone.fritz.box" in body
    assert "placeholder='phone.fritz.box'" in body

    # Leeren (auch nur Leerzeichen) löscht die Überschreibung -> Fallback rDNS.
    response = admin_client.post(
        "/device/name",
        data={"csrf_token": csrf(admin_client), "ip": DEVICE, "name": "   "},
    )
    assert response.status_code == 302
    assert panel.read_names() == {}
    body = admin_client.get("/").get_data(as_text=True)
    assert "phone.fritz.box" in body
    assert "Reverse-DNS: phone.fritz.box" not in body


def test_device_name_route_validation_csrf_and_unknown_ip(admin_client, panel):
    add_client(panel)
    assert admin_client.post(
        "/device/name", data={"ip": DEVICE, "name": "Handy"}
    ).status_code == 400
    assert panel.read_names() == {}
    for bad_name in ("x" * 65, "a\nb", "a\tb"):
        response = admin_client.post(
            "/device/name",
            data={"csrf_token": csrf(admin_client), "ip": DEVICE, "name": bad_name},
        )
        assert response.status_code == 400
        assert panel.read_names() == {}
    response = admin_client.post(
        "/device/name",
        data={"csrf_token": csrf(admin_client), "ip": "192.168.10.99", "name": "Handy"},
    )
    assert response.status_code == 400
    response = admin_client.post(
        "/device/name",
        data={"csrf_token": csrf(admin_client), "ip": "kaputt", "name": "Handy"},
    )
    assert response.status_code == 400
    # Unicode, Leerzeichen und doppelte Namen sind erlaubt; Länge zählt getrimmt.
    add_client(panel, "192.168.10.51")
    for ip in (DEVICE, "192.168.10.51"):
        response = admin_client.post(
            "/device/name",
            data={"csrf_token": csrf(admin_client), "ip": ip,
                  "name": "  Gerät Ä " + "x" * 54 + "  "},
        )
        assert response.status_code == 302
    assert list(panel.read_names().values()) == ["Gerät Ä " + "x" * 54] * 2


def test_orphan_names_are_ignored(panel):
    add_client(panel)
    with panel.db() as conn:
        conn.execute("INSERT INTO device_names(ip, name) VALUES(?,?)",
                     ("192.168.10.77", "Waise"))
    assert panel.read_names() == {}


def test_device_names_survive_add_and_repair_and_are_deleted_with_device(
    admin_client, panel, monkeypatch
):
    add_client(panel)
    panel.set_device_name(DEVICE, "Handy")
    monkeypatch.setattr(panel, "apply_rules", lambda *a, **k: None)
    monkeypatch.setattr(panel, "sample_counters", lambda: None)
    monkeypatch.setattr(panel, "_write_legacy", lambda ips: None)
    other = "192.168.10.51"
    assert admin_client.post(
        "/add", data={"csrf_token": csrf(admin_client), "ip": other}
    ).status_code == 302
    assert panel.read_names() == {DEVICE: "Handy"}
    assert admin_client.post(
        "/repair", data={"csrf_token": csrf(admin_client), "ip": DEVICE}
    ).status_code == 302
    assert panel.read_names() == {DEVICE: "Handy"}
    assert admin_client.post(
        "/del", data={"csrf_token": csrf(admin_client), "ip": DEVICE, "confirm": "yes"}
    ).status_code == 302
    assert panel.read_names() == {}
    # Erneutes Hinzufügen bringt den alten Namen nicht zurück.
    assert admin_client.post(
        "/add", data={"csrf_token": csrf(admin_client), "ip": DEVICE}
    ).status_code == 302
    assert panel.read_names() == {}


def test_remove_device_rolls_back_name_on_rule_failure(panel, monkeypatch):
    add_client(panel)
    panel.set_device_name(DEVICE, "Handy")
    monkeypatch.setattr(panel, "sample_counters", lambda: None)
    monkeypatch.setattr(panel, "_write_legacy", lambda ips: None)

    def broken(ips=None, **kw):
        raise panel.PanelError("Regeln kaputt")

    monkeypatch.setattr(panel, "apply_rules", broken)
    with pytest.raises(panel.PanelError, match="Regeln kaputt"):
        panel._replace_clients([DEVICE], [])
    assert panel.read_list() == [DEVICE]
    assert panel.read_names() == {DEVICE: "Handy"}


def test_device_name_with_ha_bumps_revision_once_and_pushes(admin_client, panel, monkeypatch):
    add_client(panel)
    settings = write_sample_ha(panel)
    calls = _mute_sync_io(panel, monkeypatch)
    sent = []
    original_urlopen = panel.urllib.request.urlopen
    panel.urllib.request.urlopen = lambda req, **k: (sent.append(req) or original_urlopen(req, **k))
    response = admin_client.post(
        "/device/name",
        data={"csrf_token": csrf(admin_client), "ip": DEVICE, "name": "Handy"},
    )
    assert response.status_code == 302
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings"))
    assert stored.cluster.revision == settings.cluster.revision + 1
    assert dict(stored.cluster.device_names) == {DEVICE: "Handy"}
    file_cluster = ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1]
    assert file_cluster == stored.cluster
    assert len(sent) == 1
    payload = json.loads(sent[0].data.decode("utf-8"))["cluster"]
    assert payload["device_names"] == {DEVICE: "Handy"}

    # Unveränderter Name: keine neue Revision, kein weiterer Push.
    response = admin_client.post(
        "/device/name",
        data={"csrf_token": csrf(admin_client), "ip": DEVICE, "name": "Handy"},
    )
    assert response.status_code == 302
    assert len(sent) == 1
    assert ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1].revision == stored.cluster.revision


def test_device_name_route_db_error_rolls_back_name(admin_client, panel, monkeypatch):
    add_client(panel)
    panel.set_device_name(DEVICE, "Alt")
    monkeypatch.setattr(panel, "ha_sync_devices",
                        lambda *a, **k: (_ for _ in ()).throw(panel.PanelError("HA kaputt")))
    response = admin_client.post(
        "/device/name",
        data={"csrf_token": csrf(admin_client), "ip": DEVICE, "name": "Neu"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "Name konnte nicht gespeichert werden" in response.get_data(as_text=True)
    assert panel.read_names() == {DEVICE: "Alt"}


def test_ha_config_save_takes_device_names_from_db(admin_client, panel, monkeypatch):
    add_client(panel)
    settings = write_sample_ha(panel)
    panel.set_device_name(DEVICE, "Handy")
    _mute_sync_io(panel, monkeypatch)
    response = save_form(admin_client, expected_revision=str(settings.cluster.revision))
    assert response.status_code == 302
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings"))
    assert dict(stored.cluster.device_names) == {DEVICE: "Handy"}
    assert stored.cluster.revision == settings.cluster.revision + 1


def test_ha_sync_adopts_names_with_same_devices(admin_client, panel, monkeypatch):
    add_client(panel)
    settings = write_sample_ha(panel)
    _mute_sync_io(panel, monkeypatch)
    applied = []
    panel.apply_rules = lambda ips=None, **kw: applied.append(list(ips or []))
    newer = settings.cluster.with_device_names({DEVICE: "Handy"}, settings.cluster.revision + 1)
    response = _sync_post(admin_client, sync_payload(panel, newer))
    assert response.status_code == 200
    assert response.get_json()["adopted"] is True
    assert panel.read_names() == {DEVICE: "Handy"}
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings"))
    assert dict(stored.cluster.device_names) == {DEVICE: "Handy"}
    assert applied == []  # Geräteliste unverändert -> keine Regeländerung
    # Gleicher Stand nochmal: kein Ping-Pong.
    response = _sync_post(admin_client, sync_payload(panel, newer))
    assert response.get_json()["adopted"] is False
    assert ha_panel.read_config_files(panel.HA_CONFIG_DIR)[1].revision == newer.revision


def test_ha_sync_adopts_devices_and_names_with_one_revision(admin_client, panel, monkeypatch):
    add_client(panel)
    settings = write_sample_ha(panel)
    _mute_sync_io(panel, monkeypatch)
    other = "192.168.10.51"
    incoming = panel.ClusterConfig.from_dict({
        **settings.cluster.to_dict(),
        "revision": settings.cluster.revision + 1,
        "devices": [DEVICE, other],
        "device_names": {DEVICE: "Handy", other: "Drucker"},
    })
    response = _sync_post(admin_client, sync_payload(panel, incoming))
    assert response.status_code == 200
    assert response.get_json()["adopted"] is True
    assert panel.read_list() == [DEVICE, other]
    assert panel.read_names() == {DEVICE: "Handy", other: "Drucker"}
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings"))
    assert stored.cluster.revision == settings.cluster.revision + 1
    assert dict(stored.cluster.device_names) == {DEVICE: "Handy", other: "Drucker"}


def test_ha_sync_old_payload_without_names_does_not_delete_them(admin_client, panel, monkeypatch):
    add_client(panel)
    settings = write_sample_ha(panel)
    _mute_sync_io(panel, monkeypatch)
    named = settings.cluster.with_device_names({DEVICE: "Handy"}, settings.cluster.revision + 1)
    assert _sync_post(admin_client, sync_payload(panel, named)).get_json()["adopted"] is True
    # Alt-Payload (ohne Feld) mit gleicher Revision und gleicher Geräteliste
    old_raw = named.to_dict()
    old_raw.pop("device_names")
    old_cluster = panel.ClusterConfig.from_dict(old_raw)
    response = _sync_post(admin_client, sync_payload(panel, old_cluster))
    assert response.status_code == 200
    assert response.get_json()["adopted"] is False
    assert panel.read_names() == {DEVICE: "Handy"}


def test_peer_bundle_contains_names_and_import_restores_them(admin_client, panel, monkeypatch):
    add_client(panel)
    settings = write_sample_ha(panel)
    _mute_sync_io(panel, monkeypatch)
    named = settings.cluster.with_device_names({DEVICE: "Handy"}, settings.cluster.revision + 1)
    write = ha_panel.HaPanelSettings(local=settings.local, peer=settings.peer, cluster=named)
    ha_panel.write_config_files(panel.HA_CONFIG_DIR, write)
    panel.set_setting("ha_settings", write.to_json())
    bundle = admin_client.get("/ha/peer-bundle")
    assert bundle.status_code == 200
    data = json.loads(bundle.get_data(as_text=True))
    assert data["cluster"]["device_names"] == {DEVICE: "Handy"}
    panel.clear_device_name(DEVICE)
    response = admin_client.post(
        "/ha/import",
        data={"csrf_token": csrf(admin_client), "bundle": json.dumps(data)},
    )
    assert response.status_code == 302
    assert panel.read_names() == {DEVICE: "Handy"}
    stored = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings"))
    assert dict(stored.cluster.device_names) == {DEVICE: "Handy"}


def test_name_only_change_does_not_reset_health_or_reload_keepalived(
    admin_client, panel, tmp_path, monkeypatch
):
    add_client(panel)
    assert save_form(admin_client).status_code == 302
    agent, runner = make_real_agent(panel, tmp_path)
    assert agent.tick(1000.0) is False
    assert agent.record_probe_round(healthy_round(1000.0)).value == "unknown"
    assert agent.record_probe_round(healthy_round(1001.0)).value == "healthy"
    calls_before = list(runner.calls)
    _mute_sync_io(panel, monkeypatch)
    response = admin_client.post(
        "/device/name",
        data={"csrf_token": csrf(admin_client), "ip": DEVICE, "name": "Handy"},
    )
    assert response.status_code == 302
    assert agent.tick(1002.0) is True
    saved = ha_panel.HaPanelSettings.from_json(panel.get_setting("ha_settings"))
    assert agent.cluster == saved.cluster
    assert dict(agent.cluster.device_names) == {DEVICE: "Handy"}
    assert agent.state.health.state.value == "healthy"
    assert agent.status(1002.0)["config_hash"] == saved.cluster.config_hash()
    assert runner.calls == calls_before  # kein keepalived --config-test/reload, kein ip-Aufruf
