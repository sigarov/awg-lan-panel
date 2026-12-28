from __future__ import annotations

import json
from pathlib import Path

from ha import ctl
from ha import agent as ha_agent
from ha.agentstate import AgentState
from ha.ipc import IpcClientError
from ha.state import HealthState, VrrpRole
from ha.status import build_status
from ha_fixtures import (  # noqa: F401  (pytest-Fixtures)
    make_cluster,
    make_cluster_obj,
    make_node,
    make_node_obj,
    make_probe_result,
    make_probe_round,
)


def _status(make_node_obj, make_cluster, make_cluster_obj, make_probe_round, *, ok=True):
    state = AgentState(
        node_id=make_node_obj.node_id,
        cluster_id=make_cluster_obj.cluster_id,
        cluster_revision=make_cluster_obj.revision,
    )
    state.admin.enable()
    state.health.record(ok, rise=1, fall=1, now=100.0)
    state.record_role(VrrpRole.MASTER, at=110.0)
    state.last_probe = make_probe_round(ok, at=120.0)
    return build_status(
        node=make_node_obj,
        cluster=make_cluster(auto_return=False),
        state=state,
        now=130.0,
        errors={"config": None, "keepalived": None, "routing": None, "probe": None},
    )


def test_format_status_contains_core_fields(
    make_node_obj, make_cluster, make_cluster_obj, make_probe_round
):
    status = _status(make_node_obj, make_cluster, make_cluster_obj, make_probe_round)
    text = ctl.format_status(status)
    assert "Betrieb: RUNNING" in text
    assert "Rolle: MASTER" in text
    assert "Gesundheit: healthy" in text
    assert "Haltebonus 104 (aktiv)" in text
    assert "effektiv 254" in text
    assert "Letzte Probe: ok (1/1 Ziele)" in text
    assert "Fehler " not in text
    assert "Manueller Wechsel" not in text


def test_format_status_lists_failed_probe_and_errors(
    make_node_obj, make_cluster, make_cluster_obj, make_probe_round
):
    status = _status(
        make_node_obj, make_cluster, make_cluster_obj, make_probe_round, ok=False
    )
    status["errors"]["routing"] = "Regel fehlt"
    text = ctl.format_status(status)
    assert "Gesundheit: unhealthy" in text
    assert "Letzte Probe: fehlgeschlagen (0/1 Ziele)" in text
    assert "https://status.example.test/health" in text
    assert "Fehler routing: Regel fehlt" in text


def test_ctl_main_prints_json_and_reports_client_errors(monkeypatch, capsys):
    monkeypatch.setattr(ctl, "call", lambda socket, command, args, timeout: {"ok": True, "command": command})
    assert ctl.main(["--socket", "/tmp/x.sock", "enable"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out) == {"ok": True, "command": "enable"}

    def failing(socket, command, args, timeout):
        raise IpcClientError("Agent nicht erreichbar", code="ipc_error")

    monkeypatch.setattr(ctl, "call", failing)
    assert ctl.main(["--socket", "/tmp/x.sock", "status"]) == 1
    captured = capsys.readouterr()
    assert "Fehler: Agent nicht erreichbar" in captured.err


def test_ctl_main_translates_maintenance_on_off(monkeypatch):
    seen = []
    monkeypatch.setattr(
        ctl, "call", lambda socket, command, args, timeout: seen.append((command, args)) or {}
    )
    assert ctl.main(["maintenance", "on"]) == 0
    assert ctl.main(["maintenance", "off"]) == 0
    assert seen == [("maintenance", {"active": True}), ("maintenance", {"active": False})]


def test_socket_defaults_match_unit(monkeypatch):
    expected = "/run/awg-ha-panel/agent.sock"
    root = Path(__file__).resolve().parents[1]
    unit = (root / "ha" / "deploy" / "awg-lan-panel-ha-agent.service").read_text(encoding="utf-8")
    assert ctl.DEFAULT_SOCKET == expected
    assert ha_agent.DEFAULT_SOCKET == expected
    assert ha_agent.build_parser().parse_args([]).socket == expected
    assert f"--socket {expected}" in unit

    monkeypatch.delenv("AWG_HA_SOCKET", raising=False)
    seen: list[str] = []
    monkeypatch.setattr(
        ctl, "call", lambda socket, command, args, timeout: seen.append(socket) or {}
    )
    assert ctl.main(["status"]) == 0
    assert seen == [expected]


def test_build_status_handles_unknown_health_and_disabled(make_node_obj, make_cluster_obj):
    state = AgentState(
        node_id=make_node_obj.node_id,
        cluster_id=make_cluster_obj.cluster_id,
        cluster_revision=make_cluster_obj.revision,
    )
    status = build_status(
        node=make_node_obj, cluster=make_cluster_obj, state=state, now=10.0
    )
    assert status["health"]["state"] == HealthState.UNKNOWN.value
    assert status["operating"] == "DISABLED"
    assert status["priority"]["effective"] is None
    assert status["priority"]["health_contribution"] == -60
    assert status["last_probe"] is None
    assert status["errors"] == {
        "config": None, "keepalived": None, "routing": None, "probe": None,
    }
