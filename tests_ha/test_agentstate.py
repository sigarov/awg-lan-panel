from __future__ import annotations

import copy
import json
import os

import pytest

from ha.agentstate import (
    AGENT_STATE_SCHEMA,
    MAX_ROLE_TRANSITIONS,
    AgentState,
    ProbeCheck,
    ProbeRound,
    RoleTransition,
    StateCorrupt,
    StateStore,
)
from ha.probe import ProbeResult
from ha.state import AdministrativeState, HealthState, HealthTracker, VrrpRole
from ha_fixtures import (  # noqa: F401  (pytest-Fixtures)
    make_cluster,
    make_cluster_obj,
    make_node,
    make_node_obj,
    make_probe_result,
    make_probe_round,
)


def _filled_state(make_probe_round):
    state = AgentState(
        node_id="a" * 32,
        cluster_id="c" * 32,
        cluster_revision=3,
        role_events_offset=123,
    )
    state.admin.enable()
    state.admin.set_maintenance(True, now=500.0)
    state.admin.set_maintenance(False, now=501.0)
    state.health.record(True, rise=2, fall=2, now=10.0)
    state.health.record(True, rise=2, fall=2, now=11.0)
    state.record_role(VrrpRole.BACKUP, at=20.0)
    state.record_role(VrrpRole.MASTER, at=30.0)
    state.last_probe = make_probe_round(True, at=31.0)
    return state


def test_agent_state_roundtrip_keeps_roles_transitions_and_probe(make_probe_round):
    state = _filled_state(make_probe_round)
    payload = state.to_dict()
    restored = AgentState.from_dict(payload)
    assert restored == state
    assert restored.observed_role is VrrpRole.MASTER
    assert restored.role_since == 30.0
    assert [t.current for t in restored.transitions] == [VrrpRole.BACKUP, VrrpRole.MASTER]
    assert restored.health.state is HealthState.HEALTHY
    assert restored.last_probe is not None and restored.last_probe.ok is True
    assert restored.role_events_offset == 123
    again = AgentState.from_json(json.dumps(payload))
    assert again == state


def test_default_state_is_conservative():
    state = AgentState()
    assert state.schema_version == AGENT_STATE_SCHEMA
    assert state.admin.enabled is False
    assert state.health.state is HealthState.UNKNOWN
    assert state.observed_role is VrrpRole.UNKNOWN
    assert state.transitions == []
    assert state.role_events_offset == 0


def test_record_role_ignores_repeats_and_bounds_history():
    state = AgentState()
    assert state.record_role(VrrpRole.UNKNOWN, at=1.0) is None
    assert state.transitions == []
    roles = [VrrpRole.BACKUP, VrrpRole.MASTER]
    for index in range(MAX_ROLE_TRANSITIONS + 20):
        transition = state.record_role(roles[index % 2], at=10.0 + index)
        assert transition is not None
        assert transition.current is roles[index % 2]
    assert len(state.transitions) == MAX_ROLE_TRANSITIONS
    assert state.observed_role is roles[(MAX_ROLE_TRANSITIONS + 19) % 2]
    for older, newer in zip(state.transitions, state.transitions[1:]):
        assert older.current is newer.previous
        assert older.at <= newer.at
    with pytest.raises(ValueError):
        state.record_role("MASTER", at=1.0)
    with pytest.raises(ValueError):
        state.record_role(VrrpRole.BACKUP, at=float("nan"))


def test_role_transition_rejects_same_role_and_bad_values():
    with pytest.raises(ValueError):
        RoleTransition(at=1.0, previous=VrrpRole.MASTER, current=VrrpRole.MASTER)
    with pytest.raises(ValueError):
        RoleTransition(at=-1.0, previous=VrrpRole.MASTER, current=VrrpRole.BACKUP)
    with pytest.raises(ValueError):
        RoleTransition.from_dict({"at": 1.0, "previous": "MASTER"})
    assert RoleTransition.from_dict(
        {"at": 2, "previous": "MASTER", "current": "FAULT"}
    ) == RoleTransition(at=2.0, previous=VrrpRole.MASTER, current=VrrpRole.FAULT)


def test_agent_state_rejects_bad_shapes():
    base = AgentState().to_dict()

    def bad(**changes):
        raw = copy.deepcopy(base)
        raw.update(changes)
        return raw

    for payload in (
        bad(schema_version=2),
        bad(schema_version=True),
        bad(unknown=1),
        {key: value for key, value in base.items() if key != "admin"},
        bad(node_id="x"),
        bad(cluster_id="A" * 32),
        bad(cluster_revision=0),
        bad(cluster_revision=True),
        bad(observed_role="master"),
        bad(role_since=-1.0),
        bad(role_since=float("nan")),
        bad(transitions={}),
        bad(transitions=[{"at": 1.0, "previous": "MASTER", "current": "MASTER"}]),
        bad(role_events_offset=-1),
        bad(role_events_offset=True),
        bad(last_probe={"ok": True}),
        bad(health={"state": "healthy"}),
    ):
        with pytest.raises(ValueError):
            AgentState.from_dict(payload)


def test_agent_state_rejects_unknown_keys_and_duplicate_json_keys():
    payload = AgentState().to_dict()
    payload["admin"] = {**payload["admin"], "extra": 1}
    with pytest.raises(ValueError):
        AgentState.from_dict(payload)
    with pytest.raises(ValueError):
        AgentState.from_json('{"schema_version": 1, "schema_version": 1}')
    with pytest.raises(ValueError):
        AgentState.from_json("kein json")
    with pytest.raises(ValueError):
        AgentState.from_json(b"\xff\xfe")


def test_probe_round_is_ok_only_when_all_targets_succeed(make_probe_result):
    first = ProbeCheck(url="https://a.example.test/", result=make_probe_result(True))
    second = ProbeCheck(url="https://b.example.test/", result=make_probe_result(False))
    round_failed = ProbeRound.from_results(started_at=5.0, finished_at=6.0, checks=[first, second])
    assert round_failed.ok is False
    assert round_failed.finished_at == 6.0
    round_ok = ProbeRound.from_results(started_at=5.0, finished_at=6.0, checks=[first])
    assert round_ok.ok is True
    with pytest.raises(ValueError):
        ProbeRound(started_at=5.0, finished_at=6.0, ok=True, checks=(first, second))
    with pytest.raises(ValueError):
        ProbeRound.from_results(started_at=5.0, finished_at=6.0, checks=[])
    with pytest.raises(ValueError):
        ProbeRound(started_at=7.0, finished_at=6.0, ok=True, checks=(first,))
    clamped = ProbeRound.from_results(started_at=7.0, finished_at=6.0, checks=[first])
    assert clamped.finished_at == 7.0
    restored = ProbeRound.from_dict(round_failed.to_dict())
    assert restored == round_failed
    with pytest.raises(ValueError):
        ProbeRound.from_dict({**round_failed.to_dict(), "extra": 1})


def test_probe_check_rejects_bad_url_and_result(make_probe_result):
    result = make_probe_result(True)
    assert ProbeCheck(url="https://a.example.test/", result=result).to_dict()["ok"] is True
    with pytest.raises(ValueError):
        ProbeCheck(url="", result=result)
    with pytest.raises(ValueError):
        ProbeCheck(url="https://a.example.test/\n", result=result)
    with pytest.raises(ValueError):
        ProbeCheck(url="https://a.example.test/", result={"ok": True})


def test_state_store_saves_atomically_with_mode(tmp_path):
    store = StateStore(tmp_path / "state" / "state.json")
    assert store.load() == AgentState()
    state = AgentState(node_id="a" * 32, cluster_id="c" * 32, cluster_revision=1)
    state.admin.enable()
    store.save(state)
    assert store.load() == state
    assert [entry.name for entry in store.path.parent.iterdir()] == ["state.json"]
    if os.name == "posix":
        assert store.path.stat().st_mode & 0o777 == 0o600


def test_state_store_detects_corruption_and_quarantines(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.path.write_text("{kaputt", encoding="utf-8")
    with pytest.raises(StateCorrupt):
        store.load()
    moved = store.quarantine()
    assert moved is not None and moved.exists()
    assert moved.read_text(encoding="utf-8") == "{kaputt"
    assert not store.path.exists()
    assert store.quarantine() is None
    assert store.load() == AgentState()
    store.save(AgentState())
    # erneute Beschädigung erhält einen eigenen Namen
    store.path.write_text("[]", encoding="utf-8")
    with pytest.raises(StateCorrupt):
        store.load()
    second = store.quarantine()
    assert second is not None and second != moved
    assert moved.exists()


def test_state_store_rejects_oversized_file(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.path.write_bytes(b" " * (1_048_576 + 1))
    with pytest.raises(StateCorrupt):
        store.load()


def test_administrative_state_and_general_helpers_stay_compatible():
    admin = AdministrativeState()
    admin.enable()
    admin.set_maintenance(True, now=100.0)
    assert AdministrativeState.from_dict(admin.to_dict()) == admin
    tracker = HealthTracker()
    tracker.record(False, rise=2, fall=1, now=100.0)
    assert tracker.state is HealthState.UNHEALTHY
    assert ProbeResult.from_dict(
        ProbeResult(ok=True, checked_at=1.0, latency_ms=1.0).to_dict()
    ).ok is True
