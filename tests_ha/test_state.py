from __future__ import annotations

import pytest

from ha.model import HEALTH_WEIGHT, MAX_BASE_PRIORITY, MIN_BASE_PRIORITY
from ha.state import (
    AdministrativeState,
    DisplayRole,
    HealthState,
    HealthTracker,
    OperatingState,
    VrrpRole,
    evaluate_priority,
    health_contribution,
    hold_weight_for,
)


def enabled_admin() -> AdministrativeState:
    state = AdministrativeState()
    state.enable()
    return state


def evaluate(
    *,
    base=150,
    health=HealthState.HEALTHY,
    role=VrrpRole.MASTER,
    auto_return=True,
    admin=None,
    now=1_000.0,
):
    return evaluate_priority(
        base_priority=base,
        health=health,
        observed_role=role,
        auto_return=auto_return,
        admin=admin or enabled_admin(),
        now=now,
    )


def test_health_needs_rise_successes_before_becoming_healthy():
    tracker = HealthTracker()
    assert tracker.state is HealthState.UNKNOWN
    assert tracker.record(True, rise=2, fall=2, now=10.0) is HealthState.UNKNOWN
    assert tracker.consecutive_success == 1
    assert tracker.last_checked_at == 10.0
    assert tracker.record(True, rise=2, fall=2, now=11.0) is HealthState.HEALTHY
    assert tracker.consecutive_success == 2
    assert tracker.consecutive_failure == 0


def test_health_one_failed_probe_does_not_drop_a_healthy_tunnel():
    tracker = HealthTracker()
    tracker.record(True, rise=1, fall=2, now=1.0)
    assert tracker.state is HealthState.HEALTHY
    assert tracker.record(False, rise=1, fall=2, now=2.0) is HealthState.HEALTHY
    assert tracker.consecutive_failure == 1
    assert tracker.record(False, rise=1, fall=2, now=3.0) is HealthState.UNHEALTHY
    assert tracker.consecutive_success == 0
    assert tracker.consecutive_failure == 2


def test_health_failures_then_recovery_needs_rise_again():
    tracker = HealthTracker()
    assert tracker.record(False, rise=2, fall=2, now=1.0) is HealthState.UNKNOWN
    assert tracker.record(False, rise=2, fall=2, now=2.0) is HealthState.UNHEALTHY
    assert tracker.record(True, rise=2, fall=2, now=3.0) is HealthState.UNHEALTHY
    assert tracker.record(False, rise=2, fall=2, now=4.0) is HealthState.UNHEALTHY
    assert tracker.consecutive_success == 0
    assert tracker.record(True, rise=2, fall=2, now=5.0) is HealthState.UNHEALTHY
    assert tracker.record(True, rise=2, fall=2, now=6.0) is HealthState.HEALTHY


def test_health_tracker_roundtrip_reset_and_rejects_bad_input():
    tracker = HealthTracker()
    tracker.record(True, rise=1, fall=1, now=12.5)
    restored = HealthTracker.from_dict(tracker.to_dict())
    assert restored == tracker
    restored.reset()
    assert restored == HealthTracker()
    with pytest.raises(ValueError):
        tracker.record(1, rise=1, fall=1, now=1.0)
    with pytest.raises(ValueError):
        tracker.record(True, rise=0, fall=1, now=1.0)
    with pytest.raises(ValueError):
        tracker.record(True, rise=1, fall=1, now=float("nan"))
    with pytest.raises(ValueError):
        tracker.record(True, rise=1, fall=1, now=10**400)
    with pytest.raises(ValueError):
        HealthTracker.from_dict({"state": "kaputt"})
    with pytest.raises(ValueError):
        HealthTracker.from_dict({"state": "healthy"})


def test_health_contribution_is_zero_or_minus_sixty():
    assert HEALTH_WEIGHT == -60
    assert health_contribution(HealthState.HEALTHY) == 0
    assert health_contribution(HealthState.UNHEALTHY) == -60
    assert health_contribution(HealthState.UNKNOWN) == -60
    with pytest.raises(ValueError):
        health_contribution("healthy")


def test_admin_state_lifecycle_and_persistence():
    state = AdministrativeState()
    assert state.operating(1_000.0) is OperatingState.DISABLED
    state.enable()
    assert state.operating(1_000.0) is OperatingState.RUNNING
    state.set_maintenance(True, now=1_000.0)
    assert state.operating(1_000.0) is OperatingState.MAINTENANCE
    assert AdministrativeState.from_dict(state.to_dict()) == state
    state.set_maintenance(False, now=1_001.0)
    assert state.operating(1_001.0) is OperatingState.RUNNING
    state.disable()
    assert state.operating(1_002.0) is OperatingState.DISABLED
    state.enable()
    assert state.operating(1_002.0) is OperatingState.RUNNING


def test_maintenance_requires_enabled_ha_and_is_cleared_by_disable():
    with pytest.raises(ValueError, match="Wartungsmodus"):
        AdministrativeState(maintenance=True)
    state = enabled_admin()
    state.set_maintenance(True, now=100.0)
    state.disable()
    assert state.maintenance is False
    assert state.operating(101.0) is OperatingState.DISABLED
    with pytest.raises(ValueError, match="aktivierter HA"):
        AdministrativeState().set_maintenance(True, now=1.0)


def test_manual_switch_requires_healthy_master_and_holds_only_for_window():
    state = enabled_admin()
    until = state.begin_manual_switch(
        now=1_000.0,
        role=VrrpRole.MASTER,
        health=HealthState.HEALTHY,
        switch_hold_seconds=15.0,
    )
    assert until == 1_015.0
    assert state.operating(1_000.0) is OperatingState.YIELDING
    assert state.operating(1_014.999) is OperatingState.YIELDING
    with pytest.raises(ValueError, match="läuft bereits"):
        state.begin_manual_switch(
            now=1_001.0, role=VrrpRole.MASTER,
            health=HealthState.HEALTHY, switch_hold_seconds=15.0,
        )
    state.expire(1_014.999)
    assert state.operating(1_014.999) is OperatingState.YIELDING
    state.expire(1_015.0)
    assert state.yield_until == 0.0
    assert state.operating(1_015.0) is OperatingState.RUNNING
    for kwargs in (
        {"role": VrrpRole.BACKUP, "health": HealthState.HEALTHY},
        {"role": VrrpRole.MASTER, "health": HealthState.UNHEALTHY},
        {"role": VrrpRole.MASTER, "health": HealthState.UNKNOWN},
    ):
        with pytest.raises(ValueError):
            state.begin_manual_switch(now=2_000.0, switch_hold_seconds=15.0, **kwargs)
    with pytest.raises(ValueError, match="zwischen 5 und 300"):
        state.begin_manual_switch(now=2_000.0, role=VrrpRole.MASTER,
                                  health=HealthState.HEALTHY, switch_hold_seconds=2.0)
    with pytest.raises(ValueError, match="zwischen 5 und 300"):
        state.begin_manual_switch(now=2_000.0, role=VrrpRole.MASTER,
                                  health=HealthState.HEALTHY, switch_hold_seconds=10**400)
    state.disable()
    assert state.yield_until == 0.0
    with pytest.raises(ValueError, match="deaktiviert"):
        state.begin_manual_switch(now=2_000.0, role=VrrpRole.MASTER,
                                  health=HealthState.HEALTHY, switch_hold_seconds=15.0)


def test_manual_switch_is_rejected_during_maintenance():
    state = enabled_admin()
    state.set_maintenance(True, now=100.0)
    with pytest.raises(ValueError, match="Wartungsmodus"):
        state.begin_manual_switch(now=100.0, role=VrrpRole.MASTER,
                                  health=HealthState.HEALTHY, switch_hold_seconds=15.0)


@pytest.mark.parametrize("base", [MIN_BASE_PRIORITY, 100, 150])
def test_hold_bonus_reaches_254_without_exceeding_vrrp_limit(base):
    weight = hold_weight_for(base)
    assert weight == 254 - base
    assert 1 <= weight <= 253
    assert base + weight == 254
    assert evaluate(base=base, role=VrrpRole.MASTER, auto_return=False).effective_priority == 254


def test_hold_bonus_is_positive_track_weight_and_never_for_backup_or_auto_return_on():
    for base in (MIN_BASE_PRIORITY, MAX_BASE_PRIORITY):
        on_master = evaluate(base=base, auto_return=True)
        assert on_master.effective_priority == base
        assert on_master.hold_active is False and on_master.hold_contribution == 0
        off_master = evaluate(base=base, auto_return=False)
        assert off_master.hold_active is True
        assert off_master.hold_contribution == hold_weight_for(base)
        off_backup = evaluate(base=base, role=VrrpRole.BACKUP, auto_return=False)
        assert off_backup.effective_priority == base
        assert off_backup.hold_active is False


def test_auto_return_on_gives_a_healthier_higher_base_the_win_but_off_holds_b():
    a_backup = evaluate(base=150, role=VrrpRole.BACKUP, auto_return=True)
    b_master = evaluate(base=100, role=VrrpRole.MASTER, auto_return=True)
    assert a_backup.effective_priority == 150
    assert b_master.effective_priority == 100
    assert a_backup.effective_priority > b_master.effective_priority

    a_backup = evaluate(base=150, role=VrrpRole.BACKUP, auto_return=False)
    b_master = evaluate(base=100, role=VrrpRole.MASTER, auto_return=True)
    assert b_master.effective_priority == 100
    b_master = evaluate(base=100, role=VrrpRole.MASTER, auto_return=False)
    assert b_master.effective_priority == 254
    assert b_master.effective_priority > a_backup.effective_priority


def test_unhealthy_or_unknown_master_loses_hold_and_health_weight():
    for health, expected in ((HealthState.UNHEALTHY, 90), (HealthState.UNKNOWN, 90)):
        decision = evaluate(base=150, health=health, role=VrrpRole.MASTER, auto_return=False)
        assert decision.effective_priority == expected
        assert decision.health_contribution == -60
        assert decision.health_ok is False
        assert decision.hold_active is False
        assert decision.hold_contribution == 0
    assert evaluate(base=150, health=HealthState.UNHEALTHY, role=VrrpRole.BACKUP,
                    auto_return=True).effective_priority == 90
    assert evaluate(base=100, health=HealthState.UNHEALTHY, role=VrrpRole.BACKUP,
                    auto_return=True).effective_priority == 40


def test_recovered_a_with_auto_return_on_preempts_unhealthy_b_but_held_healthy_b_survives():
    a_healthy = evaluate(base=150, health=HealthState.HEALTHY, role=VrrpRole.BACKUP,
                         auto_return=True)
    b_sick = evaluate(base=100, health=HealthState.UNHEALTHY, role=VrrpRole.MASTER,
                      auto_return=True)
    assert a_healthy.effective_priority > b_sick.effective_priority

    b_healthy_held = evaluate(base=100, health=HealthState.HEALTHY, role=VrrpRole.MASTER,
                              auto_return=False)
    assert b_healthy_held.effective_priority > a_healthy.effective_priority

    a_healthy_no_hold = evaluate(base=150, health=HealthState.HEALTHY, role=VrrpRole.BACKUP,
                                 auto_return=False)
    assert a_healthy_no_hold.effective_priority == 150
    b_sick_no_hold = evaluate(base=100, health=HealthState.UNHEALTHY, role=VrrpRole.MASTER,
                              auto_return=False)
    assert a_healthy_no_hold.effective_priority > b_sick_no_hold.effective_priority


def test_every_held_healthy_master_beats_every_healthy_backup():
    for master_base in range(MIN_BASE_PRIORITY, MAX_BASE_PRIORITY + 1):
        master = evaluate(base=master_base, role=VrrpRole.MASTER, auto_return=False)
        for backup_base in (MIN_BASE_PRIORITY, MAX_BASE_PRIORITY):
            backup = evaluate(base=backup_base, role=VrrpRole.BACKUP, auto_return=False)
            assert master.effective_priority == 254
            assert master.effective_priority > backup.effective_priority


def test_disabled_maintenance_and_yield_have_no_effective_priority():
    disabled = AdministrativeState()
    decision = evaluate(admin=disabled)
    assert decision.operating is OperatingState.DISABLED
    assert decision.display_role is DisplayRole.DISABLED
    assert decision.running is False
    assert decision.effective_priority is None
    assert decision.hold_active is False

    maintenance = enabled_admin()
    maintenance.set_maintenance(True, now=1_000.0)
    decision = evaluate(admin=maintenance)
    assert decision.operating is OperatingState.MAINTENANCE
    assert decision.display_role is DisplayRole.MAINTENANCE
    assert decision.effective_priority is None

    yielding = enabled_admin()
    yielding.begin_manual_switch(now=1_000.0, role=VrrpRole.MASTER,
                                  health=HealthState.HEALTHY, switch_hold_seconds=15.0)
    decision = evaluate(admin=yielding)
    assert decision.operating is OperatingState.YIELDING
    assert decision.display_role is DisplayRole.YIELDING
    assert decision.running is False
    assert decision.effective_priority is None
    assert decision.hold_active is False


def test_fault_and_unknown_roles_have_no_priority_and_are_not_held():
    for role, display in ((VrrpRole.FAULT, DisplayRole.FAULT),
                          (VrrpRole.UNKNOWN, DisplayRole.UNKNOWN)):
        decision = evaluate(role=role, auto_return=False)
        assert decision.display_role is display
        assert decision.effective_priority is None
        assert decision.hold_active is False
        assert decision.hold_contribution == 0
        assert decision.running is True
        assert decision.health_ok is True


@pytest.mark.parametrize("base", [True, 60, 151, 254, "100"])
def test_evaluate_rejects_priorities_outside_policy_range(base):
    with pytest.raises(ValueError):
        hold_weight_for(base)
    with pytest.raises(ValueError):
        evaluate(base=base)


def test_unknown_health_is_fail_closed_for_hold_but_display_stays_observed_role():
    decision = evaluate(health=HealthState.UNKNOWN, auto_return=False)
    assert decision.running is True
    assert decision.display_role is DisplayRole.MASTER
    assert decision.health_ok is False
    assert decision.effective_priority == 90
    assert decision.hold_active is False


def test_admin_state_rejects_unknown_or_missing_persisted_fields():
    with pytest.raises(ValueError):
        AdministrativeState.from_dict({"enabled": True})
    with pytest.raises(ValueError):
        AdministrativeState.from_dict({"enabled": "true", "maintenance": False, "yield_until": 0})
    with pytest.raises(ValueError):
        AdministrativeState(yield_until=float("inf"))
    with pytest.raises(ValueError):
        AdministrativeState(yield_until=10**400)
