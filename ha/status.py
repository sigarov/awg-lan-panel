"""Statusmodell des Host-Agenten (JSON-fähig, ohne Seiteneffekte)."""

from __future__ import annotations

from typing import Any, Mapping

from .agentstate import AgentState
from .model import ClusterConfig, NodeConfig
from .state import evaluate_priority

MAX_STATUS_TRANSITIONS = 20
MAX_ERROR_LENGTH = 400


def build_status(
    *,
    node: NodeConfig,
    cluster: ClusterConfig,
    state: AgentState,
    now: float,
    errors: Mapping[str, str | None] | None = None,
) -> dict[str, Any]:
    decision = evaluate_priority(
        base_priority=node.base_priority,
        health=state.health.state,
        observed_role=state.observed_role,
        auto_return=cluster.auto_return,
        admin=state.admin,
        now=now,
    )
    yield_remaining = max(0.0, state.admin.yield_until - now) if state.admin.yield_until else 0.0
    error_map: dict[str, str | None] = {}
    for key in ("config", "keepalived", "routing", "probe"):
        value = None if errors is None else errors.get(key)
        if value is not None:
            value = " ".join(str(value).split())
            if len(value) > MAX_ERROR_LENGTH:
                value = value[: MAX_ERROR_LENGTH - 1] + "…"
        error_map[key] = value
    return {
        "now": float(now),
        "node": {
            "node_id": node.node_id,
            "physical_ip": node.physical_ip,
            "base_priority": node.base_priority,
            "lan_interface": node.lan_interface,
            "tunnel_interface": node.tunnel_interface,
        },
        "cluster": {
            "cluster_id": cluster.cluster_id,
            "revision": cluster.revision,
            "vip": cluster.vip,
            "vrid": cluster.vrid,
            "auto_return": cluster.auto_return,
            "switch_hold_seconds": cluster.switch_hold_seconds,
            "probe_interval": cluster.probe_interval,
            "probe_timeout": cluster.probe_timeout,
            "probe_rise": cluster.probe_rise,
            "probe_fall": cluster.probe_fall,
        },
        "config_hash": cluster.config_hash(),
        "operating": decision.operating.value,
        "display_role": decision.display_role.value,
        "observed_role": state.observed_role.value,
        "role_since": state.role_since,
        "enabled": state.admin.enabled,
        "maintenance": state.admin.maintenance,
        "yield_until": state.admin.yield_until,
        "yield_remaining_seconds": yield_remaining,
        "health": {
            "state": state.health.state.value,
            "consecutive_success": state.health.consecutive_success,
            "consecutive_failure": state.health.consecutive_failure,
            "last_checked_at": state.health.last_checked_at,
        },
        "priority": {
            "base": node.base_priority,
            "health_contribution": decision.health_contribution,
            "hold_active": decision.hold_active,
            "hold_contribution": decision.hold_contribution,
            "effective": decision.effective_priority,
        },
        "last_probe": state.last_probe.to_dict() if state.last_probe is not None else None,
        "transitions": [
            transition.to_dict()
            for transition in state.transitions[-MAX_STATUS_TRANSITIONS:]
        ],
        "errors": error_map,
    }
