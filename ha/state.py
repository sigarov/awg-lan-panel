"""Reine Zustandslogik für Healthcheck, administrative Sperren und Prioritäten.

Keepalived führt die VRRP-Wahl aus. Dieses Modul beschreibt lediglich, wann die
lokale Node teilnehmen darf, welches Gewicht sie meldet und welchen Haltebonus
ein gesunder Master bei ausgeschalteter automatischer Rückkehr erhält.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .model import (
    HEALTH_WEIGHT,
    MAX_BASE_PRIORITY,
    MAX_VRRP_PRIORITY,
    MIN_BASE_PRIORITY,
)


class HealthState(str, Enum):
    UNKNOWN = "unknown"
    HEALTHY = "healthy"
    UNHEALTHY = "unhealthy"


class VrrpRole(str, Enum):
    MASTER = "MASTER"
    BACKUP = "BACKUP"
    FAULT = "FAULT"
    UNKNOWN = "UNKNOWN"


class OperatingState(str, Enum):
    DISABLED = "DISABLED"
    MAINTENANCE = "MAINTENANCE"
    YIELDING = "YIELDING"
    RUNNING = "RUNNING"


class DisplayRole(str, Enum):
    DISABLED = "DISABLED"
    MAINTENANCE = "MAINTENANCE"
    YIELDING = "YIELDING"
    MASTER = "MASTER"
    BACKUP = "BACKUP"
    FAULT = "FAULT"
    UNKNOWN = "UNKNOWN"


def _epoch(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} muss eine Zahl sein.")
    try:
        result = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} muss eine endliche, nicht negative Zeit sein.") from exc
    if not math.isfinite(result) or result < 0:
        raise ValueError(f"{name} muss eine endliche, nicht negative Zeit sein.")
    return result


def _threshold(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 20:
        raise ValueError(f"{name} muss eine ganze Zahl zwischen 1 und 20 sein.")
    return value


def _base_priority(value: Any) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not MIN_BASE_PRIORITY <= value <= MAX_BASE_PRIORITY
    ):
        raise ValueError(
            f"base_priority muss zwischen {MIN_BASE_PRIORITY} und {MAX_BASE_PRIORITY} liegen."
        )
    return value


@dataclass
class HealthTracker:
    """Hysterese: ein einzelner erfolgreicher oder fehlgeschlagener Lauf kippt nichts."""

    state: HealthState = HealthState.UNKNOWN
    consecutive_success: int = 0
    consecutive_failure: int = 0
    last_checked_at: float | None = None

    def record(self, ok: bool, *, rise: int, fall: int, now: float) -> HealthState:
        if not isinstance(ok, bool):
            raise ValueError("ok muss true oder false sein.")
        rise = _threshold(rise, "rise")
        fall = _threshold(fall, "fall")
        now = _epoch(now, "now")
        if ok:
            self.consecutive_success += 1
            self.consecutive_failure = 0
            if self.state is not HealthState.HEALTHY and self.consecutive_success >= rise:
                self.state = HealthState.HEALTHY
        else:
            self.consecutive_failure += 1
            self.consecutive_success = 0
            if self.state is not HealthState.UNHEALTHY and self.consecutive_failure >= fall:
                self.state = HealthState.UNHEALTHY
        self.last_checked_at = now
        return self.state

    def reset(self) -> None:
        self.state = HealthState.UNKNOWN
        self.consecutive_success = 0
        self.consecutive_failure = 0
        self.last_checked_at = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "consecutive_success": self.consecutive_success,
            "consecutive_failure": self.consecutive_failure,
            "last_checked_at": self.last_checked_at,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "HealthTracker":
        if not isinstance(raw, dict):
            raise ValueError("HealthTracker muss ein JSON-Objekt sein.")
        allowed = {"state", "consecutive_success", "consecutive_failure", "last_checked_at"}
        if set(raw) != allowed:
            raise ValueError("HealthTracker hat fehlende oder unbekannte Felder.")
        try:
            state = HealthState(raw["state"])
        except (ValueError, TypeError) as exc:
            raise ValueError("Unbekannter HealthTracker-Zustand.") from exc
        success = raw["consecutive_success"]
        failure = raw["consecutive_failure"]
        for name, value in (("consecutive_success", success), ("consecutive_failure", failure)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} muss eine nicht negative ganze Zahl sein.")
        checked = raw["last_checked_at"]
        if checked is not None:
            checked = _epoch(checked, "last_checked_at")
        return cls(
            state=state,
            consecutive_success=success,
            consecutive_failure=failure,
            last_checked_at=checked,
        )


@dataclass
class AdministrativeState:
    """Persistierbarer lokaler Admin-Zustand, unabhängig vom beobachteten VRRP-Zustand."""

    enabled: bool = False
    maintenance: bool = False
    yield_until: float = 0.0

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool) or not isinstance(self.maintenance, bool):
            raise ValueError("enabled und maintenance müssen boolesche Werte sein.")
        self.yield_until = _epoch(self.yield_until, "yield_until")
        if self.maintenance and not self.enabled:
            raise ValueError("Wartungsmodus setzt eine aktivierte HA-Konfiguration voraus.")

    def enable(self) -> None:
        if not self.enabled:
            self.enabled = True
            self.yield_until = 0.0

    def disable(self) -> None:
        self.enabled = False
        self.maintenance = False
        self.yield_until = 0.0

    def set_maintenance(self, active: bool, *, now: float) -> None:
        if not isinstance(active, bool):
            raise ValueError("Wartungsmodus muss true oder false sein.")
        _epoch(now, "now")
        if active:
            if not self.enabled:
                raise ValueError("Wartungsmodus ist nur bei aktivierter HA möglich.")
            self.maintenance = True
            self.yield_until = 0.0
        else:
            self.maintenance = False

    def begin_manual_switch(
        self,
        *,
        now: float,
        role: VrrpRole,
        health: HealthState,
        switch_hold_seconds: float,
    ) -> float:
        """Lokalen Master für die Schonfrist zurückziehen.

        Danach läuft die normale VRRP-Wahl erneut. Bei automatischer Rückkehr
        kann die alte Master-Node zurückkehren; ohne sie hält der neue gesunde
        Master seinen Haltebonus. Ein zweiter Wechsel während der Schonfrist
        wird abgelehnt, damit wiederholte Klicks keine konkurrierenden Abläufe
        starten.
        """
        now = _epoch(now, "now")
        if not self.enabled:
            raise ValueError("HA ist deaktiviert.")
        if self.maintenance:
            raise ValueError("Im Wartungsmodus ist kein manueller Wechsel möglich.")
        if role is not VrrpRole.MASTER:
            raise ValueError("Manueller Wechsel ist nur auf der aktuellen Master-Node möglich.")
        if health is not HealthState.HEALTHY:
            raise ValueError("Manueller Wechsel erfordert einen gesunden lokalen Tunnel.")
        if now < self.yield_until:
            raise ValueError("Ein manueller Wechsel läuft bereits.")
        if isinstance(switch_hold_seconds, bool) or not isinstance(switch_hold_seconds, (int, float)):
            raise ValueError("switch_hold_seconds muss zwischen 5 und 300 liegen.")
        try:
            hold = float(switch_hold_seconds)
        except OverflowError as exc:
            raise ValueError("switch_hold_seconds muss zwischen 5 und 300 liegen.") from exc
        if not math.isfinite(hold) or not 5.0 <= hold <= 300.0:
            raise ValueError("switch_hold_seconds muss zwischen 5 und 300 liegen.")
        self.yield_until = now + hold
        return self.yield_until

    def expire(self, now: float) -> None:
        now = _epoch(now, "now")
        if self.yield_until and now >= self.yield_until:
            self.yield_until = 0.0

    def operating(self, now: float) -> OperatingState:
        now = _epoch(now, "now")
        if not self.enabled:
            return OperatingState.DISABLED
        if self.maintenance:
            return OperatingState.MAINTENANCE
        if now < self.yield_until:
            return OperatingState.YIELDING
        return OperatingState.RUNNING

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "maintenance": self.maintenance,
            "yield_until": self.yield_until,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "AdministrativeState":
        if not isinstance(raw, dict) or set(raw) != {"enabled", "maintenance", "yield_until"}:
            raise ValueError("AdministrativeState hat fehlende oder unbekannte Felder.")
        if not isinstance(raw["enabled"], bool) or not isinstance(raw["maintenance"], bool):
            raise ValueError("enabled und maintenance müssen boolesche Werte sein.")
        return cls(
            enabled=raw["enabled"],
            maintenance=raw["maintenance"],
            yield_until=_epoch(raw["yield_until"], "yield_until"),
        )


def hold_weight_for(base_priority: int) -> int:
    """Positives Keepalived-Gewicht, das einen gesunden Master auf 254 anhebt.

    Der Bonus wird nur bei ausgeschalteter automatischer Rückkehr und nur für
    einen gesunden Master wirksam. Ohne ihn würde A nach einer Gesundung mit
    Basis 150 den gesunden Master B mit Basis 100 sofort wieder verdrängen.
    """
    base = _base_priority(base_priority)
    return MAX_VRRP_PRIORITY - base


def health_contribution(state: HealthState) -> int:
    """Der konfigurierte Healthcheck-Einfluss; unbekannt zählt wie nicht gesund."""
    if not isinstance(state, HealthState):
        raise ValueError("state muss ein HealthState sein.")
    return 0 if state is HealthState.HEALTHY else HEALTH_WEIGHT


@dataclass(frozen=True)
class PriorityDecision:
    operating: OperatingState
    display_role: DisplayRole
    running: bool
    health_ok: bool
    health_contribution: int
    hold_active: bool
    hold_contribution: int
    effective_priority: int | None


def evaluate_priority(
    *,
    base_priority: int,
    health: HealthState,
    observed_role: VrrpRole,
    auto_return: bool,
    admin: AdministrativeState,
    now: float,
) -> PriorityDecision:
    """Erwartete effektive Priorität und Rolle aus den beobachteten Eingaben.

    ``FAULT`` und ``UNKNOWN`` nehmen nicht am VRRP-Wettbewerb teil; für sie ist
    keine effektive Priorität definiert. Der Rückgabewert ist eine Vorhersage
    aus derselben Gewichtemathematik, die der Keepalived-Konfigurator verwendet.
    """
    base = _base_priority(base_priority)
    if not isinstance(health, HealthState):
        raise ValueError("health muss ein HealthState sein.")
    if not isinstance(observed_role, VrrpRole):
        raise ValueError("observed_role muss eine VrrpRole sein.")
    if not isinstance(auto_return, bool):
        raise ValueError("auto_return muss ein boolescher Wert sein.")
    if not isinstance(admin, AdministrativeState):
        raise ValueError("admin muss ein AdministrativeState sein.")
    now = _epoch(now, "now")

    operating = admin.operating(now)
    running = operating is OperatingState.RUNNING
    health_ok = health is HealthState.HEALTHY
    contribution = health_contribution(health)
    hold_active = (
        running
        and not auto_return
        and health_ok
        and observed_role is VrrpRole.MASTER
    )
    hold = hold_weight_for(base) if hold_active else 0
    if running and observed_role in (VrrpRole.MASTER, VrrpRole.BACKUP):
        effective: int | None = base + contribution + hold
        if not 1 <= effective <= MAX_VRRP_PRIORITY:
            raise ValueError("berechnete effektive Priorität liegt außerhalb von 1..254.")
    else:
        effective = None

    if operating is OperatingState.DISABLED:
        display = DisplayRole.DISABLED
    elif operating is OperatingState.MAINTENANCE:
        display = DisplayRole.MAINTENANCE
    elif operating is OperatingState.YIELDING:
        display = DisplayRole.YIELDING
    elif observed_role is VrrpRole.MASTER:
        display = DisplayRole.MASTER
    elif observed_role is VrrpRole.BACKUP:
        display = DisplayRole.BACKUP
    elif observed_role is VrrpRole.FAULT:
        display = DisplayRole.FAULT
    else:
        display = DisplayRole.UNKNOWN

    return PriorityDecision(
        operating=operating,
        display_role=display,
        running=running,
        health_ok=health_ok,
        health_contribution=contribution,
        hold_active=hold_active,
        hold_contribution=hold,
        effective_priority=effective,
    )
