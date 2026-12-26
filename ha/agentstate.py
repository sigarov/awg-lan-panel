"""Persistenter lokaler Zustand des Host-Agenten.

Der Zustand überlebt Web-Ausfälle, Agent-Neustarts und Host-Neustarts. Er
enthält die administrativen Vorgaben (``AdministrativeState``), die
Hysterese-Zähler des Healthchecks (``HealthTracker``), die zuletzt beobachtete
VRRP-Rolle samt begrenzter Rollen-Transitionen und die letzte Probe-Runde.

Die Datei wird streng validiert und atomar geschrieben. Ist sie beschädigt,
wird sie nicht still überschrieben, sondern vom Aufrufer beiseitegelegt
(:meth:`StateStore.quarantine`); der Agent startet dann konservativ mit
deaktivierter HA.
"""

from __future__ import annotations

import json
import math
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .fileutil import atomic_write_bytes
from .probe import ProbeResult
from .state import AdministrativeState, HealthTracker, VrrpRole

AGENT_STATE_SCHEMA = 1
MAX_STATE_BYTES = 1_048_576
MAX_ROLE_TRANSITIONS = 64
MAX_PROBE_CHECKS = 8
_HEX_ID_RE = re.compile(r"[0-9a-f]{32}\Z")


class StateCorrupt(ValueError):
    """Die Zustandsdatei ist unlesbar oder verletzt das Schema."""


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"doppelter Schlüssel {key!r}")
        result[key] = value
    return result


def _object(
    raw: Any,
    *,
    allowed: set[str],
    required: set[str] | None,
    where: str,
) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(f"{where} muss ein JSON-Objekt sein.")
    if required is None:
        required = allowed
    missing = required - set(raw)
    if missing:
        raise ValueError(f"{where}: fehlende Felder: {', '.join(sorted(missing))}")
    unknown = set(raw) - allowed
    if unknown:
        raise ValueError(f"{where}: unbekannte Felder: {', '.join(sorted(unknown))}")
    return raw


def _epoch(value: Any, where: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{where} muss eine Zahl sein.")
    try:
        result = float(value)
    except OverflowError as exc:
        raise ValueError(f"{where} ist ungültig.") from exc
    if not math.isfinite(result) or result < 0:
        raise ValueError(f"{where} muss endlich und nicht negativ sein.")
    return result


def _optional_epoch(value: Any, where: str) -> float | None:
    if value is None:
        return None
    return _epoch(value, where)


def _plain_int(value: Any, where: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{where} muss eine ganze Zahl zwischen {minimum} und {maximum} sein.")
    return value


@dataclass(frozen=True)
class RoleTransition:
    """Ein beobachteter Wechsel der VRRP-Rolle."""

    at: float
    previous: VrrpRole
    current: VrrpRole

    def __post_init__(self) -> None:
        at = _epoch(self.at, "RoleTransition.at")
        object.__setattr__(self, "at", at)
        if not isinstance(self.previous, VrrpRole) or not isinstance(self.current, VrrpRole):
            raise ValueError("RoleTransition benötigt VrrpRole-Werte.")
        if self.previous is self.current:
            raise ValueError("RoleTransition muss eine echte Änderung beschreiben.")

    def to_dict(self) -> dict[str, Any]:
        return {"at": self.at, "previous": self.previous.value, "current": self.current.value}

    @classmethod
    def from_dict(cls, raw: Any) -> "RoleTransition":
        data = _object(
            raw, allowed={"at", "previous", "current"}, required=None, where="RoleTransition"
        )
        try:
            previous = VrrpRole(data["previous"])
            current = VrrpRole(data["current"])
        except (ValueError, TypeError) as exc:
            raise ValueError("RoleTransition enthält eine unbekannte Rolle.") from exc
        return cls(at=_epoch(data["at"], "RoleTransition.at"), previous=previous, current=current)


@dataclass(frozen=True)
class ProbeCheck:
    """Ergebnis eines Probe-Ziels innerhalb einer Runde."""

    url: str
    result: ProbeResult

    def __post_init__(self) -> None:
        if (
            not isinstance(self.url, str)
            or not 1 <= len(self.url) <= 2048
            or any(ord(char) < 32 or ord(char) == 127 for char in self.url)
        ):
            raise ValueError("ProbeCheck.url ist ungültig.")
        if not isinstance(self.result, ProbeResult):
            raise ValueError("ProbeCheck.result muss ein ProbeResult sein.")

    def to_dict(self) -> dict[str, Any]:
        return {"url": self.url, **self.result.to_dict()}

    @classmethod
    def from_dict(cls, raw: Any) -> "ProbeCheck":
        if not isinstance(raw, dict):
            raise ValueError("ProbeCheck muss ein JSON-Objekt sein.")
        expected = {
            "url", "ok", "checked_at", "latency_ms", "http_status", "resolved_ip",
            "bytes_read", "error",
        }
        if set(raw) != expected:
            raise ValueError("ProbeCheck hat fehlende oder unbekannte Felder.")
        result = ProbeResult.from_dict({key: raw[key] for key in expected if key != "url"})
        return cls(url=raw["url"], result=result)


@dataclass(frozen=True)
class ProbeRound:
    """Alle Probe-Ziele eines Durchlaufs; ``ok`` gilt nur, wenn alle Ziele ok sind."""

    started_at: float
    finished_at: float
    ok: bool
    checks: tuple[ProbeCheck, ...]

    def __post_init__(self) -> None:
        started = _epoch(self.started_at, "ProbeRound.started_at")
        finished = _epoch(self.finished_at, "ProbeRound.finished_at")
        if finished < started:
            raise ValueError("ProbeRound.finished_at liegt vor started_at.")
        object.__setattr__(self, "started_at", started)
        object.__setattr__(self, "finished_at", finished)
        if not isinstance(self.ok, bool):
            raise ValueError("ProbeRound.ok muss boolesch sein.")
        if not isinstance(self.checks, tuple) or not 1 <= len(self.checks) <= MAX_PROBE_CHECKS:
            raise ValueError(f"ProbeRound braucht 1..{MAX_PROBE_CHECKS} Prüfungen.")
        if any(not isinstance(check, ProbeCheck) for check in self.checks):
            raise ValueError("ProbeRound.checks enthält ungültige Einträge.")
        if self.ok is not all(check.result.ok for check in self.checks):
            raise ValueError("ProbeRound.ok passt nicht zu den Einzelprüfungen.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "ok": self.ok,
            "checks": [check.to_dict() for check in self.checks],
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "ProbeRound":
        data = _object(
            raw, allowed={"started_at", "finished_at", "ok", "checks"}, required=None,
            where="ProbeRound",
        )
        checks = data["checks"]
        if not isinstance(checks, list):
            raise ValueError("ProbeRound.checks muss eine Liste sein.")
        return cls(
            started_at=_epoch(data["started_at"], "ProbeRound.started_at"),
            finished_at=_epoch(data["finished_at"], "ProbeRound.finished_at"),
            ok=data["ok"],
            checks=tuple(ProbeCheck.from_dict(entry) for entry in checks),
        )

    @classmethod
    def from_results(
        cls, *, started_at: float, finished_at: float, checks: list[ProbeCheck]
    ) -> "ProbeRound":
        return cls(
            started_at=started_at,
            finished_at=max(finished_at, started_at),
            ok=bool(checks) and all(check.result.ok for check in checks),
            checks=tuple(checks),
        )


@dataclass
class AgentState:
    """Alles, was der Agent dauerhaft über sich selbst weiß."""

    schema_version: int = AGENT_STATE_SCHEMA
    node_id: str | None = None
    cluster_id: str | None = None
    cluster_revision: int | None = None
    admin: AdministrativeState = field(default_factory=AdministrativeState)
    health: HealthTracker = field(default_factory=HealthTracker)
    observed_role: VrrpRole = VrrpRole.UNKNOWN
    role_since: float | None = None
    transitions: list[RoleTransition] = field(default_factory=list)
    last_probe: ProbeRound | None = None
    role_events_offset: int = 0

    def record_role(self, role: VrrpRole, *, at: float) -> RoleTransition | None:
        """Übernimmt eine beobachtete Rolle; gibt nur bei echtem Wechsel etwas zurück."""
        if not isinstance(role, VrrpRole):
            raise ValueError("role muss eine VrrpRole sein.")
        at = _epoch(at, "at")
        if role is self.observed_role:
            return None
        transition = RoleTransition(at=at, previous=self.observed_role, current=role)
        self.observed_role = role
        self.role_since = at
        self.transitions.append(transition)
        if len(self.transitions) > MAX_ROLE_TRANSITIONS:
            del self.transitions[: len(self.transitions) - MAX_ROLE_TRANSITIONS]
        return transition

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "node_id": self.node_id,
            "cluster_id": self.cluster_id,
            "cluster_revision": self.cluster_revision,
            "admin": self.admin.to_dict(),
            "health": self.health.to_dict(),
            "observed_role": self.observed_role.value,
            "role_since": self.role_since,
            "transitions": [transition.to_dict() for transition in self.transitions],
            "last_probe": self.last_probe.to_dict() if self.last_probe is not None else None,
            "role_events_offset": self.role_events_offset,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "AgentState":
        allowed = {
            "schema_version", "node_id", "cluster_id", "cluster_revision", "admin",
            "health", "observed_role", "role_since", "transitions", "last_probe",
            "role_events_offset",
        }
        data = _object(raw, allowed=allowed, required=None, where="AgentState")
        schema = data["schema_version"]
        if isinstance(schema, bool) or schema != AGENT_STATE_SCHEMA:
            raise ValueError("AgentState: unbekannte Schema-Version.")
        node_id = data["node_id"]
        cluster_id = data["cluster_id"]
        for name, value in (("node_id", node_id), ("cluster_id", cluster_id)):
            if value is not None and (
                not isinstance(value, str) or not _HEX_ID_RE.fullmatch(value)
            ):
                raise ValueError(f"AgentState.{name} ist ungültig.")
        revision = data["cluster_revision"]
        if revision is not None:
            revision = _plain_int(revision, "AgentState.cluster_revision", minimum=1,
                                  maximum=2**63 - 1)
        try:
            observed_role = VrrpRole(data["observed_role"])
        except (ValueError, TypeError) as exc:
            raise ValueError("AgentState.observed_role ist unbekannt.") from exc
        role_since = _optional_epoch(data["role_since"], "AgentState.role_since")
        transitions_raw = data["transitions"]
        if not isinstance(transitions_raw, list):
            raise ValueError("AgentState.transitions muss eine Liste sein.")
        if len(transitions_raw) > MAX_ROLE_TRANSITIONS:
            raise ValueError("AgentState.transitions ist zu lang.")
        transitions = [RoleTransition.from_dict(entry) for entry in transitions_raw]
        last_probe_raw = data["last_probe"]
        last_probe = None if last_probe_raw is None else ProbeRound.from_dict(last_probe_raw)
        offset = _plain_int(
            data["role_events_offset"], "AgentState.role_events_offset",
            minimum=0, maximum=2**63 - 1,
        )
        try:
            admin = AdministrativeState.from_dict(data["admin"])
            health = HealthTracker.from_dict(data["health"])
        except ValueError as exc:
            raise ValueError(f"AgentState: {exc}") from exc
        return cls(
            schema_version=schema,
            node_id=node_id,
            cluster_id=cluster_id,
            cluster_revision=revision,
            admin=admin,
            health=health,
            observed_role=observed_role,
            role_since=role_since,
            transitions=transitions,
            last_probe=last_probe,
            role_events_offset=offset,
        )

    @classmethod
    def from_json(cls, text: str | bytes) -> "AgentState":
        if isinstance(text, bytes):
            if len(text) > MAX_STATE_BYTES:
                raise ValueError("AgentState: Datei ist zu groß.")
            try:
                text = text.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("AgentState: ungültiges UTF-8.") from exc
        if not isinstance(text, str) or len(text) > MAX_STATE_BYTES:
            raise ValueError("AgentState: Datei ist zu groß oder kein Text.")
        try:
            raw = json.loads(text, object_pairs_hook=_strict_object)
        except ValueError as exc:
            raise ValueError(f"AgentState: ungültiges JSON: {exc}") from exc
        return cls.from_dict(raw)


class StateStore:
    """Atomare JSON-Zustandsdatei (Modus 0600)."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def load(self) -> AgentState:
        """Lädt den Zustand; bei fehlender Datei gilt ein konservativer Default."""
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return AgentState()
        except OSError as exc:
            raise StateCorrupt(f"Zustandsdatei nicht lesbar: {exc}") from exc
        try:
            return AgentState.from_json(raw)
        except ValueError as exc:
            raise StateCorrupt(str(exc)) from exc

    def save(self, state: AgentState) -> None:
        data = json.dumps(
            state.to_dict(), ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        atomic_write_bytes(self.path, data, mode=0o600)

    def quarantine(self) -> Path | None:
        """Benennt eine beschädigte Zustandsdatei um, statt sie zu löschen."""
        if not self.path.exists():
            return None
        stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
        candidate = self.path.with_name(f"{self.path.name}.corrupt-{stamp}")
        counter = 1
        while candidate.exists():
            candidate = self.path.with_name(f"{self.path.name}.corrupt-{stamp}-{counter}")
            counter += 1
        os.replace(self.path, candidate)
        return candidate
