"""Keepalived-Adapter: Konfigurationsgenerator, Track-Dateien, Rollen-Ereignisse.

Keepalived bleibt die Instanz, die VRRP tatsächlich ausführt. Der Agent liefert
nur die Politik über drei Track-Dateien, die Keepalived gewichtet addiert:

``health.track``
    0 bei ``HEALTHY``, sonst 1. Mit Gewicht ``-60`` ergibt das genau
    ``health_contribution`` aus :mod:`ha.state` (unbekannt zählt wie krank).
``hold.track``
    1 nur, wenn ``evaluate_priority`` einen aktiven Haltebonus sieht (gesunder
    Master, ``auto_return=False``, Betrieb ``RUNNING``). Gewicht ``254 - Basis``.
``inhibit.track``
    1, wenn der Betriebszustand nicht ``RUNNING`` ist (deaktiviert, Wartung
    oder manueller Wechsel). Gewicht ``-254`` → Keepalived geht in ``FAULT``.

Die Dateien werden ausschließlich vom Agenten geschrieben; Keepalived liest
sie bei jeder Änderung neu. Ein Konfigurations-Reload ist nur nötig, wenn
Cluster-/Node-Parameter sich ändern (:class:`KeepalivedInstaller`).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .command import CommandResult, detail, run_command
from .fileutil import atomic_write_text, ensure_directory
from .model import HEALTH_WEIGHT, MAX_VRRP_PRIORITY, ClusterConfig, NodeConfig
from .state import AdministrativeState, HealthState, VrrpRole, evaluate_priority

INSTANCE_NAME = "AWG_HA"
TRACK_HEALTH_NAME = "awg_ha_health"
TRACK_HOLD_NAME = "awg_ha_hold"
TRACK_INHIBIT_NAME = "awg_ha_inhibit"
HEALTH_TRACK_FILE = "health.track"
HOLD_TRACK_FILE = "hold.track"
INHIBIT_TRACK_FILE = "inhibit.track"
ROLE_EVENTS_FILE = "role-events.jsonl"
ROLE_EVENTS_READ_BYTES = 1_048_576
MAX_ROLE_EVENTS_BYTES = 1_048_576
INHIBIT_TRACK_WEIGHT = -254

_INSTANCE_RE = re.compile(r"[A-Za-z0-9_]{1,32}\Z")
# Zeichen, die in Keepalived-Werten für die Notify-Kommandozeile unproblematisch
# sind. Leerzeichen/Anführungszeichen würden dort die Tokenisierung stören.
_SAFE_TOKEN_RE = re.compile(r"[A-Za-z0-9_./:@%+=,-]+\Z")


class KeepalivedError(RuntimeError):
    """Der Keepalived-Adapter konnte die Konfiguration nicht anwenden."""


# --------------------------------------------------------------------------
# Track-Dateien


@dataclass(frozen=True)
class TrackValues:
    health: int
    hold: int
    inhibit: int

    def __post_init__(self) -> None:
        for name in ("health", "hold", "inhibit"):
            value = getattr(self, name)
            if isinstance(value, bool) or value not in (0, 1):
                raise ValueError(f"TrackValues.{name} muss 0 oder 1 sein.")


def compute_track_values(
    *,
    node: NodeConfig,
    cluster: ClusterConfig,
    admin: AdministrativeState,
    health: HealthState,
    observed_role: VrrpRole,
    now: float,
) -> TrackValues:
    """Leitet die drei Track-Werte aus derselben Politik wie ``state.py`` ab."""
    decision = evaluate_priority(
        base_priority=node.base_priority,
        health=health,
        observed_role=observed_role,
        auto_return=cluster.auto_return,
        admin=admin,
        now=now,
    )
    return TrackValues(
        health=0 if decision.health_contribution == 0 else 1,
        hold=1 if decision.hold_active else 0,
        inhibit=0 if decision.running else 1,
    )


class TrackFiles:
    """Schreibt die Track-Dateien atomar und nur bei Wertänderung."""

    def __init__(self, runtime_dir: Path | str) -> None:
        self.runtime_dir = Path(runtime_dir)
        self.health_path = self.runtime_dir / HEALTH_TRACK_FILE
        self.hold_path = self.runtime_dir / HOLD_TRACK_FILE
        self.inhibit_path = self.runtime_dir / INHIBIT_TRACK_FILE
        self._written: dict[str, int] = {}
        for key, path in (
            ("health", self.health_path),
            ("hold", self.hold_path),
            ("inhibit", self.inhibit_path),
        ):
            try:
                content = path.read_text(encoding="ascii").strip()
            except (OSError, UnicodeError):
                continue
            if content in ("0", "1"):
                self._written[key] = int(content)

    def write(self, values: TrackValues) -> bool:
        """Schreibt geänderte Werte; Rückgabe: wurde mindestens eine Datei ersetzt?"""
        changed = False
        for key, path in (
            ("health", self.health_path),
            ("hold", self.hold_path),
            ("inhibit", self.inhibit_path),
        ):
            value = getattr(values, key)
            if self._written.get(key) == value and path.exists():
                continue
            atomic_write_text(path, f"{value}\n", mode=0o644)
            self._written[key] = value
            changed = True
        return changed


# --------------------------------------------------------------------------
# Konfigurationsgenerator


def _quote(value: str) -> str:
    if not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("Keepalived-Wert enthält Steuerzeichen.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _number(value: float) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError("Keepalived-Zahl ist ungültig.")
    text = format(float(value), ".10g")
    return "0" if text in ("-0", "-0.0") else text


def _notify_command(*, runtime_dir: str, python: str, package_root: str, instance: str) -> str:
    tokens = [
        "/usr/bin/env",
        f"PYTHONPATH={package_root}",
        python,
        "-m",
        "ha.notify",
        "--runtime-dir",
        runtime_dir,
        "--instance",
        instance,
    ]
    for token in tokens:
        if not _SAFE_TOKEN_RE.fullmatch(token):
            raise ValueError(
                "Pfade und Python-Name für die Keepalived-Benachrichtigung dürfen nur "
                "Buchstaben, Ziffern und _./:@%+=,- enthalten (keine Leerzeichen)."
            )
    return " ".join(tokens)


def render_keepalived_config(
    cluster: ClusterConfig,
    node: NodeConfig,
    *,
    runtime_dir: Path | str,
    python: str,
    package_root: Path | str,
    instance: str = INSTANCE_NAME,
) -> str:
    """Erzeugt die vollständige, vom Agenten verwaltete Keepalived-Konfiguration."""
    if not isinstance(cluster, ClusterConfig) or not isinstance(node, NodeConfig):
        raise ValueError("render_keepalived_config benötigt ClusterConfig und NodeConfig.")
    if not isinstance(instance, str) or not _INSTANCE_RE.fullmatch(instance):
        raise ValueError("Ungültiger Keepalived-Instanzname.")
    runtime = Path(os.path.abspath(os.fspath(runtime_dir))).as_posix()
    python_text = os.fspath(python).replace("\\", "/")
    package_text = Path(os.path.abspath(os.fspath(package_root))).as_posix()
    for value, name in ((runtime, "runtime_dir"), (python_text, "python"), (package_text, "package_root")):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} muss ein nicht leerer Pfad sein.")

    prefixlen = ipaddress.IPv4Network(node.lan_cidr).prefixlen
    hold_weight = MAX_VRRP_PRIORITY - node.base_priority
    command = _notify_command(
        runtime_dir=runtime, python=python_text, package_root=package_text, instance=instance
    )
    router_id = f"awg_ha_{node.node_id[:12]}"
    lines = [
        "# Managed by the AWG LAN Panel HA agent. Local edits are overwritten.",
        f"# cluster_id={cluster.cluster_id} revision={cluster.revision}",
        "global_defs {",
        "    enable_script_security",
        "    script_user root",
        f"    router_id {router_id}",
        "}",
        "",
        f"track_file {TRACK_HEALTH_NAME} {{",
        f"    file {_quote(str(Path(runtime) / HEALTH_TRACK_FILE))}",
        f"    weight {HEALTH_WEIGHT}",
        "}",
        "",
        f"track_file {TRACK_HOLD_NAME} {{",
        f"    file {_quote(str(Path(runtime) / HOLD_TRACK_FILE))}",
        f"    weight {hold_weight}",
        "}",
        "",
        f"track_file {TRACK_INHIBIT_NAME} {{",
        f"    file {_quote(str(Path(runtime) / INHIBIT_TRACK_FILE))}",
        f"    weight {INHIBIT_TRACK_WEIGHT}",
        "}",
        "",
        f"vrrp_instance {instance} {{",
        "    state BACKUP",
        f"    interface {node.lan_interface}",
        f"    virtual_router_id {cluster.vrid}",
        f"    priority {node.base_priority}",
        f"    advert_int {_number(cluster.advert_int)}",
        "    version 2",
        "    track_file {",
        f"        {TRACK_HEALTH_NAME}",
        f"        {TRACK_HOLD_NAME}",
        f"        {TRACK_INHIBIT_NAME}",
        "    }",
        "    virtual_ipaddress {",
        f"        {cluster.vip}/{prefixlen} dev {node.lan_interface}",
        "    }",
        f"    notify {_quote(command)}",
        "}",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Keepalived-Konfiguration installieren und neu laden


class KeepalivedInstaller:
    """Prüft eine neue Konfiguration, ersetzt sie atomar und lädt Keepalived neu.

    Die Reihenfolge ist bewusst: ``keepalived --config-test`` auf einer
    Kandidatendatei, erst danach ``os.replace`` auf den Zielpfad, dann das
    Neuladen. Scheitert der Test, bleibt die alte Konfiguration unangetastet.
    """

    def __init__(
        self,
        config_path: Path | str,
        applied_path: Path | str,
        *,
        runner: Any = run_command,
        keepalived_bin: str = "keepalived",
        reload_command: Sequence[str] = ("systemctl", "reload-or-restart", "keepalived"),
    ) -> None:
        self.config_path = Path(config_path)
        self.applied_path = Path(applied_path)
        self.runner = runner
        self.keepalived_bin = keepalived_bin
        self.reload_command = tuple(reload_command)
        if not self.keepalived_bin or not self.reload_command:
            raise ValueError("keepalived_bin und reload_command dürfen nicht leer sein.")

    def applied_digest(self) -> str | None:
        try:
            text = self.applied_path.read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            return None
        return text or None

    def candidate_path(self) -> Path:
        return self.config_path.with_name(self.config_path.name + ".awg-ha-candidate")

    def backup_path(self) -> Path:
        return self.config_path.with_name(self.config_path.name + ".awg-ha-backup")

    def apply(self, config_text: str, *, ensure_running: bool = False) -> bool:
        """Wendet die Konfiguration an; ``True`` bedeutet: ersetzt und neu geladen.

        ``ensure_running=True`` lädt auch bei unverändertem Digest neu
        (``systemctl reload-or-restart`` startet einen inaktiven Dienst). Das
        braucht der Agent beim eigenen Start, damit Keepalived nach einem
        Host-Neustart nicht von einem separat aktivierten Dienst abhängt.
        Scheitert das Neuladen nach einem Ersetzen, wird die vorherige, live
        validierte Konfiguration wiederhergestellt – ein Reboot in diesem
        Fenster darf nie eine ungeprüfte Datei laden.
        """
        if not isinstance(config_text, str) or not config_text:
            raise ValueError("Keepalived-Konfiguration ist leer.")
        digest = hashlib.sha256(config_text.encode("utf-8")).hexdigest()
        if self.applied_digest() == digest and self.config_path.exists():
            if ensure_running:
                # Auch die unveränderte Datei vor dem (Neu-)Start testen.
                tested = self.runner(
                    [self.keepalived_bin, "--config-test", f"--use-file={self.config_path}"]
                )
                if tested.returncode != 0:
                    raise KeepalivedError(
                        "keepalived --config-test lehnt die Konfiguration ab: " + detail(tested)
                    )
                reloaded = self.runner(list(self.reload_command))
                if reloaded.returncode != 0:
                    raise KeepalivedError(
                        "Keepalived konnte nicht (neu) gestartet werden: " + detail(reloaded)
                    )
            return False

        candidate = self.candidate_path()
        backup = self.backup_path()
        atomic_write_text(candidate, config_text, mode=0o644)
        try:
            tested = self.runner(
                [self.keepalived_bin, "--config-test", f"--use-file={candidate}"]
            )
            if tested.returncode != 0:
                raise KeepalivedError(
                    "keepalived --config-test lehnt die Konfiguration ab: " + detail(tested)
                )
            try:
                os.replace(self.config_path, backup)
            except FileNotFoundError:
                pass
            try:
                os.replace(candidate, self.config_path)
            except BaseException:
                # Die alte Datei zurücklegen, falls das Ersetzen scheitert.
                try:
                    os.replace(backup, self.config_path)
                except (FileNotFoundError, OSError):
                    pass
                raise
            reloaded = self.runner(list(self.reload_command))
            if reloaded.returncode != 0:
                try:
                    os.replace(backup, self.config_path)
                except FileNotFoundError:
                    # Es gab keine vorherige Datei; die ungeprüfte entfernen.
                    try:
                        self.config_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise KeepalivedError(
                    "Keepalived konnte nicht neu geladen werden: " + detail(reloaded)
                )
            atomic_write_text(self.applied_path, digest + "\n", mode=0o600)
            try:
                backup.unlink(missing_ok=True)
            except OSError:
                pass
            return True
        finally:
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                pass


# --------------------------------------------------------------------------
# Rollen-Ereignisse (Notify-Helfer → Agent)


@dataclass(frozen=True)
class RoleEvent:
    at: float
    role: VrrpRole
    instance: str = INSTANCE_NAME
    priority: int | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"at": self.at, "role": self.role.value, "instance": self.instance}
        if self.priority is not None:
            result["priority"] = self.priority
        return result


def _role_event_from_dict(raw: Any) -> RoleEvent | None:
    if not isinstance(raw, dict):
        return None
    if not {"at", "role"} <= set(raw) or set(raw) - {"at", "role", "instance", "priority"}:
        return None
    at = raw["at"]
    if isinstance(at, bool) or not isinstance(at, (int, float)):
        return None
    try:
        at_value = float(at)
    except OverflowError:
        return None
    if not math.isfinite(at_value) or at_value < 0:
        return None
    try:
        role = VrrpRole(raw["role"])
    except (ValueError, TypeError):
        return None
    instance = raw.get("instance", INSTANCE_NAME)
    if (
        not isinstance(instance, str)
        or not 1 <= len(instance) <= 64
        or any(ord(char) < 32 or ord(char) == 127 for char in instance)
    ):
        return None
    priority = raw.get("priority")
    if priority is not None and (
        isinstance(priority, bool) or not isinstance(priority, int) or not 0 <= priority <= 255
    ):
        return None
    return RoleEvent(at=at_value, role=role, instance=instance, priority=priority)


def append_role_event(runtime_dir: Path | str, event: RoleEvent) -> None:
    """Hängt ein Rollen-Ereignis atomar an (eine einzelne O_APPEND-Schreibung)."""
    if not isinstance(event, RoleEvent):
        raise ValueError("append_role_event benötigt ein RoleEvent.")
    directory = Path(runtime_dir)
    if not directory.exists():
        ensure_directory(directory)
    line = json.dumps(event.to_dict(), ensure_ascii=False, separators=(",", ":")) + "\n"
    payload = line.encode("utf-8")
    path = directory / ROLE_EVENTS_FILE
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(descriptor, payload)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    # /run ist ein tmpfs: die Ereignisdatei darf nicht unbegrenzt wachsen.
    # Bei Überschreiten wird sie nach <name>.1 rotiert; der Agent beginnt dann
    # (weil die Datei kürzer als sein Offset ist) wieder bei 0 – nur Historie
    # geht verloren, der Betrieb nicht.
    try:
        if path.stat().st_size > MAX_ROLE_EVENTS_BYTES:
            os.replace(path, path.with_name(ROLE_EVENTS_FILE + ".1"))
    except OSError:
        pass


def read_role_events(runtime_dir: Path | str, offset: int) -> tuple[list[RoleEvent], int]:
    """Liest neue, vollständige Zeilen ab ``offset``; unvollständige bleiben liegen.

    Ist die Datei verschwunden oder kürzer als der Offset (z. B. ``/run`` nach
    einem Neustart), beginnt das Lesen wieder bei 0. Defekte Zeilen werden
    übersprungen, ohne den Offset zu blockieren. Überlange Zeilen (mehr als
    1 MiB ohne Zeilenende) werden bis zum nächsten Zeilenende verworfen.
    """
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset muss eine nicht negative ganze Zahl sein.")
    path = Path(runtime_dir) / ROLE_EVENTS_FILE
    try:
        size = path.stat().st_size
    except OSError:
        return [], 0
    if offset > size:
        offset = 0
    events: list[RoleEvent] = []
    try:
        with path.open("rb") as handle:
            while True:
                handle.seek(offset)
                data = handle.read(ROLE_EVENTS_READ_BYTES)
                if not data:
                    break
                cut = data.rfind(b"\n")
                if cut < 0:
                    if len(data) < ROLE_EVENTS_READ_BYTES:
                        break  # unvollständige Zeile: auf Zeilenende warten
                    # Überlange Zeile ohne Zeilenende: bis zum nächsten
                    # Zeilenende verwerfen, damit der Offset vorrückt.
                    offset += len(data)
                    while True:
                        handle.seek(offset)
                        chunk = handle.read(ROLE_EVENTS_READ_BYTES)
                        if not chunk:
                            break
                        newline = chunk.find(b"\n")
                        if newline < 0:
                            offset += len(chunk)
                            continue
                        offset += newline + 1
                        break
                    continue
                complete = data[: cut + 1]
                offset += len(complete)
                events.extend(_parse_role_event_lines(complete))
                if len(data) < ROLE_EVENTS_READ_BYTES:
                    break
    except OSError:
        return events, offset
    return events, offset


def _parse_role_event_lines(complete: bytes) -> list[RoleEvent]:
    events: list[RoleEvent] = []
    for line in complete.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line.decode("utf-8"))
        except (ValueError, UnicodeError):
            continue
        event = _role_event_from_dict(raw)
        if event is not None:
            events.append(event)
    return events
