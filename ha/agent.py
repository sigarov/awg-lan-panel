"""Host-Agent der HA-Erweiterung: lokaler Zustand, Probe-Worker, Keepalived, IPC.

Der Agent läuft als eigener Root-Dienst auf der Host-Node und ist vom
Web-Panel unabhängig. Er

- liest ``<config_dir>/node.json`` und ``<config_dir>/cluster.json``,
- führt die Healthchecks als killbare Unterprozesse über das Tunnel-Interface
  aus und pflegt ``HealthTracker`` samt Hysterese,
- schreibt die drei Keepalived-Track-Dateien (Gesundheit, Haltebonus, Sperre),
- rendert und installiert die Keepalived-Konfiguration bei Konfigurationswechseln,
- richtet die Probe-Policy-Regel idempotent ein,
- nimmt Rollen-Ereignisse des Keepalived-Notify-Helfers entgegen und
  persistiert Rollenwechsel,
- beantwortet lokale Kommandos über einen Unix-Socket (``ha.ctl``).

Die Probe-Logik selbst liegt in :mod:`ha.probe`; hier wird sie nur
terminiert und mit Zustand versorgt.
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Sequence

from .agentstate import (
    AgentState,
    ProbeCheck,
    ProbeRound,
    StateCorrupt,
    StateStore,
)
from .command import run_command
from .common import single_line
from .fileutil import ensure_directory
from .ipc import IpcError, IpcServer
from .keepalived import (
    KeepalivedError,
    KeepalivedInstaller,
    TrackFiles,
    TrackValues,
    compute_track_values,
    read_role_events,
    render_keepalived_config,
)
from .model import ClusterConfig, NodeConfig, validate_node_with_cluster
from .probe import ProbeResult
from .probe_exec import SubprocessProbeRunner
from .routing import ProbeRoute, RoutingError, RoutingSetup
from .state import HealthState, HealthTracker
from .status import MAX_ERROR_LENGTH, build_status

log = logging.getLogger("ha.agent")

DEFAULT_CONFIG_DIR = "/etc/awg-lan-panel-ha"
DEFAULT_STATE_DIR = "/var/lib/awg-lan-panel-ha"
DEFAULT_RUNTIME_DIR = "/run/awg-lan-panel-ha"
DEFAULT_SOCKET = "/run/awg-ha-panel/agent.sock"
DEFAULT_KEEPALIVED_CONFIG = "/etc/keepalived/keepalived.conf"
DEFAULT_PROBE_MARK = 0x4841
DEFAULT_ROUTING_TABLE = 100
DEFAULT_RULE_PRIORITY = 110
DEFAULT_KEEPALIVED_BIN = "keepalived"
DEFAULT_RELOAD_COMMAND = ("systemctl", "reload-or-restart", "keepalived")

TICK_SECONDS = 0.2
RETRY_SECONDS = 5.0
ERROR_MESSAGE_LIMIT = MAX_ERROR_LENGTH
# state.json wird höchstens in diesem Abstand wegen einer Probe-Runde neu
# geschrieben (Admin-/Rollenänderungen werden sofort persistiert); das
# schont tmpfs und Flash-Speicher bei 1-s-Proben.
STATE_WRITE_INTERVAL = 5.0


class ConfigError(RuntimeError):
    """Die HA-Konfigurationsdateien fehlen oder sind ungültig."""


@dataclass(frozen=True)
class AgentPaths:
    config_dir: Path
    state_dir: Path
    runtime_dir: Path
    socket_path: Path
    keepalived_config: Path


@dataclass(frozen=True)
class AgentSettings:
    probe_mark: int = DEFAULT_PROBE_MARK
    routing_table: int = DEFAULT_ROUTING_TABLE
    rule_priority: int = DEFAULT_RULE_PRIORITY
    python: str = ""
    package_root: str = ""
    keepalived_bin: str = DEFAULT_KEEPALIVED_BIN
    reload_command: tuple[str, ...] = DEFAULT_RELOAD_COMMAND
    allowed_uids: frozenset[int] | None = None

    def __post_init__(self) -> None:
        ProbeRoute(self.probe_mark, self.routing_table, self.rule_priority)
        if not isinstance(self.python, str) or not self.python:
            object.__setattr__(self, "python", sys.executable)
        if not isinstance(self.package_root, str) or not self.package_root:
            object.__setattr__(self, "package_root", str(Path(__file__).resolve().parent.parent))
        if not isinstance(self.keepalived_bin, str) or not self.keepalived_bin:
            raise ValueError("keepalived_bin darf nicht leer sein.")
        command = tuple(self.reload_command)
        if not command or any(not isinstance(part, str) or not part for part in command):
            raise ValueError("reload_command muss aus nicht leeren Zeichenketten bestehen.")
        object.__setattr__(self, "reload_command", command)
        if self.allowed_uids is not None:
            uids = frozenset(self.allowed_uids)
            if any(isinstance(uid, bool) or not isinstance(uid, int) or uid < 0 for uid in uids):
                raise ValueError("allowed_uids müssen nicht negative ganze Zahlen sein.")
            object.__setattr__(self, "allowed_uids", uids)


def _short(text: str) -> str:
    return single_line(text, limit=ERROR_MESSAGE_LIMIT)


def load_config_files(config_dir: Path | str) -> tuple[NodeConfig, ClusterConfig]:
    """Liest und validiert ``node.json`` und ``cluster.json`` (inkl. Paarung)."""
    directory = Path(config_dir)
    try:
        node = NodeConfig.from_json((directory / "node.json").read_bytes())
    except OSError as exc:
        raise ConfigError(f"node.json nicht lesbar: {exc}") from exc
    except ValueError as exc:
        raise ConfigError(f"node.json ungültig: {exc}") from exc
    try:
        cluster = ClusterConfig.from_json((directory / "cluster.json").read_bytes())
    except OSError as exc:
        raise ConfigError(f"cluster.json nicht lesbar: {exc}") from exc
    except ValueError as exc:
        raise ConfigError(f"cluster.json ungültig: {exc}") from exc
    try:
        validate_node_with_cluster(node, cluster)
    except ValueError as exc:
        raise ConfigError(f"Node und Cluster passen nicht zusammen: {exc}") from exc
    return node, cluster


def _config_files_stat(config_dir: Path | str) -> tuple[tuple[int, int, int], ...]:
    """(mtime_ns, Größe, inode) von node.json/cluster.json – billiger Änderungs-Guard.

    ``st_ino`` fängt Ersetzungen mit identischer mtime+Größe (Backup-Restore,
    ``cp -p``); ohne ihn würde eine solche neue Konfiguration nie übernommen.
    """
    directory = Path(config_dir)
    result: list[tuple[int, int, int]] = []
    for name in ("node.json", "cluster.json"):
        try:
            info = (directory / name).stat()
        except OSError:
            result.append((-1, -1, -1))
            continue
        mtime_ns = getattr(info, "st_mtime_ns", None)
        if mtime_ns is None:
            mtime_ns = int(info.st_mtime) * 1_000_000_000
        inode = getattr(info, "st_ino", -1)
        result.append((int(mtime_ns), int(info.st_size), int(inode)))
    return tuple(result)


def _probe_signature(cluster: ClusterConfig) -> tuple:
    """Felder, die einen Health-Reset rechtfertigen (Probe-relevant)."""
    return (
        tuple((target.url, target.expect_contains) for target in cluster.probe_targets),
        cluster.probe_interval,
        cluster.probe_timeout,
        cluster.probe_fall,
        cluster.probe_rise,
    )


def _without_device_names(cluster: ClusterConfig) -> ClusterConfig:
    """Betriebliche Sicht auf die Cluster-Konfiguration (ohne Revision/Namen)."""
    return replace(cluster, device_names=(), revision=0)


def _apply_identity(
    state: AgentState,
    node: NodeConfig,
    cluster: ClusterConfig,
    previous_cluster: ClusterConfig | None = None,
) -> tuple[AgentState, bool]:
    """Bindet den Zustand an Node und Cluster; fremde Identität beginnt neu.

    Eine neue Revision setzt Health nur zurück, wenn probe-relevante Felder
    sich geändert haben – reine Geräteliste-/VIP-Änderungen dürfen einen
    gesunden Master nicht ohne Ausfallgrund zur Übergabe zwingen.
    """
    if state.node_id is not None and (
        state.node_id != node.node_id or state.cluster_id != cluster.cluster_id
    ):
        state = AgentState()
    changed = False
    if state.node_id != node.node_id:
        state.node_id = node.node_id
        changed = True
    if state.cluster_id != cluster.cluster_id:
        state.cluster_id = cluster.cluster_id
        changed = True
    if state.cluster_revision != cluster.revision:
        if state.cluster_revision is not None and (
            previous_cluster is None
            or _probe_signature(previous_cluster) != _probe_signature(cluster)
        ):
            # Probe-Ziele/Hysterese neu bewerten.
            state.health.reset()
            state.last_probe = None
        state.cluster_revision = cluster.revision
        changed = True
    return state, changed


class Agent:
    """Kern des Host-Agenten; alle Threads und IO sind injizierbar."""

    def __init__(
        self,
        *,
        node: NodeConfig,
        cluster: ClusterConfig,
        state: AgentState,
        paths: AgentPaths,
        settings: AgentSettings,
        store: StateStore,
        tracks: TrackFiles | None = None,
        installer: KeepalivedInstaller | None = None,
        router: RoutingSetup | None = None,
        probe_runner: Callable[..., ProbeResult] | None = None,
        now: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.node = node
        self.cluster = cluster
        self.state = state
        self.paths = paths
        self.settings = settings
        self.store = store
        self.tracks = tracks if tracks is not None else TrackFiles(paths.runtime_dir)
        self.installer = (
            installer
            if installer is not None
            else KeepalivedInstaller(
                paths.keepalived_config,
                paths.runtime_dir / "keepalived.applied",
                keepalived_bin=settings.keepalived_bin,
                reload_command=settings.reload_command,
            )
        )
        self.router = (
            router
            if router is not None
            else RoutingSetup(
                ProbeRoute(settings.probe_mark, settings.routing_table, settings.rule_priority)
            )
        )
        self.probe_runner: Callable[..., ProbeResult] = (
            probe_runner if probe_runner is not None else SubprocessProbeRunner()
        )
        self._now = now
        self._monotonic = monotonic
        self._lock = threading.RLock()
        # Serialisiert alle KeepalivedInstaller.apply()-Aufrufe (Tick-Retry,
        # Kommando-API), damit Kandidat-/Backup-Dateien und der applied-Digest
        # nicht parallel auseinanderlaufen.
        self._ka_lock = threading.Lock()
        self._last_state_write = float("-inf")
        self._stop = threading.Event()
        self._probe_wake = threading.Event()
        self._probe_thread: threading.Thread | None = None
        self._server: IpcServer | None = None
        self._prepared = False
        self.last_errors: dict[str, str | None] = {
            "config": None,
            "keepalived": None,
            "routing": None,
            "probe": None,
        }
        self._retry_at = {"keepalived": 0.0, "routing": 0.0}
        self._config_stat: tuple[tuple[int, int], ...] | None = None
        # Beim ersten erfolgreichen Anwenden laden/starten wir Keepalived auch
        # dann, wenn die Konfiguration (z. B. nach einem Host-Neustart) schon
        # dem gespeicherten Digest entspricht.
        self._ensure_keepalived_running = True

    # ------------------------------------------------------------------
    # Zustand, Track-Dateien, Fehlerbehandlung

    def _save(self, *, force: bool = False) -> None:
        if not force and self._monotonic() - self._last_state_write < STATE_WRITE_INTERVAL:
            return
        self.store.save(self.state)
        self._last_state_write = self._monotonic()

    def _sync_tracks(self, now: float) -> bool:
        values = compute_track_values(
            node=self.node,
            cluster=self.cluster,
            admin=self.state.admin,
            health=self.state.health.state,
            observed_role=self.state.observed_role,
            now=now,
        )
        return self.tracks.write(values)

    def _try_keepalived(self) -> bool:
        # Konfiguration als konsistenter Schnappschuss lesen und das Anwenden
        # über das Installer-Lock serialisieren (parallel zum Kommando-API
        # und Tick; niemals unter dem Haupt-Lock, damit Probe und IPC laufen).
        with self._lock:
            node, cluster = self.node, self.cluster
        with self._ka_lock:
            try:
                text = render_keepalived_config(
                    cluster,
                    node,
                    runtime_dir=self.paths.runtime_dir,
                    python=self.settings.python,
                    package_root=self.settings.package_root,
                )
                self.installer.apply(
                    text, ensure_running=self._ensure_keepalived_running
                )
            except Exception as exc:  # Adapter darf den Agenten nie beenden
                self.last_errors["keepalived"] = _short(str(exc))
                self._retry_at["keepalived"] = self._monotonic() + RETRY_SECONDS
                log.warning("Keepalived-Konfiguration nicht angewendet: %s", exc)
                return False
        self.last_errors["keepalived"] = None
        self._retry_at["keepalived"] = 0.0
        self._ensure_keepalived_running = False
        return True

    def _try_routing(self) -> bool:
        try:
            self.router.ensure()
        except Exception as exc:  # z. B. ip fehlt oder fehlende Rechte
            self.last_errors["routing"] = _short(str(exc))
            self._retry_at["routing"] = self._monotonic() + RETRY_SECONDS
            log.warning("Probe-Routing-Regel nicht eingerichtet: %s", exc)
            return False
        self.last_errors["routing"] = None
        self._retry_at["routing"] = 0.0
        return True

    def _sync_state_safely(self, now: float, *, save: bool, force: bool = False) -> None:
        """Track-Dateien (und ggf. Zustand) schreiben, ohne den Agenten zu beenden.

        Ein volles tmpfs (``/run``) oder ein anderer Schreibfehler darf den
        Tick nicht abstürzen lassen – sonst folgt ein Crash-Loop und die Node
        bleibt dauerhaft in FAULT. Der nächste Tick versucht es erneut.
        """
        try:
            self._sync_tracks(now)
            if save:
                self._save(force=force)
        except Exception as exc:
            log.warning("Zustand/Track-Dateien nicht geschrieben: %s", _short(str(exc)))

    # ------------------------------------------------------------------
    # Lebenszyklus

    def request_stop(self) -> None:
        self._stop.set()
        self._probe_wake.set()

    def prepare(self, now: float | None = None) -> None:
        """Legt Verzeichnisse an, schreibt Track-Dateien und wendet Keepalived an."""
        with self._lock:
            now = self._now() if now is None else now
            ensure_directory(self.paths.state_dir)
            ensure_directory(self.paths.runtime_dir)
            self.state.admin.expire(now)
            self._sync_tracks(now)
            self._save(force=True)
            self._prepared = True
        self._try_keepalived()
        self._try_routing()

    def tick(self, now: float | None = None) -> bool:
        """Ein Wartungsdurchlauf: Rollen-Ereignisse, Ablauf, Konfig-Watch, Tracks."""
        now = self._now() if now is None else now
        switched = False
        with self._lock:
            dirty = False

            events, new_offset = read_role_events(
                self.paths.runtime_dir, self.state.role_events_offset
            )
            if new_offset != self.state.role_events_offset:
                self.state.role_events_offset = new_offset
                dirty = True
            for event in events:
                transition = self.state.record_role(event.role, at=event.at)
                if transition is not None:
                    dirty = True
                    log.info(
                        "VRRP-Rolle beobachtet: %s -> %s",
                        transition.previous.value,
                        transition.current.value,
                    )

            previous_yield = self.state.admin.yield_until
            self.state.admin.expire(now)
            if self.state.admin.yield_until != previous_yield:
                dirty = True
                log.info("Manueller Wechsel abgelaufen; Betrieb wieder RUNNING.")

            # Nur bei geänderten Dateien parsen (mtime_ns + Größe + inode);
            # unverändert heißt auch: ein früherer Fehler bleibt, bis die
            # Dateien sich ändern. Der Tick läuft sonst 5×/s über beide JSONs.
            stat_now = _config_files_stat(self.paths.config_dir)
            if stat_now != self._config_stat:
                self._config_stat = stat_now
                try:
                    node, cluster = load_config_files(self.paths.config_dir)
                except ConfigError as exc:
                    message = _short(str(exc))
                    if self.last_errors["config"] != message:
                        self.last_errors["config"] = message
                        log.warning("Konfigurationsdateien: %s", message)
                else:
                    if self.last_errors["config"] is not None:
                        self.last_errors["config"] = None
                    if node != self.node or cluster != self.cluster:
                        # Reine Anzeigenamen (samt Revisionsbump) sind für
                        # Keepalived/Routing/Probe irrelevant: Konfiguration
                        # übernehmen, aber keine Dienste neu anwenden.
                        operational_change = (
                            node != self.node
                            or _without_device_names(cluster) != _without_device_names(self.cluster)
                        )
                        switched = operational_change
                        dirty = self._switch_config(node, cluster, now) or dirty

            retry_keepalived = (
                self.last_errors["keepalived"] is not None
                and self._monotonic() >= self._retry_at["keepalived"]
            )
            retry_routing = (
                self.last_errors["routing"] is not None
                and self._monotonic() >= self._retry_at["routing"]
            )

        # Unterprozesse (systemctl, keepalived --config-test, ip) laufen
        # außerhalb des Locks, damit sie Probe-Thread und Kommando-API nicht
        # blockieren; auch ein Konfigurationswechsel wendet jetzt außerhalb
        # an (das Installer-Lock serialisiert gegen parallele apply-Aufrufe).
        if switched or retry_keepalived:
            self._try_keepalived()
        if switched or retry_routing:
            self._try_routing()

        with self._lock:
            self._sync_state_safely(now, save=dirty, force=dirty)
            return dirty

    def _switch_config(self, node: NodeConfig, cluster: ClusterConfig, now: float) -> bool:
        previous_offset = self.state.role_events_offset
        new_state, _changed = _apply_identity(self.state, node, cluster, self.cluster)
        if new_state is not self.state:
            # Die Rollen-Ereignisdatei gilt weiter; nicht die Historie erneut einlesen.
            new_state.role_events_offset = previous_offset
        self.state = new_state
        self.node = node
        self.cluster = cluster
        self.last_errors["config"] = None
        log.info("HA-Konfiguration übernommen: Revision %s", cluster.revision)
        self._sync_state_safely(now, save=True, force=True)
        return True

    def record_probe_round(self, probe_round: ProbeRound) -> HealthState:
        """Übernimmt eine komplette Probe-Runde in Hysterese, Zustand und Tracks."""
        if not isinstance(probe_round, ProbeRound):
            raise ValueError("record_probe_round benötigt eine ProbeRound.")
        with self._lock:
            previous = self.state.health.state
            self.state.last_probe = probe_round
            state = self.state.health.record(
                probe_round.ok,
                rise=self.cluster.probe_rise,
                fall=self.cluster.probe_fall,
                now=probe_round.finished_at,
            )
            # Zustandsdatei gedrosselt (nur Tracks jede Runde); die letzte
            # Probe ist in state.json nicht versionsentscheidend.
            self._sync_state_safely(probe_round.finished_at, save=True, force=False)
            if state is not previous:
                log.info("Healthcheck-Zustand: %s -> %s", previous.value, state.value)
            return state

    def status(self, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            now = self._now() if now is None else now
            return build_status(
                node=self.node,
                cluster=self.cluster,
                state=self.state,
                now=now,
                errors=self.last_errors,
            )

    # ------------------------------------------------------------------
    # Kommando-API

    def _require_no_args(self, command: str, args: dict[str, Any]) -> None:
        if args:
            raise IpcError("bad_request", f"{command} erwartet keine Argumente.")

    def handle_command(
        self, command: str, args: dict[str, Any], *, now: float | None = None
    ) -> Any:
        apply_needed = False
        with self._lock:
            now = self._now() if now is None else now
            if command == "status":
                self._require_no_args(command, args)
                return self.status(now)

            if command == "enable":
                self._require_no_args(command, args)
                self.state.admin.enable()
            elif command == "disable":
                self._require_no_args(command, args)
                self.state.admin.disable()
            elif command == "maintenance":
                if set(args) != {"active"} or not isinstance(args["active"], bool):
                    raise IpcError(
                        "bad_request", 'maintenance erwartet {"active": true|false}.'
                    )
                try:
                    self.state.admin.set_maintenance(args["active"], now=now)
                except ValueError as exc:
                    raise IpcError("invalid_state", str(exc)) from exc
            elif command == "switch":
                self._require_no_args(command, args)
                try:
                    self.state.admin.begin_manual_switch(
                        now=now,
                        role=self.state.observed_role,
                        health=self.state.health.state,
                        switch_hold_seconds=self.cluster.switch_hold_seconds,
                    )
                except ValueError as exc:
                    raise IpcError("invalid_state", str(exc)) from exc
            elif command == "reload":
                self._require_no_args(command, args)
                try:
                    node, cluster = load_config_files(self.paths.config_dir)
                except ConfigError as exc:
                    raise IpcError("invalid_config", str(exc)) from exc
                if node != self.node or cluster != self.cluster:
                    self._switch_config(node, cluster, now)
                else:
                    self.last_errors["config"] = None
                apply_needed = True
            elif command == "probe_now":
                self._require_no_args(command, args)
                self._probe_wake.set()
                return {"triggered": True}
            else:
                raise IpcError("unknown_command", f"Unbekannter Befehl: {command}")

            # Zustandsändernde Befehle: Tracks sofort nachziehen und sichern.
            self._sync_state_safely(now, save=True, force=True)
        # Unterprozesse außerhalb des Locks (siehe tick); das Installer-Lock
        # serialisiert sie gegen gleichzeitige Retry-/Wechsel-Anwendungen.
        if apply_needed:
            self._try_keepalived()
            self._try_routing()
        with self._lock:
            return self.status(now)

    # ------------------------------------------------------------------
    # Dienste (Threads)

    def _probe_loop(self) -> None:
        while not self._stop.is_set():
            with self._lock:
                cluster = self.cluster
                node = self.node
            started_at = self._now()
            started_mono = self._monotonic()
            checks: list[ProbeCheck] = []
            for target in cluster.probe_targets:
                if self._stop.is_set():
                    break
                try:
                    result = self.probe_runner(
                        target,
                        interface=node.tunnel_interface,
                        mark=self.settings.probe_mark,
                        timeout=cluster.probe_timeout,
                    )
                    if not isinstance(result, ProbeResult):
                        raise TypeError("Probe-Runner lieferte kein ProbeResult.")
                except Exception as exc:  # Worker muss weiterlaufen
                    log.exception("Probe für %s fehlgeschlagen", target.url)
                    result = ProbeResult(
                        ok=False,
                        checked_at=self._now(),
                        latency_ms=0.0,
                        error=_short(f"Probe-Worker-Fehler: {type(exc).__name__}"),
                    )
                checks.append(ProbeCheck(url=target.url, result=result))
            if self._stop.is_set():
                break
            finished_at = max(started_at, self._now())
            probe_round = ProbeRound.from_results(
                started_at=started_at, finished_at=finished_at, checks=checks
            )
            try:
                self.record_probe_round(probe_round)
            except Exception:
                log.exception("Probe-Ergebnis konnte nicht übernommen werden")
            elapsed = self._monotonic() - started_mono
            delay = max(0.0, cluster.probe_interval - elapsed)
            if delay > 0 and not self._stop.is_set():
                self._probe_wake.wait(delay)
                self._probe_wake.clear()

    def serve(self, *, ready: threading.Event | None = None) -> None:
        """Blockiert bis :meth:`request_stop`; startet IPC-Server und Probe-Thread."""
        if not self._prepared:
            self.prepare()
        server = IpcServer(
            self.paths.socket_path,
            self.handle_command,
            allowed_uids=self.settings.allowed_uids,
        )
        server.start_listening()
        server.start()
        self._server = server
        probe_thread = threading.Thread(target=self._probe_loop, name="awg-ha-probe", daemon=True)
        self._probe_thread = probe_thread
        probe_thread.start()
        if ready is not None:
            ready.set()
        try:
            while not self._stop.is_set():
                self.tick()
                if server.error is not None:
                    # Ohne Kommando-API ist die Node nicht mehr steuerbar.
                    # Der Agent beendet sich; systemd (Restart=on-failure)
                    # startet ihn mit frischem Server neu.
                    log.error(
                        "Kommando-API beendet: %s – Agent wird beendet, "
                        "systemd startet ihn neu.",
                        server.error,
                    )
                    raise RuntimeError(f"Kommando-API beendet: {server.error}")
                self._stop.wait(TICK_SECONDS)
        finally:
            self._shutdown()

    def _shutdown(self) -> None:
        self._stop.set()
        self._probe_wake.set()
        server = self._server
        if server is not None:
            server.stop(timeout=2.0)
            self._server = None
        thread = self._probe_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        self._probe_thread = None
        closer = getattr(self.probe_runner, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception:
                log.exception("Probe-Unterprozess konnte beim Beenden nicht gestoppt werden")
        with self._lock:
            try:
                now = self._now()
                values = compute_track_values(
                    node=self.node,
                    cluster=self.cluster,
                    admin=self.state.admin,
                    health=self.state.health.state,
                    observed_role=self.state.observed_role,
                    now=now,
                )
                # Fail-safe: Ohne Agent geht die Node in FAULT, bis er zurück ist.
                self.tracks.write(TrackValues(health=values.health, hold=0, inhibit=1))
                self._save(force=True)
            except Exception:
                log.exception("Zustand konnte beim Beenden nicht gesichert werden")


def create_agent(
    paths: AgentPaths,
    settings: AgentSettings,
    *,
    probe_runner: Callable[..., ProbeResult] | None = None,
    runner: Callable[[Sequence[str]], Any] = run_command,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
) -> Agent:
    """Baut den Agenten aus Dateien; beim Start gilt alter Gesundheitszustand nicht."""
    ensure_directory(paths.state_dir)
    ensure_directory(paths.runtime_dir)
    store = StateStore(paths.state_dir / "state.json")
    try:
        state = store.load()
    except StateCorrupt as exc:
        moved = store.quarantine()
        log.warning("Zustandsdatei unlesbar (%s); beiseitegelegt nach %s", exc, moved)
        state = AgentState()
    # Ein vor dem Neustart gesunder Tunnel ist ohne neuen Check unbekannt.
    if state.health != HealthTracker():
        state.health = HealthTracker()
    state.last_probe = None
    node, cluster = load_config_files(paths.config_dir)
    state, _changed = _apply_identity(state, node, cluster)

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
    return Agent(
        node=node,
        cluster=cluster,
        state=state,
        paths=paths,
        settings=settings,
        store=store,
        installer=installer,
        router=router,
        probe_runner=probe_runner,
        now=now,
        monotonic=monotonic,
    )


# ----------------------------------------------------------------------
# Kommandozeile


def _int_auto(text: str) -> int:
    try:
        return int(text, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"keine ganze Zahl: {text!r}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ha.agent", description="AWG LAN Panel – HA Host-Agent"
    )
    parser.add_argument("--config-dir", default=DEFAULT_CONFIG_DIR)
    parser.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    parser.add_argument("--runtime-dir", default=DEFAULT_RUNTIME_DIR)
    parser.add_argument("--socket", default=DEFAULT_SOCKET, help="Pfad des Agent-Unix-Sockets")
    parser.add_argument("--keepalived-config", default=DEFAULT_KEEPALIVED_CONFIG)
    parser.add_argument("--probe-mark", type=_int_auto, default=DEFAULT_PROBE_MARK)
    parser.add_argument("--tunnel-table", type=int, default=DEFAULT_ROUTING_TABLE)
    parser.add_argument("--rule-priority", type=int, default=DEFAULT_RULE_PRIORITY)
    parser.add_argument("--python", default=None, help="Python für Notify/Probe-Unterprozesse")
    parser.add_argument("--keepalived-bin", default=DEFAULT_KEEPALIVED_BIN)
    parser.add_argument("--reload-command", nargs="+", default=None)
    parser.add_argument(
        "--allow-uid", type=int, action="append", default=None,
        help="erlaubte Peer-UID für die Kommando-API (mehrfach möglich; Standard: eigene UID)",
    )
    parser.add_argument("--log-level", default="INFO")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    runtime_dir = Path(args.runtime_dir)
    socket_path = Path(args.socket)
    paths = AgentPaths(
        config_dir=Path(args.config_dir),
        state_dir=Path(args.state_dir),
        runtime_dir=runtime_dir,
        socket_path=socket_path,
        keepalived_config=Path(args.keepalived_config),
    )
    if args.allow_uid:
        allowed: frozenset[int] | None = frozenset(args.allow_uid)
    else:
        try:
            allowed = frozenset({os.geteuid()})
        except AttributeError:  # Windows-Entwicklungsumgebung
            allowed = None
    try:
        settings = AgentSettings(
            probe_mark=args.probe_mark,
            routing_table=args.tunnel_table,
            rule_priority=args.rule_priority,
            python=args.python or sys.executable,
            keepalived_bin=args.keepalived_bin,
            reload_command=(
                tuple(args.reload_command) if args.reload_command else DEFAULT_RELOAD_COMMAND
            ),
            allowed_uids=allowed,
        )
        agent = create_agent(paths, settings)
    except (ConfigError, OSError, ValueError) as exc:
        log.error("Start fehlgeschlagen: %s", exc)
        return 2

    def _request_stop(_signum: int, _frame: Any) -> None:
        agent.request_stop()

    try:
        signal.signal(signal.SIGTERM, _request_stop)
        signal.signal(signal.SIGINT, _request_stop)
    except ValueError:  # nicht im Hauptthread
        pass
    try:
        agent.serve()
    except Exception:
        log.exception("Agent wurde unerwartet beendet")
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
