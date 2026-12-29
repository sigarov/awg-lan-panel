"""Echter HTTP(S)-Healthcheck, der einen Tunnel als Ausgangspunkt erzwingt.

Der Datenverkehr wird nicht über den Handshake-Zustand abgeleitet: Das Modul
lädt eine HTTP-Antwort und prüft Status, optional einen Inhaltsmarker und die
tatsächlich empfangene Nutzlast.

Linux-Voraussetzung für den Agenten: Der Socket wird an das
Tunnel-Interface gebunden und optional mit ``SO_MARK`` versehen. Damit die
Markierung nicht über die normale Host-Route läuft, muss die Host-Node die
Policy-Regel ``fwmark <mark> lookup <Panel-Tunnel-Tabelle>`` eingerichtet
haben; der Agent richtet sie beim Start ein. DNS wird nur zur Namensauflösung
verwendet; die Nutzlast und die HTTP-Verbindung laufen über den Tunnel.
"""

from __future__ import annotations

import http.client
import ipaddress
import math
import os
import queue
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

from .common import single_line
from .model import IFNAME_RE, ProbeTarget, is_public_unicast_ipv4

MAX_RESPONSE_BYTES = 64 * 1024
PROBE_ERROR_MAX_LENGTH = 240
DNS_TIMEOUT_MESSAGE = "Probe-Zeitbudget bei der DNS-Auflösung überschritten."
_MAX_SO_MARK = 0x7FFFFFFF
_SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
_SO_MARK = getattr(socket, "SO_MARK", 36)


def _allow_private_targets() -> bool:
    """Nur für Testaufbauten: erlaubt private IPv4 als Probe-Ziel.

    Die Produktion setzt ``HA_PROBE_ALLOW_PRIVATE`` nicht – der öffentliche
    Unicast-Zwang bleibt dort der Nachweis, dass die Probe wirklich durch den
    Tunnel läuft. Der offline-fähige E2E-Harness (probe-docker) setzt die
    Variable, damit sein lokaler Health-Container als Ziel dienen kann.
    """
    return os.environ.get("HA_PROBE_ALLOW_PRIVATE", "").strip() == "1"

Resolver = Callable[[str, int, int, int], list[tuple[Any, ...]]]
Exchange = Callable[[ProbeTarget, str, str | None, int | None, float], tuple[int, bytes]]

_DEFAULT_TLS_CONTEXT: ssl.SSLContext | None = None
_DEFAULT_TLS_CONTEXT_LOCK = threading.Lock()


def _default_tls_context() -> ssl.SSLContext:
    """System-SSL-Kontext einmal je Prozess laden (CA-Store ist teuer)."""
    global _DEFAULT_TLS_CONTEXT
    context = _DEFAULT_TLS_CONTEXT
    if context is None:
        with _DEFAULT_TLS_CONTEXT_LOCK:
            context = _DEFAULT_TLS_CONTEXT
            if context is None:
                context = ssl.create_default_context()
                _DEFAULT_TLS_CONTEXT = context
    return context


class ProbeFailure(RuntimeError):
    """Ein Netzwerk- oder Antwortfehler, der als krank gewertet wird."""


# Schlüsselmenge eines ProbeResult im JSON-Format (Panel ↔ Agent ↔ Zustand).
PROBE_RESULT_KEYS = (
    "ok", "checked_at", "latency_ms", "http_status", "resolved_ip",
    "bytes_read", "error",
)


@dataclass(frozen=True)
class ProbeResult:
    ok: bool
    checked_at: float
    latency_ms: float
    http_status: int | None = None
    resolved_ip: str | None = None
    bytes_read: int = 0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked_at": self.checked_at,
            "latency_ms": self.latency_ms,
            "http_status": self.http_status,
            "resolved_ip": self.resolved_ip,
            "bytes_read": self.bytes_read,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "ProbeResult":
        if not isinstance(raw, dict):
            raise ValueError("ProbeResult muss ein JSON-Objekt sein.")
        if set(raw) != set(PROBE_RESULT_KEYS):
            raise ValueError("ProbeResult hat fehlende oder unbekannte Felder.")
        if not isinstance(raw["ok"], bool):
            raise ValueError("ProbeResult.ok muss boolesch sein.")
        for key in ("checked_at", "latency_ms"):
            value = raw[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"ProbeResult.{key} ist ungültig.")
            try:
                numeric = float(value)
            except OverflowError as exc:
                raise ValueError(f"ProbeResult.{key} ist ungültig.") from exc
            if not math.isfinite(numeric) or numeric < 0:
                raise ValueError(f"ProbeResult.{key} ist ungültig.")
        status = raw["http_status"]
        if status is not None and (
            isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599
        ):
            raise ValueError("ProbeResult.http_status ist ungültig.")
        ip = raw["resolved_ip"]
        if ip is not None:
            try:
                ip = str(ipaddress.IPv4Address(ip))
            except (ValueError, TypeError) as exc:
                raise ValueError("ProbeResult.resolved_ip ist ungültig.") from exc
        count = raw["bytes_read"]
        if isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= MAX_RESPONSE_BYTES:
            raise ValueError("ProbeResult.bytes_read ist ungültig.")
        error = raw["error"]
        if error is not None and (
            not isinstance(error, str) or len(error) > PROBE_ERROR_MAX_LENGTH
        ):
            raise ValueError("ProbeResult.error ist ungültig.")
        return cls(
            ok=raw["ok"],
            checked_at=float(raw["checked_at"]),
            latency_ms=float(raw["latency_ms"]),
            http_status=status,
            resolved_ip=ip,
            bytes_read=count,
            error=error,
        )


def _clean_error(exc: BaseException) -> str:
    if isinstance(exc, ProbeFailure):
        text = str(exc)
    else:
        text = f"{type(exc).__name__}: {exc}"
    return single_line(text, limit=PROBE_ERROR_MAX_LENGTH)


def resolve_public_ipv4(host: str, resolver: Resolver = socket.getaddrinfo) -> str:
    """Löst einmalig auf und akzeptiert nur öffentliche IPv4-Ziele.

    Private, CGNAT-, Loopback-, Link-Local- und Multicast-Ziele sind weder
    öffentlich erreichbar noch ein Nachweis für den Tunnel. Nur Testaufbauten
    (``HA_PROBE_ALLOW_PRIVATE=1``) dürfen davon abweichen.
    """
    allow_private = _allow_private_targets()
    try:
        literal = ipaddress.IPv4Address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not allow_private and not is_public_unicast_ipv4(literal):
            raise ProbeFailure("Das Probe-Ziel ist keine öffentliche IPv4-Adresse.")
        return str(literal)
    try:
        answers = resolver(host, 0, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise ProbeFailure(f"DNS-Auflösung fehlgeschlagen: {_clean_error(exc)}") from exc
    addresses: list[ipaddress.IPv4Address] = []
    for answer in answers:
        try:
            address = ipaddress.IPv4Address(answer[4][0])
        except (IndexError, TypeError, ValueError):
            raise ProbeFailure("DNS-Antwort enthält keine gültige IPv4-Adresse.") from None
        if not allow_private and not is_public_unicast_ipv4(address):
            raise ProbeFailure(
                f"DNS-Auflösung liefert die nicht öffentliche Adresse {address}; Probe abgelehnt."
            )
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise ProbeFailure("DNS-Auflösung lieferte keine IPv4-Adresse.")
    return str(addresses[0])


def _resolve_bounded(host: str, resolver: Resolver, deadline: float) -> str:
    """Begrenzt auch eine hängende DNS-Auflösung auf das Probe-Zeitbudget.

    getaddrinfo lässt sich nicht unterbrechen. Der Aufruf läuft deshalb in
    einem Daemon-Thread; die Node erhält rechtzeitig ein negatives Ergebnis.
    :mod:`ha.probe_exec` führt die Probe in einem killbaren Unterprozess aus
    und startet den Worker nach mehreren DNS-Zeitüberschreitungen neu, damit
    hängende Resolver-Threads nicht über viele Checks hinweg bestehen bleiben.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ProbeFailure("Probe-Zeitbudget vor der DNS-Auflösung überschritten.")
    answers: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

    def lookup() -> None:
        try:
            answers.put((True, resolve_public_ipv4(host, resolver=resolver)))
        except BaseException as exc:  # im Worker an den Wartenden weiterreichen
            answers.put((False, exc))

    threading.Thread(target=lookup, daemon=True, name="awg-ha-probe-dns").start()
    try:
        successful, payload = answers.get(timeout=remaining)
    except queue.Empty:
        raise ProbeFailure(DNS_TIMEOUT_MESSAGE) from None
    if successful:
        return payload
    raise payload


def _validate_interface(interface: str) -> None:
    if not isinstance(interface, str) or not IFNAME_RE.fullmatch(interface):
        raise ProbeFailure("Ungültiges Tunnel-Interface für die Probe.")


def _exchange(
    target: ProbeTarget,
    resolved_ip: str,
    interface: str | None,
    mark: int | None,
    timeout: float,
    *,
    socket_factory: Callable[..., Any] = socket.socket,
    tls_context: ssl.SSLContext | None = None,
) -> tuple[int, bytes]:
    """Führt genau einen GET aus. Keine Redirects, kein Proxy, kein Fallback."""
    parts = urlsplit(target.url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ProbeFailure("Ungültiges Probe-Ziel.")
    if not isinstance(timeout, (int, float)) or not 0 < float(timeout) <= 30:
        raise ProbeFailure("Ungültiger Probe-Timeout.")
    if interface is not None:
        _validate_interface(interface)
    elif mark is not None:
        raise ProbeFailure("SO_MARK benötigt ein gebundenes Tunnel-Interface.")
    if mark is not None and (
        isinstance(mark, bool) or not isinstance(mark, int) or not 1 <= mark <= _MAX_SO_MARK
    ):
        raise ProbeFailure("Ungültige Probe-Markierung.")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    request_target = parts.path or "/"
    if parts.query:
        request_target += "?" + parts.query
    request = (
        f"GET {request_target} HTTP/1.1\r\n"
        f"Host: {parts.netloc}\r\n"
        "User-Agent: AWG-LAN-Panel-HA-Probe/0.1\r\n"
        "Accept: */*\r\n"
        "Accept-Encoding: identity\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii", "strict")

    raw: Any | None = None
    stream: Any | None = None
    expired = threading.Event()
    timer: threading.Timer | None = None

    def deadline_reached() -> None:
        expired.set()
        # Nach wrap_socket ist das ursprüngliche Socket-Objekt abgetrennt; die
        # laufende TLS-Verbindung muss über die SSLSocket-Instanz beendet werden.
        active = stream if stream is not None else raw
        try:
            active.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def remaining() -> float:
        result = deadline - time.monotonic()
        if expired.is_set() or result <= 0:
            raise ProbeFailure("Probe-Zeitbudget überschritten.")
        return result

    deadline = time.monotonic() + float(timeout)
    try:
        raw = socket_factory(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        # Der Timer unterbricht auch eine langsam tröpfelnde Antwort. Ein
        # Socket-Timeout allein würde nur jede einzelne Leseoperation begrenzen.
        timer = threading.Timer(max(0.0, deadline - time.monotonic()), deadline_reached)
        timer.daemon = True
        timer.start()
        raw.settimeout(remaining())
        if interface is not None:
            raw.setsockopt(socket.SOL_SOCKET, _SO_BINDTODEVICE, interface.encode("ascii") + b"\0")
        if mark is not None:
            raw.setsockopt(socket.SOL_SOCKET, _SO_MARK, int(mark))
        raw.connect((resolved_ip, port))
        stream = raw
        if parts.scheme == "https":
            # Der Produktionspfad verwendet immer den sicheren Systemkontext;
            # ein eigener Kontext ist nur für den lokalen TLS-Test vorgesehen.
            context = tls_context if tls_context is not None else _default_tls_context()
            raw.settimeout(remaining())
            # Erst ohne Handshake wrappen: wrap_socket trennt das rohe Socket
            # bereits ab. Würde es direkt handshaken, könnte der Timer das
            # laufende TLS-Socket in diesem Fenster nicht mehr unterbrechen.
            stream = context.wrap_socket(
                raw, server_hostname=parts.hostname, do_handshake_on_connect=False
            )
            stream.settimeout(remaining())
            stream.do_handshake()
            remaining()
        stream.sendall(request)
        response = http.client.HTTPResponse(stream, method="GET")
        try:
            response.begin()
            body = response.read(MAX_RESPONSE_BYTES + 1)
            status = int(response.status)
        finally:
            response.close()
        remaining()
        if len(body) > MAX_RESPONSE_BYTES:
            raise ProbeFailure(f"HTTP-Antwort ist größer als {MAX_RESPONSE_BYTES} Byte.")
        return status, body
    except (OSError, http.client.HTTPException, ValueError) as exc:
        if expired.is_set() or time.monotonic() >= deadline:
            raise ProbeFailure("Probe-Zeitbudget überschritten.") from exc
        raise
    finally:
        if timer is not None:
            timer.cancel()
        if stream is not None and stream is not raw:
            try:
                stream.close()
            except OSError:
                pass
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass


def run_probe(
    target: ProbeTarget,
    *,
    interface: str,
    mark: int | None = None,
    timeout: float = 1.5,
    resolver: Resolver = socket.getaddrinfo,
    exchange: Exchange | None = None,
    socket_factory: Callable[..., Any] = socket.socket,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.perf_counter,
) -> ProbeResult:
    """Ein einzelner Check mit einem gemeinsamen Zeitbudget.

    Das Budget umfasst DNS sowie die eingebaute HTTP-Verbindung inklusive
    komplettem Antwortempfang. ``exchange`` ist nur eine Test-Hilfe; ein dort
    eingesetzter Ersatz muss sein eigenes Blockierverhalten selbst begrenzen.
    """
    deadline: float | None = None
    try:
        _validate_interface(interface)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ProbeFailure("Ungültiger Probe-Timeout.")
        timeout = float(timeout)
        if not 0 < timeout <= 30:
            raise ProbeFailure("Ungültiger Probe-Timeout.")
        deadline = time.monotonic() + timeout
        if mark is not None and (
            isinstance(mark, bool) or not isinstance(mark, int) or not 1 <= mark <= _MAX_SO_MARK
        ):
            raise ProbeFailure("Ungültige Probe-Markierung.")
        parts = urlsplit(target.url)
        host = parts.hostname
        if not host or parts.scheme not in ("http", "https"):
            raise ProbeFailure("Ungültiges Probe-Ziel.")
        resolved_ip = _resolve_bounded(host, resolver, deadline)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProbeFailure("Probe-Zeitbudget nach der DNS-Auflösung überschritten.")
    except (OSError, UnicodeError, ValueError, ProbeFailure) as exc:
        return ProbeResult(
            ok=False,
            checked_at=float(now()),
            latency_ms=0.0,
            error=_clean_error(exc),
        )

    started = monotonic()
    status: int | None = None
    body = b""
    error: str | None = None
    try:
        chosen_exchange = exchange or (
            lambda t, ip, iface, socket_mark, limit: _exchange(
                t, ip, iface, socket_mark, limit, socket_factory=socket_factory
            )
        )
        status, body = chosen_exchange(target, resolved_ip, interface, mark,
                                       timeout if exchange is not None else remaining)
        if isinstance(status, bool) or not isinstance(status, int):
            raise ProbeFailure("Probe lieferte keinen gültigen HTTP-Status.")
        if not isinstance(body, (bytes, bytearray)):
            raise ProbeFailure("Probe lieferte keine Binärantwort.")
        body = bytes(body)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ProbeFailure(f"HTTP-Antwort ist größer als {MAX_RESPONSE_BYTES} Byte.")
        if not 200 <= status < 300:
            raise ProbeFailure(f"HTTP-Status {status} ist kein Erfolg.")
        if target.expect_contains is not None:
            marker = target.expect_contains.encode("utf-8")
            if marker not in body:
                raise ProbeFailure("Der erwartete HTTP-Inhaltsmarker fehlt.")
    except (OSError, ssl.SSLError, http.client.HTTPException, UnicodeError, ValueError,
            ProbeFailure) as exc:
        error = _clean_error(exc)
    finished = monotonic()
    latency_ms = max(0.0, (finished - started) * 1000.0)
    ok = error is None
    return ProbeResult(
        ok=ok,
        checked_at=float(now()),
        latency_ms=latency_ms,
        http_status=status if isinstance(status, int) and not isinstance(status, bool) else None,
        resolved_ip=resolved_ip,
        bytes_read=min(len(body), MAX_RESPONSE_BYTES),
        error=error,
    )
