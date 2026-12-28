"""Lokale Kommando-API des Host-Agenten über einen Unix-Domain-Socket.

Protokoll: eine JSON-Zeile pro Verbindung::

    → {"command": "status", "args": {}}
    ← {"ok": true, "result": {...}}

Bei Fehlern antwortet der Server mit ``{"ok": false, "error": {"code": ...,
"message": ...}}``. Die Anfragegröße ist begrenzt, unbekannte Felder und
doppelte JSON-Schlüssel werden abgelehnt. Auf POSIX prüft der Server zusätzlich
``SO_PEERCRED`` gegen die erlaubten UIDs; der Socket selbst liegt in einem
Verzeichnis mit Modus 0700 und wird mit 0600 angelegt. Windows kennt keine
Unix-Sockets in Pythons ``socket``-Modul – dort sind die Protokollfunktionen
mit ``socket.socketpair()`` testbar, der Server meldet einen klaren Fehler.
Ein vorhandener Socket wird nur ersetzt, wenn kein Listener antwortet; auf
POSIX schützt zusätzlich ein ``flock`` auf ``<socket>.lock`` vor parallelen
Instanzen.
"""

from __future__ import annotations

import json
import logging
import os
import re
import socket
import stat
import struct
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

try:
    import fcntl
except ImportError:  # Windows hat kein flock
    fcntl = None  # type: ignore[assignment]

log = logging.getLogger("ha.ipc")

MAX_REQUEST_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
_COMMAND_RE = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")


class IpcError(Exception):
    """Ein kontrolliert gemeldeter Fehler der Kommando-API."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class IpcClientError(RuntimeError):
    """Der Client konnte die Anfrage nicht stellen oder der Server lehnte ab."""

    def __init__(self, message: str, *, code: str = "ipc_error") -> None:
        super().__init__(message)
        self.code = code


def _socket_accepts_connections(path: Path) -> bool:
    """True, wenn unter ``path`` ein aktiver Listener antwortet (oder unklar)."""
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.5)
        probe.connect(os.fspath(path))
    except (ConnectionRefusedError, FileNotFoundError):
        return False
    except OSError:
        # EACCES, Timeout o. Ä.: nicht sicher verwaist, daher nicht löschen.
        return True
    else:
        return True
    finally:
        probe.close()


@dataclass(frozen=True)
class Request:
    command: str
    args: dict[str, Any]


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"doppelter Schlüssel {key!r}")
        result[key] = value
    return result


def parse_request(raw: bytes | bytearray | str) -> Request:
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if not isinstance(raw, (bytes, bytearray)):
        raise IpcError("bad_request", "Anfrage ist kein Text.")
    if len(raw) > MAX_REQUEST_BYTES:
        raise IpcError("bad_request", "Anfrage ist zu groß.")
    try:
        text = bytes(raw).decode("utf-8").strip()
    except UnicodeDecodeError:
        raise IpcError("bad_request", "Anfrage ist kein gültiges UTF-8.") from None
    if not text:
        raise IpcError("bad_request", "Leere Anfrage.")
    try:
        data = json.loads(text, object_pairs_hook=_strict_object)
    except ValueError:
        raise IpcError("bad_request", "Anfrage ist kein gültiges JSON.") from None
    if not isinstance(data, dict):
        raise IpcError("bad_request", "Anfrage muss ein JSON-Objekt sein.")
    unknown = set(data) - {"command", "args"}
    if unknown:
        raise IpcError("bad_request", "Anfrage hat unbekannte Felder.")
    command = data.get("command")
    if not isinstance(command, str) or not _COMMAND_RE.fullmatch(command):
        raise IpcError("bad_request", "Ungültiger Befehlsname.")
    args = data.get("args", {})
    if not isinstance(args, dict):
        raise IpcError("bad_request", "args muss ein JSON-Objekt sein.")
    return Request(command=command, args=args)


def error_response(code: str, message: str) -> dict[str, Any]:
    return {"ok": False, "error": {"code": code, "message": message}}


def dispatch_request(handler: Callable[[str, dict[str, Any]], Any], raw: bytes | str) -> dict[str, Any]:
    """Verarbeitet eine Anfrage und liefert immer ein JSON-fähiges Antwortobjekt."""
    try:
        request = parse_request(raw)
        result = handler(request.command, request.args)
        return {"ok": True, "result": result}
    except IpcError as exc:
        return error_response(exc.code, exc.message)
    except Exception:
        log.exception("Unbehandelter Fehler in der Kommando-API")
        return error_response("internal", "Interner Fehler im Agenten.")


def default_peer_uid(connection: socket.socket) -> int | None:
    """Liest die Peer-UID via ``SO_PEERCRED``; ``None``, wenn nicht verfügbar."""
    credential_path = getattr(socket, "SO_PEERCRED", None)
    if credential_path is None:
        return None
    try:
        raw = connection.getsockopt(socket.SOL_SOCKET, credential_path, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
    except (OSError, AttributeError, struct.error):
        return None
    return uid


def _send_response(connection: socket.socket, response: dict[str, Any]) -> None:
    payload = (
        json.dumps(response, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n"
    ).encode("utf-8")
    try:
        connection.sendall(payload)
    except OSError:
        log.warning("Antwort konnte nicht zugestellt werden.")


def serve_connection(
    connection: socket.socket,
    handler: Callable[[str, dict[str, Any]], Any],
    *,
    allowed_uids: frozenset[int] | set[int] | None = None,
    peer_uid: Callable[[socket.socket], int | None] | None = None,
    timeout: float = 5.0,
) -> None:
    """Bedient genau eine Anfrage auf ``connection`` (der Aufrufer schließt)."""
    try:
        connection.settimeout(timeout)
    except OSError:
        pass
    if allowed_uids is not None:
        reader = peer_uid or default_peer_uid
        uid = reader(connection)
        if uid is None:
            # Auf Plattformen ohne SO_PEERCRED (Windows) gilt allein der
            # Dateimodus des Sockets. Wurde eine Prüfung injiziert oder gibt es
            # SO_PEERCRED, ist eine fehlende UID ein Fehlschlag (fail closed).
            if peer_uid is not None or hasattr(socket, "SO_PEERCRED"):
                _send_response(connection, error_response("forbidden", "Peer-UID nicht prüfbar."))
                return
        elif uid not in allowed_uids:
            _send_response(connection, error_response("forbidden", "Zugriff verweigert."))
            return
    data = bytearray()
    try:
        while b"\n" not in data:
            chunk = connection.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > MAX_REQUEST_BYTES + 1:
                _send_response(connection, error_response("bad_request", "Anfrage ist zu groß."))
                return
    except OSError:
        return
    line = bytes(data).split(b"\n", 1)[0]
    if not line.strip():
        return
    _send_response(connection, dispatch_request(handler, line))


class IpcServer(threading.Thread):
    """Nimmt auf einem Unix-Socket nacheinander Verbindungen an (ein Thread)."""

    def __init__(
        self,
        socket_path: Path | str,
        handler: Callable[[str, dict[str, Any]], Any],
        *,
        allowed_uids: frozenset[int] | set[int] | None = None,
        peer_uid: Callable[[socket.socket], int | None] | None = None,
        accept_timeout: float = 0.2,
    ) -> None:
        super().__init__(name="awg-ha-ipc", daemon=True)
        self.socket_path = Path(socket_path)
        self._handler = handler
        self._allowed_uids = frozenset(allowed_uids) if allowed_uids is not None else None
        self._peer_uid = peer_uid
        self._accept_timeout = accept_timeout
        self._stop_event = threading.Event()
        self._listener: socket.socket | None = None
        self._lock_fd: int | None = None
        self.error: BaseException | None = None

    @staticmethod
    def _acquire_instance_lock(path: Path) -> int | None:
        if fcntl is None:
            return None
        lock_path = path.with_name(path.name + ".lock")
        descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(descriptor)
            raise OSError(f"{path} wird bereits von einer anderen Instanz verwendet.") from exc
        return descriptor

    def start_listening(self) -> None:
        """Bindet den Socket synchron, damit Bindefehler sofort sichtbar sind."""
        if self._listener is not None:
            return
        if not hasattr(socket, "AF_UNIX"):
            raise RuntimeError("Unix-Domain-Sockets sind auf dieser Plattform nicht verfügbar.")
        path = self.socket_path
        path.parent.mkdir(parents=True, exist_ok=True)
        lock_fd = self._acquire_instance_lock(path)
        try:
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                info = None
            if info is not None:
                if not stat.S_ISSOCK(info.st_mode):
                    raise OSError(f"{path} existiert bereits und ist kein Socket.")
                if _socket_accepts_connections(path):
                    raise OSError(
                        f"{path} wird bereits von einer laufenden Instanz verwendet."
                    )
                path.unlink()
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            old_umask = os.umask(0o077)
            try:
                listener.bind(str(path))
                listener.listen(16)
                listener.settimeout(self._accept_timeout)
            except BaseException:
                listener.close()
                raise
            finally:
                os.umask(old_umask)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            self._listener = listener
            self._lock_fd = lock_fd
            lock_fd = None
        finally:
            if lock_fd is not None:
                try:
                    os.close(lock_fd)
                except OSError:
                    pass

    def run(self) -> None:
        try:
            self.start_listening()
            listener = self._listener
            assert listener is not None
            while not self._stop_event.is_set():
                try:
                    connection, _address = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    raise
                try:
                    with connection:
                        serve_connection(
                            connection,
                            self._handler,
                            allowed_uids=self._allowed_uids,
                            peer_uid=self._peer_uid,
                        )
                except OSError:
                    log.warning("Verbindung der Kommando-API unerwartet beendet.")
        except BaseException as exc:  # Fehler für den Aufrufer sichtbar machen
            self.error = exc
            if not self._stop_event.is_set():
                log.exception("Kommando-API-Server beendet")

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        if self.is_alive():
            self.join(timeout)
        listener = self._listener
        self._listener = None
        owned_socket = listener is not None
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        if owned_socket:
            try:
                info = os.lstat(self.socket_path)
            except OSError:
                info = None
            if info is not None and stat.S_ISSOCK(info.st_mode):
                try:
                    self.socket_path.unlink()
                except OSError:
                    pass
        lock_fd = self._lock_fd
        self._lock_fd = None
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass


def request(
    socket_path: Path | str,
    command: str,
    args: dict[str, Any] | None = None,
    *,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Sendet eine Anfrage und liefert das rohe Antwortobjekt."""
    payload = (
        json.dumps({"command": command, "args": args or {}}, ensure_ascii=False, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")
    if len(payload) > MAX_REQUEST_BYTES:
        raise IpcClientError("Anfrage ist zu groß.", code="bad_request")
    if not hasattr(socket, "AF_UNIX"):
        raise IpcClientError("Unix-Domain-Sockets sind auf dieser Plattform nicht verfügbar.")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(os.fspath(socket_path))
            connection.sendall(payload)
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_RESPONSE_BYTES:
                    raise IpcClientError("Antwort des Agenten ist zu groß.")
                if b"\n" in chunk:
                    break
    except IpcClientError:
        raise
    except OSError as exc:
        raise IpcClientError(f"Agent nicht erreichbar: {exc}") from exc
    raw = b"".join(chunks).split(b"\n", 1)[0]
    try:
        response = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError):
        raise IpcClientError("Agent lieferte keine gültige Antwort.") from None
    if not isinstance(response, dict) or not isinstance(response.get("ok"), bool):
        raise IpcClientError("Agent lieferte keine gültige Antwort.")
    return response


def call(
    socket_path: Path | str,
    command: str,
    args: dict[str, Any] | None = None,
    *,
    timeout: float = 5.0,
) -> Any:
    """Wie :func:`request`, hebt Fehler aber als :class:`IpcClientError` auf."""
    response = request(socket_path, command, args, timeout=timeout)
    if response["ok"] is True:
        return response.get("result")
    error = response.get("error")
    if not isinstance(error, dict):
        raise IpcClientError("Agent meldete einen unbekannten Fehler.")
    raise IpcClientError(
        str(error.get("message") or "Unbekannter Fehler."),
        code=str(error.get("code") or "ipc_error"),
    )
