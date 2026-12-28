"""Killbarer Probe-Unterprozess und der Runner für den Host-Agenten.

``run_probe`` begrenzt DNS und HTTP bereits mit einem gemeinsamen Zeitbudget.
Ein hängender ``getaddrinfo``-Thread lässt sich aber nicht abbrechen und würde
im Agentenprozess fortleben. Deshalb läuft die Probe in einem eigenen
Python-Unterprozess; überschreitet er sein Budget (plus Gnadenfrist), wird er
hart beendet und als Fehlschlag gewertet.

Der Unterprozess liest im Einmalmodus genau ein JSON-Objekt von stdin und
schreibt genau ein :class:`ha.probe.ProbeResult`-JSON-Objekt nach stdout.
Mit ``--loop`` bleibt er als Worker am Leben und verarbeitet eine JSON-Anfrage
pro Zeile, damit Python-Start, Importe und der SSL-Kontext nicht bei jeder
Probe erneut anfallen. Der Runner startet ihn nach Timeout, Absturz oder
mehreren DNS-Zeitüberschreitungen neu (ein hängender ``getaddrinfo``-Thread
lässt sich nicht abbrechen und würde sonst im Worker akkumulieren)::

    {"url": "...", "expect_contains": null, "interface": "awglan",
     "mark": 18513, "timeout": 1.5}
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, BinaryIO

from .common import single_line
from .model import ProbeTarget
from .probe import DNS_TIMEOUT_MESSAGE, PROBE_ERROR_MAX_LENGTH, ProbeResult, run_probe

REQUEST_KEYS = {"url", "expect_contains", "interface", "mark", "timeout"}
MAX_REQUEST_BYTES = 16 * 1024
MAX_OUTPUT_BYTES = 64 * 1024
_EOF = object()


def failure_result(message: str, *, checked_at: float | None = None) -> ProbeResult:
    text = single_line(message, limit=PROBE_ERROR_MAX_LENGTH)
    return ProbeResult(
        ok=False,
        checked_at=float(time.time() if checked_at is None else checked_at),
        latency_ms=0.0,
        error=text or "Probe fehlgeschlagen.",
    )


def execute_probe_request(payload: Any) -> dict[str, Any]:
    """Führt eine Probe aus einer JSON-Anfrage aus und liefert ``ProbeResult``-JSON."""
    try:
        if not isinstance(payload, dict) or set(payload) != REQUEST_KEYS:
            raise ValueError("Probe-Anfrage hat fehlende oder unbekannte Felder.")
        target = ProbeTarget.from_dict(
            {"url": payload["url"], "expect_contains": payload["expect_contains"]}
        )
        interface = payload["interface"]
        mark = payload["mark"]
        timeout = payload["timeout"]
        if not isinstance(interface, str):
            raise ValueError("interface muss eine Zeichenkette sein.")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("timeout muss eine Zahl sein.")
        result = run_probe(target, interface=interface, mark=mark, timeout=float(timeout))
        return result.to_dict()
    except Exception as exc:  # ungültige Anfrage darf den Unterprozess nicht ungeordnet beenden
        return failure_result(f"Ungültige Probe-Anfrage: {type(exc).__name__}: {exc}").to_dict()


def _handle_request(raw: bytes) -> ProbeResult:
    """Eine gelesene Anfrage (ohne Zeilenende) in ein Ergebnis übersetzen."""
    try:
        if len(raw) > MAX_REQUEST_BYTES:
            raise ValueError("Anfrage ist zu groß.")
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        return failure_result(f"Probe-Anfrage nicht lesbar: {exc}")
    return ProbeResult.from_dict(execute_probe_request(payload))


def _json_line(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


def _loop() -> int:
    """Worker-Schleife: eine Anfrage pro Zeile, eine Antwortzeile pro Anfrage."""
    stdin = sys.stdin.buffer
    while True:
        raw = stdin.readline(MAX_REQUEST_BYTES + 2)
        if not raw:
            return 0
        if len(raw) > MAX_REQUEST_BYTES + 1:
            # Rest der zu langen Zeile verwerfen, damit die nächste Anfrage synchron bleibt.
            while raw and not raw.endswith(b"\n"):
                raw = stdin.readline(MAX_REQUEST_BYTES + 2)
            result = failure_result("Probe-Anfrage ist zu groß.")
        else:
            result = _handle_request(raw)
        sys.stdout.write(_json_line(result.to_dict()) + "\n")
        sys.stdout.flush()


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--loop"]:
        return _loop()
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    result = _handle_request(raw)
    # Reines ASCII: die Ausgabe bleibt unabhängig von der Locale-Kodierung des
    # Kindprozesses (relevant für Windows-Tests und LC_ALL=C).
    sys.stdout.write(_json_line(result.to_dict()))
    sys.stdout.flush()
    return 0


class _LineReader(threading.Thread):
    """Liest Antwortzeilen des Workers, damit der Aufrufer ein Zeitlimit setzen kann."""

    def __init__(self, stream: BinaryIO, output: queue.Queue[Any]) -> None:
        super().__init__(daemon=True, name="awg-ha-probe-worker")
        self._stream = stream
        self._output = output

    def run(self) -> None:
        try:
            while True:
                line = self._stream.readline(MAX_OUTPUT_BYTES + 2)
                if not line:
                    break
                self._output.put(line)
        except (OSError, ValueError):
            pass
        finally:
            self._output.put(_EOF)


class SubprocessProbeRunner:
    """Führt ``execute_probe_request`` in einem dauerhaften, killbaren Worker aus."""

    def __init__(
        self,
        *,
        command: Sequence[str] | None = None,
        grace: float = 2.0,
        env: Mapping[str, str] | None = None,
        python: str | None = None,
        max_dns_timeouts: int = 3,
    ) -> None:
        if isinstance(grace, bool) or not isinstance(grace, (int, float)) or not 0 < grace <= 60:
            raise ValueError("grace muss zwischen 0 und 60 Sekunden liegen.")
        if isinstance(max_dns_timeouts, bool) or not isinstance(max_dns_timeouts, int) or max_dns_timeouts < 1:
            raise ValueError("max_dns_timeouts muss eine positive ganze Zahl sein.")
        self.grace = float(grace)
        self.max_dns_timeouts = max_dns_timeouts
        if command is None:
            interpreter = python or sys.executable
            if not interpreter:
                raise ValueError("Kein Python-Interpreter für den Probe-Unterprozess bekannt.")
            command = (interpreter, "-m", "ha.probe_exec", "--loop")
        self.command = tuple(str(part) for part in command)
        if not self.command:
            raise ValueError("command darf nicht leer sein.")
        if env is None:
            environment = dict(os.environ)
            package_root = str(Path(__file__).resolve().parent.parent)
            existing = environment.get("PYTHONPATH")
            environment["PYTHONPATH"] = (
                package_root + (os.pathsep + existing if existing else "")
            )
            self.env: dict[str, str] = environment
        else:
            self.env = dict(env)
        self._lock = threading.Lock()
        self._process: subprocess.Popen[bytes] | None = None
        self._lines: queue.Queue[Any] | None = None
        self._reader: _LineReader | None = None
        self._dns_timeouts = 0

    def _start_locked(self) -> subprocess.Popen[bytes]:
        process = subprocess.Popen(
            list(self.command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=self.env,
        )
        if process.stdin is None or process.stdout is None:
            process.kill()
            process.wait()
            raise OSError("Probe-Unterprozess hat keine Pipes.")
        lines: queue.Queue[Any] = queue.Queue()
        reader = _LineReader(process.stdout, lines)
        self._process = process
        self._lines = lines
        self._reader = reader
        self._dns_timeouts = 0
        reader.start()
        return process

    def _discard_locked(self, *, kill: bool = False) -> int | None:
        process = self._process
        reader = self._reader
        self._process = None
        self._lines = None
        self._reader = None
        self._dns_timeouts = 0
        if process is None:
            return None
        try:
            if process.stdin is not None:
                process.stdin.close()
        except (OSError, ValueError):
            pass
        if kill and process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
        try:
            process.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            try:
                process.kill()
            except OSError:
                pass
            try:
                process.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
        if reader is not None and reader.is_alive():
            reader.join(timeout=1.0)
        try:
            if process.stdout is not None:
                process.stdout.close()
        except (OSError, ValueError):
            pass
        return process.returncode

    def close(self) -> None:
        """Worker beenden; der nächste Aufruf startet bei Bedarf einen neuen."""
        with self._lock:
            self._discard_locked()

    @staticmethod
    def _send_locked(process: subprocess.Popen[bytes], payload: bytes) -> bool:
        try:
            if process.stdin is None:
                return False
            process.stdin.write(payload)
            process.stdin.flush()
            return True
        except (OSError, ValueError):
            return False

    def __call__(
        self, target: ProbeTarget, *, interface: str, mark: int | None, timeout: float
    ) -> ProbeResult:
        if not isinstance(target, ProbeTarget):
            raise ValueError("SubprocessProbeRunner benötigt ein ProbeTarget.")
        request = {
            "url": target.url,
            "expect_contains": target.expect_contains,
            "interface": interface,
            "mark": mark,
            "timeout": float(timeout),
        }
        payload = (
            json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        )
        started = time.monotonic()
        with self._lock:
            process = self._process
            if process is None or process.poll() is not None or self._lines is None:
                self._discard_locked()
                try:
                    process = self._start_locked()
                except OSError as exc:
                    return failure_result(
                        f"Probe-Unterprozess konnte nicht gestartet werden: {type(exc).__name__}"
                    )
            if not self._send_locked(process, payload):
                # Der Worker kann zwischen zwei Proben gestorben sein: einmal neu starten.
                self._discard_locked()
                try:
                    process = self._start_locked()
                except OSError as exc:
                    return failure_result(
                        f"Probe-Unterprozess konnte nicht gestartet werden: {type(exc).__name__}"
                    )
                if not self._send_locked(process, payload):
                    self._discard_locked(kill=True)
                    return failure_result("Probe-Unterprozess konnte die Anfrage nicht annehmen.")
            lines = self._lines
            assert lines is not None
            try:
                item = lines.get(timeout=float(timeout) + self.grace)
            except queue.Empty:
                self._discard_locked(kill=True)
                return failure_result(
                    "Probe-Unterprozess hat das Zeitbudget überschritten und wurde beendet."
                )
            if item is _EOF:
                code = self._discard_locked()
                return failure_result(f"Probe-Unterprozess endete mit Code {code}.")
            line = item
            if len(line) > MAX_OUTPUT_BYTES + 1:
                self._discard_locked(kill=True)
                return failure_result("Probe-Unterprozess lieferte zu viel Ausgabe.")
            try:
                raw = json.loads(line.decode("utf-8"))
                result = ProbeResult.from_dict(raw)
            except (ValueError, UnicodeError, TypeError):
                self._discard_locked(kill=True)
                return failure_result("Probe-Unterprozess lieferte kein gültiges Ergebnis.")
            if result.error == DNS_TIMEOUT_MESSAGE:
                # Der Worker hat einen hängenden Resolver-Thread zurückgelassen.
                # Nach N solchen Zeitüberschreitungen wird er stillgelegt; der
                # nächste Aufruf startet einen frischen Worker.
                self._dns_timeouts += 1
                if self._dns_timeouts >= self.max_dns_timeouts:
                    self._discard_locked()
        elapsed_ms = max(0.0, (time.monotonic() - started) * 1000.0)
        if result.ok:
            return result
        return ProbeResult(
            ok=False,
            checked_at=result.checked_at,
            latency_ms=result.latency_ms if result.latency_ms > 0 else elapsed_ms,
            http_status=result.http_status,
            resolved_ip=result.resolved_ip,
            bytes_read=result.bytes_read,
            error=result.error or "Probe fehlgeschlagen.",
        )


if __name__ == "__main__":  # pragma: no cover - Kindprozess
    raise SystemExit(main())
