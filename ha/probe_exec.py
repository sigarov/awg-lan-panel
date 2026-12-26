"""Killbarer Probe-Unterprozess und der Runner für den Host-Agenten.

``run_probe`` begrenzt DNS und HTTP bereits mit einem gemeinsamen Zeitbudget.
Ein hängender ``getaddrinfo``-Thread lässt sich aber nicht abbrechen und würde
im Agentenprozess fortleben. Deshalb startet der Agent jede Einzelprobe als
eigenen Python-Unterprozess; überschreitet er sein Budget (plus Gnadenfrist),
wird er hart beendet und als Fehlschlag gewertet.

Der Unterprozess liest genau ein JSON-Objekt von stdin und schreibt genau ein
:class:`ha.probe.ProbeResult`-JSON-Objekt nach stdout::

    {"url": "...", "expect_contains": null, "interface": "awglan",
     "mark": 18513, "timeout": 1.5}
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .model import ProbeTarget
from .probe import ProbeResult, run_probe

REQUEST_KEYS = {"url", "expect_contains", "interface", "mark", "timeout"}
MAX_REQUEST_BYTES = 16 * 1024
MAX_OUTPUT_BYTES = 64 * 1024


def failure_result(message: str, *, checked_at: float | None = None) -> ProbeResult:
    text = " ".join(str(message).split())
    if len(text) > 237:
        text = text[:236] + "…"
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


def main(argv: Sequence[str] | None = None) -> int:
    del argv
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    try:
        if len(raw) > MAX_REQUEST_BYTES:
            raise ValueError("Anfrage ist zu groß.")
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        result = failure_result(f"Probe-Anfrage nicht lesbar: {exc}")
    else:
        result = ProbeResult.from_dict(execute_probe_request(payload))
    # Reines ASCII: die Ausgabe bleibt unabhängig von der Locale-Kodierung des
    # Kindprozesses (relevant für Windows-Tests und LC_ALL=C).
    sys.stdout.write(json.dumps(result.to_dict(), ensure_ascii=True, separators=(",", ":")))
    sys.stdout.flush()
    return 0


class SubprocessProbeRunner:
    """Führt ``execute_probe_request`` als eigenen, killbaren Prozess aus."""

    def __init__(
        self,
        *,
        command: Sequence[str] | None = None,
        grace: float = 2.0,
        env: Mapping[str, str] | None = None,
        python: str | None = None,
    ) -> None:
        if isinstance(grace, bool) or not isinstance(grace, (int, float)) or not 0 < grace <= 60:
            raise ValueError("grace muss zwischen 0 und 60 Sekunden liegen.")
        self.grace = float(grace)
        if command is None:
            interpreter = python or sys.executable
            if not interpreter:
                raise ValueError("Kein Python-Interpreter für den Probe-Unterprozess bekannt.")
            command = (interpreter, "-m", "ha.probe_exec")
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
        payload = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        started = time.monotonic()
        try:
            completed = subprocess.run(
                list(self.command),
                input=payload,
                capture_output=True,
                timeout=float(timeout) + self.grace,
                env=self.env,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return failure_result(
                "Probe-Unterprozess hat das Zeitbudget überschritten und wurde beendet."
            )
        except OSError as exc:
            return failure_result(f"Probe-Unterprozess konnte nicht gestartet werden: {type(exc).__name__}")
        elapsed_ms = max(0.0, (time.monotonic() - started) * 1000.0)
        if completed.returncode != 0:
            return failure_result(
                f"Probe-Unterprozess endete mit Code {completed.returncode}."
            )
        stdout = completed.stdout or b""
        if len(stdout) > MAX_OUTPUT_BYTES:
            return failure_result("Probe-Unterprozess lieferte zu viel Ausgabe.")
        try:
            raw = json.loads(stdout.decode("utf-8"))
            result = ProbeResult.from_dict(raw)
        except (ValueError, UnicodeError, TypeError):
            return failure_result("Probe-Unterprozess lieferte kein gültiges Ergebnis.")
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
