"""Dünner Wrapper um ``subprocess`` für ``ip`` und ``keepalived``.

Der Runner liefert immer ein :class:`CommandResult` und wirft nicht: fehlende
Programme (Code 127) und Zeitüberschreitungen (Code 124) werden wie jeder
andere Fehlschlag behandelt. Bei einer Zeitüberschreitung wird die gesamte
Prozessgruppe beendet, damit keine Kinderprozesse überleben (z. B. ein
Userspace-Binary, das die geerbten Pipes offen hält). Tests ersetzen den
Runner durch einen einfachen Fake.
"""

from __future__ import annotations

import os
import signal
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass

from .common import single_line

KILL_GRACE_SECONDS = 5.0


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


def _terminate_process_group(process: subprocess.Popen[str]) -> None:
    """Beendet den Prozess samt Kindprozessen (kein überlebendes Binary)."""
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError):
            pass
    try:
        process.kill()
    except OSError:
        pass


def run_command(args: Sequence[str], *, timeout: float = 15.0) -> CommandResult:
    try:
        process = subprocess.Popen(
            list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        )
    except OSError as exc:
        return CommandResult(127, "", f"{type(exc).__name__}: {exc}")
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminate_process_group(process)
        try:
            process.communicate(timeout=KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        return CommandResult(124, "", f"Zeitüberschreitung nach {timeout:g}s.")
    return CommandResult(process.returncode, stdout or "", stderr or "")


def detail(result: CommandResult, *, limit: int = 280) -> str:
    """Kurze, einzeilige Fehlerbeschreibung für Statusmeldungen."""
    text = single_line(result.stderr or result.stdout or "", limit=limit)
    return text or f"Exit-Code {result.returncode}"
