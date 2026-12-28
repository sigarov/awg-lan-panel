"""Dünner Wrapper um ``subprocess.run`` für ``ip`` und ``keepalived``.

Der Runner liefert immer ein :class:`CommandResult` und wirft nicht: fehlende
Programme (Code 127) und Zeitüberschreitungen (Code 124) werden wie jeder
andere Fehlschlag behandelt. Tests ersetzen ihn durch einen einfachen Fake.
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from dataclasses import dataclass

from .common import single_line


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


def run_command(args: Sequence[str], *, timeout: float = 15.0) -> CommandResult:
    try:
        completed = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return CommandResult(124, "", f"Zeitüberschreitung nach {timeout:g}s.")
    except OSError as exc:
        return CommandResult(127, "", f"{type(exc).__name__}: {exc}")
    return CommandResult(completed.returncode, completed.stdout or "", completed.stderr or "")


def detail(result: CommandResult, *, limit: int = 280) -> str:
    """Kurze, einzeilige Fehlerbeschreibung für Statusmeldungen."""
    text = single_line(result.stderr or result.stdout or "", limit=limit)
    return text or f"Exit-Code {result.returncode}"
