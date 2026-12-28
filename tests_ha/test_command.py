"""Direkte Tests für den Subprozess-Wrapper ``ha.command``."""

from __future__ import annotations

import sys
import time

from ha.command import CommandResult, detail, run_command


def test_run_command_captures_stdout_and_returncode():
    result = run_command([sys.executable, "-c", "print('hallo')"])
    assert result.returncode == 0
    assert result.stdout.strip() == "hallo"
    assert result.stderr == ""


def test_run_command_missing_program_reports_127():
    result = run_command(["gibt-es-nicht-xyz-123"])
    assert result.returncode == 127
    assert result.stderr  # OSError-Text (FileNotFoundError auf POSIX/Windows)


def test_run_command_timeout_reports_124_and_kills_process_group():
    # Ein Kindprozess hält die Pipes offen; der Runner darf trotzdem nicht
    # hängen und muss die Gruppe beenden (kein überlebendes Enkelkind).
    code = (
        "import subprocess, sys, time; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)']); "
        "time.sleep(30)"
    )
    started = time.monotonic()
    result = run_command([sys.executable, "-c", code], timeout=0.2)
    assert result.returncode == 124
    assert "Zeitüberschreitung" in result.stderr
    assert time.monotonic() - started < 10.0


def test_run_command_reports_program_errors_with_rc_and_stderr():
    result = run_command([sys.executable, "-c", "import sys; print('fehler', file=sys.stderr); sys.exit(3)"])
    assert result.returncode == 3
    assert result.stderr.strip() == "fehler"


def test_detail_prefers_stderr_and_limits_length():
    assert detail(CommandResult(1, "out", "fehler")) == "fehler"
    assert detail(CommandResult(1, "", "")) == "Exit-Code 1"
    truncated = detail(CommandResult(1, "", "x" * 500), limit=10)
    assert len(truncated) <= 10
    assert truncated.startswith("x" * 9) and truncated.endswith("…")
