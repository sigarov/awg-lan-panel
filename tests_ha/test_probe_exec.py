from __future__ import annotations

import io
import json
import os
import sys
import time
from pathlib import Path

import pytest

from ha import probe_exec
from ha.model import ProbeTarget
from ha.probe import ProbeResult
from ha.probe_exec import SubprocessProbeRunner, execute_probe_request

PAYLOAD = {
    "url": "https://status.example.test/health",
    "expect_contains": "ok",
    "interface": "awglan",
    "mark": 0x4841,
    "timeout": 1.5,
}

STUB_OK = (
    "import sys, json; sys.stdin.buffer.readline(); "
    "print(json.dumps({'ok': True, 'checked_at': 42.0, 'latency_ms': 3.5, "
    "'http_status': 200, 'resolved_ip': '8.8.8.8', 'bytes_read': 2, 'error': None}))"
)


def test_execute_probe_request_passes_validated_fields_to_run_probe(monkeypatch):
    seen = {}

    def fake_run_probe(target, *, interface, mark, timeout):
        seen.update(target=target, interface=interface, mark=mark, timeout=timeout)
        return ProbeResult(
            ok=True, checked_at=42.0, latency_ms=1.5, http_status=200,
            resolved_ip="8.8.8.8", bytes_read=2,
        )

    monkeypatch.setattr(probe_exec, "run_probe", fake_run_probe)
    result = execute_probe_request(PAYLOAD)
    assert result["ok"] is True
    assert result["http_status"] == 200
    assert seen["target"] == ProbeTarget(url=PAYLOAD["url"], expect_contains="ok")
    assert seen["interface"] == "awglan"
    assert seen["mark"] == 0x4841
    assert seen["timeout"] == 1.5


def test_execute_probe_request_turns_probe_failure_into_result(monkeypatch):
    def fake_run_probe(target, *, interface, mark, timeout):
        return ProbeResult(ok=False, checked_at=7.0, latency_ms=4.0, error="Zeitbudget")

    monkeypatch.setattr(probe_exec, "run_probe", fake_run_probe)
    result = execute_probe_request(PAYLOAD)
    assert result["ok"] is False
    assert result["error"] == "Zeitbudget"


@pytest.mark.parametrize("payload", [
    None,
    [],
    {**PAYLOAD, "extra": 1},
    {key: value for key, value in PAYLOAD.items() if key != "url"},
    {**PAYLOAD, "url": "http://127.0.0.1/"},  # Model ablehnen: nicht öffentlich
    {**PAYLOAD, "timeout": "1.5"},
    {**PAYLOAD, "interface": None},
])
def test_execute_probe_request_rejects_invalid_payload(payload, monkeypatch):
    called = []
    monkeypatch.setattr(probe_exec, "run_probe", lambda *a, **k: called.append(1))
    result = execute_probe_request(payload)
    assert result["ok"] is False
    assert isinstance(result["error"], str) and result["error"]
    assert called == []


def test_probe_exec_main_reads_stdin_and_writes_one_result(monkeypatch, capsys):
    captured = {}

    def fake_run_probe(target, *, interface, mark, timeout):
        captured.update(interface=interface, mark=mark, timeout=timeout)
        return ProbeResult(ok=True, checked_at=1.0, latency_ms=0.5, http_status=204)

    monkeypatch.setattr(probe_exec, "run_probe", fake_run_probe)
    monkeypatch.setattr(
        sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(PAYLOAD).encode("utf-8")))
    )
    assert probe_exec.main([]) == 0
    out = capsys.readouterr().out
    assert out.count("\n") == 0
    parsed = json.loads(out)
    assert parsed["ok"] is True and parsed["http_status"] == 204
    assert captured == {"interface": "awglan", "mark": 0x4841, "timeout": 1.5}


def test_probe_exec_main_reports_broken_json(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"kein json")))
    assert probe_exec.main([]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["ok"] is False
    assert "nicht lesbar" in parsed["error"]


def test_subprocess_runner_accepts_valid_child_result():
    runner = SubprocessProbeRunner(
        command=[sys.executable, "-c", STUB_OK], grace=2.0, env=dict(os.environ)
    )
    target = ProbeTarget(url=PAYLOAD["url"], expect_contains="ok")
    result = runner(target, interface="awglan", mark=0x4841, timeout=1.0)
    assert result.ok is True
    assert result.http_status == 200
    assert result.resolved_ip == "8.8.8.8"
    assert result.latency_ms == pytest.approx(3.5)
    assert result.checked_at == 42.0


def test_subprocess_runner_kills_hung_child_after_grace():
    runner = SubprocessProbeRunner(
        command=[sys.executable, "-c", "import time; time.sleep(30)"],
        grace=0.3, env=dict(os.environ),
    )
    target = ProbeTarget(url=PAYLOAD["url"])
    started = time.monotonic()
    result = runner(target, interface="awglan", mark=None, timeout=0.05)
    elapsed = time.monotonic() - started
    assert result.ok is False
    assert "Zeitbudget" in result.error
    assert elapsed < 10.0


def test_subprocess_runner_handles_nonzero_exit_and_invalid_output():
    target = ProbeTarget(url=PAYLOAD["url"])
    nonzero = SubprocessProbeRunner(
        command=[sys.executable, "-c", "import sys; sys.exit(3)"],
        grace=2.0, env=dict(os.environ),
    )
    result = nonzero(target, interface="awglan", mark=None, timeout=1.0)
    assert result.ok is False and "Code 3" in result.error
    garbage = SubprocessProbeRunner(
        command=[sys.executable, "-c", "print('nicht json')"],
        grace=2.0, env=dict(os.environ),
    )
    result = garbage(target, interface="awglan", mark=None, timeout=1.0)
    assert result.ok is False and "gültiges Ergebnis" in result.error


def test_subprocess_runner_passes_through_child_failure_result():
    child = (
        "import sys, json; sys.stdin.buffer.readline(); "
        "print(json.dumps({'ok': False, 'checked_at': 1.0, 'latency_ms': 2.0, "
        "'http_status': None, 'resolved_ip': None, 'bytes_read': 0, 'error': 'HTTP-Status 503'}))"
    )
    runner = SubprocessProbeRunner(
        command=[sys.executable, "-c", child], grace=2.0, env=dict(os.environ)
    )
    result = runner(
        ProbeTarget(url=PAYLOAD["url"]), interface="awglan", mark=None, timeout=1.0
    )
    assert result.ok is False
    assert result.error == "HTTP-Status 503"
    assert result.latency_ms == pytest.approx(2.0)


def test_default_runner_uses_module_and_sets_package_path():
    runner = SubprocessProbeRunner(python=sys.executable)
    assert runner.command == (sys.executable, "-m", "ha.probe_exec", "--loop")
    package_root = str(Path(probe_exec.__file__).resolve().parent.parent)
    assert package_root in runner.env["PYTHONPATH"].split(os.pathsep)
    assert runner.grace == 2.0
    with pytest.raises(ValueError):
        SubprocessProbeRunner(grace=0)
    with pytest.raises(ValueError):
        SubprocessProbeRunner(command=[])
    with pytest.raises(ValueError):
        SubprocessProbeRunner(max_dns_timeouts=0)


def test_default_runner_really_executes_probe_exec_module():
    runner = SubprocessProbeRunner(python=sys.executable, grace=3.0)
    target = ProbeTarget(url=PAYLOAD["url"])
    try:
        result = runner(target, interface="", mark=None, timeout=0.3)
        assert result.ok is False
        assert "Tunnel-Interface" in result.error
    finally:
        runner.close()


def test_persistent_runner_reuses_worker_process():
    loop_stub = (
        "import sys, json, os\n"
        "for line in sys.stdin.buffer:\n"
        "    print(json.dumps({'ok': True, 'checked_at': 42.0, 'latency_ms': 3.5, "
        "'http_status': 200, 'resolved_ip': '8.8.8.8', 'bytes_read': os.getpid(), "
        "'error': None}), flush=True)\n"
    )
    runner = SubprocessProbeRunner(
        command=[sys.executable, "-c", loop_stub], grace=2.0, env=dict(os.environ)
    )
    target = ProbeTarget(url=PAYLOAD["url"], expect_contains="ok")
    try:
        first = runner(target, interface="awglan", mark=0x4841, timeout=1.0)
        second = runner(target, interface="awglan", mark=0x4841, timeout=1.0)
        assert first.ok is True and second.ok is True
        assert first.bytes_read == second.bytes_read > 0
    finally:
        runner.close()


def test_persistent_runner_reuses_worker_after_failed_result():
    loop_stub = (
        "import sys, json, os\n"
        "for line in sys.stdin.buffer:\n"
        "    print(json.dumps({'ok': False, 'checked_at': 1.0, 'latency_ms': 2.0, "
        "'http_status': None, 'resolved_ip': None, 'bytes_read': os.getpid(), "
        "'error': 'HTTP-Status 503'}), flush=True)\n"
    )
    runner = SubprocessProbeRunner(
        command=[sys.executable, "-c", loop_stub], grace=2.0, env=dict(os.environ)
    )
    target = ProbeTarget(url=PAYLOAD["url"])
    try:
        first = runner(target, interface="awglan", mark=None, timeout=1.0)
        second = runner(target, interface="awglan", mark=None, timeout=1.0)
        assert first.ok is False and second.ok is False
        assert first.error == "HTTP-Status 503" and second.error == "HTTP-Status 503"
        assert first.bytes_read == second.bytes_read > 0
    finally:
        runner.close()


def test_persistent_runner_restarts_worker_after_timeout(tmp_path):
    marker = tmp_path / "worker-started"
    loop_stub = (
        "import sys, json, os, time\n"
        "marker = sys.argv[1]\n"
        "for line in sys.stdin.buffer:\n"
        "    if not os.path.exists(marker):\n"
        "        open(marker, 'w').write('1')\n"
        "        time.sleep(30)\n"
        "    print(json.dumps({'ok': True, 'checked_at': 42.0, 'latency_ms': 3.5, "
        "'http_status': 200, 'resolved_ip': '8.8.8.8', 'bytes_read': 2, "
        "'error': None}), flush=True)\n"
    )
    runner = SubprocessProbeRunner(
        command=[sys.executable, "-c", loop_stub, str(marker)],
        grace=0.3,
        env=dict(os.environ),
    )
    target = ProbeTarget(url=PAYLOAD["url"])
    try:
        first = runner(target, interface="awglan", mark=None, timeout=0.05)
        assert first.ok is False
        assert "Zeitbudget" in first.error
        second = runner(target, interface="awglan", mark=None, timeout=1.0)
        assert second.ok is True
    finally:
        runner.close()


def test_persistent_runner_restarts_worker_after_repeated_dns_timeouts():
    loop_stub = (
        "import sys, json, os\n"
        "for line in sys.stdin.buffer:\n"
        "    print(json.dumps({'ok': False, 'checked_at': 1.0, 'latency_ms': os.getpid(), "
        "'http_status': None, 'resolved_ip': None, 'bytes_read': 0, "
        "'error': 'Probe-Zeitbudget bei der DNS-Auflösung überschritten.'}), flush=True)\n"
    )
    runner = SubprocessProbeRunner(
        command=[sys.executable, "-c", loop_stub],
        grace=2.0,
        env=dict(os.environ),
        max_dns_timeouts=2,
    )
    target = ProbeTarget(url=PAYLOAD["url"])
    try:
        results = [runner(target, interface="awglan", mark=None, timeout=1.0) for _ in range(3)]
        assert all(r.ok is False and "DNS-Auflösung" in r.error for r in results)
        assert results[0].latency_ms == results[1].latency_ms  # gleicher Worker
        assert results[2].latency_ms != results[0].latency_ms  # frischer Worker
    finally:
        runner.close()


def test_probe_exec_loop_answers_every_request(monkeypatch, capsys):
    def fake_run_probe(target, *, interface, mark, timeout):
        return ProbeResult(
            ok=True, checked_at=1.0, latency_ms=0.5, http_status=204, bytes_read=mark or 0
        )

    monkeypatch.setattr(probe_exec, "run_probe", fake_run_probe)
    first = json.dumps(PAYLOAD)
    second = json.dumps({**PAYLOAD, "timeout": 1.0})
    monkeypatch.setattr(
        sys, "stdin", io.TextIOWrapper(io.BytesIO((first + "\n" + second + "\n").encode("utf-8")))
    )
    assert probe_exec.main(["--loop"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    parsed = [json.loads(line) for line in lines]
    assert all(item["ok"] is True and item["http_status"] == 204 for item in parsed)
