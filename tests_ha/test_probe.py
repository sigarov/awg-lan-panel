from __future__ import annotations

import http.server
import ssl
import socket
import threading
import time
from pathlib import Path

import pytest

import ha.probe as probe_module
from ha.model import ProbeTarget
from ha.probe import (
    MAX_RESPONSE_BYTES,
    ProbeResult,
    ProbeFailure,
    _SO_BINDTODEVICE,
    _SO_MARK,
    _exchange,
    resolve_public_ipv4,
    run_probe,
)


PUBLIC_IP = "8.8.8.8"
PUBLIC_IP_2 = "1.1.1.1"


def public_resolver(host, port, family, kind):
    assert host == "probe.example.test"
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (PUBLIC_IP, 0))]


def test_default_tls_context_is_created_once(monkeypatch):
    created = []
    sentinel = object()

    def fake_context():
        created.append(1)
        return sentinel

    monkeypatch.setattr(probe_module, "_DEFAULT_TLS_CONTEXT", None)
    monkeypatch.setattr(probe_module.ssl, "create_default_context", fake_context)
    assert probe_module._default_tls_context() is sentinel
    assert probe_module._default_tls_context() is sentinel
    assert len(created) == 1


def target(marker="awg-probe-ok"):
    return ProbeTarget(url="https://probe.example.test/status?probe=1", expect_contains=marker)


def test_successful_probe_requires_status_bytes_and_marker():
    seen = []

    def exchange(t, ip, interface, mark, timeout):
        seen.append((t, ip, interface, mark, timeout))
        return 200, b"prefix awg-probe-ok suffix"

    t = target()
    result = run_probe(
        t,
        interface="awglan",
        mark=19024,
        timeout=1.2,
        resolver=public_resolver,
        exchange=exchange,
        now=lambda: 1_700_000_000.0,
        monotonic=iter([10.0, 10.05]).__next__,
    )
    assert result.ok is True
    assert result.error is None
    assert result.http_status == 200
    assert result.resolved_ip == PUBLIC_IP
    assert result.bytes_read == len(b"prefix awg-probe-ok suffix")
    assert result.latency_ms == pytest.approx(50.0)
    assert result.checked_at == 1_700_000_000.0
    assert seen == [(t, PUBLIC_IP, "awglan", 19024, 1.2)]


@pytest.mark.parametrize(("status", "body", "needle"), [
    (503, b"awg-probe-ok", "HTTP-Status 503"),
    (302, b"", "HTTP-Status 302"),
    (200, b"falsche antwort", "Inhaltsmarker fehlt"),
])
def test_http_failure_is_not_a_healthy_probe(status, body, needle):
    result = run_probe(
        target(),
        interface="awglan",
        resolver=public_resolver,
        exchange=lambda *args: (status, body),
        now=lambda: 123.0,
        monotonic=iter([4.0, 4.1]).__next__,
    )
    assert result.ok is False
    assert needle in result.error
    assert result.http_status == status
    assert result.resolved_ip == PUBLIC_IP
    assert result.latency_ms == pytest.approx(100.0)


def test_2xx_without_marker_is_allowed_and_counts_received_bytes():
    t = ProbeTarget(url="https://probe.example.test/empty")
    result = run_probe(
        t,
        interface="awglan",
        resolver=public_resolver,
        exchange=lambda *args: (204, b""),
        monotonic=iter([1.0, 1.0]).__next__,
    )
    assert result.ok is True
    assert result.http_status == 204
    assert result.bytes_read == 0


def test_probe_result_serialization_roundtrip_and_validation():
    result = run_probe(
        target(),
        interface="awglan",
        resolver=public_resolver,
        exchange=lambda *args: (200, b"awg-probe-ok"),
        now=lambda: 100.0,
        monotonic=iter([1.0, 1.02]).__next__,
    )
    assert ProbeResult.from_dict(result.to_dict()) == result
    bad = result.to_dict()
    bad["extra"] = 1
    with pytest.raises(ValueError):
        ProbeResult.from_dict(bad)
    bad = result.to_dict()
    bad["bytes_read"] = MAX_RESPONSE_BYTES + 1
    with pytest.raises(ValueError):
        ProbeResult.from_dict(bad)
    bad = result.to_dict()
    bad["ok"] = "true"
    with pytest.raises(ValueError):
        ProbeResult.from_dict(bad)
    for key in ("checked_at", "latency_ms"):
        bad = result.to_dict()
        bad[key] = float("nan")
        with pytest.raises(ValueError):
            ProbeResult.from_dict(bad)
        bad[key] = True
        with pytest.raises(ValueError):
            ProbeResult.from_dict(bad)
        bad[key] = 10**400
        with pytest.raises(ValueError):
            ProbeResult.from_dict(bad)


def test_dns_must_not_return_private_or_mixed_addresses():
    used = []

    def exchange(*args):
        used.append(args)
        return 200, b"awg-probe-ok"

    for answers in (
        [("192.168.10.1",)],
        [("127.0.0.1",)],
        [("100.64.1.1",)],
        [("224.0.0.1",)],
        [("239.1.2.3",)],
        [(PUBLIC_IP,), ("10.0.0.1",)],
    ):
        def resolver(host, port, family, kind, answers=answers):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (item[0], 0))
                for item in answers
            ]

        result = run_probe(target(), interface="awglan", resolver=resolver,
                           exchange=exchange, now=lambda: 5.0)
        assert result.ok is False
        assert "öffentliche" in result.error
        assert result.resolved_ip is None
        assert used == []


def test_literal_private_ip_is_rejected_without_calling_resolver():
    called = []

    def resolver(*args):
        called.append(args)
        return public_resolver(*args)

    result = run_probe(
        ProbeTarget(url="http://192.168.10.1/probe"),
        interface="awglan",
        resolver=resolver,
        exchange=lambda *args: (200, b""),
    )
    assert result.ok is False
    assert "öffentliche" in result.error
    assert called == []
    multicast = run_probe(
        ProbeTarget(url="http://224.0.0.1/probe"),
        interface="awglan",
        resolver=resolver,
        exchange=lambda *args: (200, b""),
    )
    assert multicast.ok is False
    assert called == []


def test_private_targets_are_allowed_only_with_test_switch(monkeypatch):
    # Produktion: private DNS-Antworten bleiben abgelehnt (Tunnel-Nachweis).
    resolver = lambda *args: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.88.0.9", 0))
    ]
    result = run_probe(target(), interface="awglan", resolver=resolver,
                       exchange=lambda *args: (200, b""))
    assert result.ok is False
    assert "nicht öffentliche" in result.error

    # Testaufbauten (offline E2E): HA_PROBE_ALLOW_PRIVATE=1 erlaubt private Ziele.
    monkeypatch.setenv("HA_PROBE_ALLOW_PRIVATE", "1")
    used = []

    def exchange(*args):
        used.append(args)
        return 200, b"awg-probe-ok"

    result = run_probe(target(), interface="awglan", resolver=resolver,
                       exchange=exchange)
    assert result.ok is True
    assert result.resolved_ip == "10.88.0.9"
    assert len(used) == 1
    assert used[0][1] == "10.88.0.9"


def test_dns_errors_no_answers_and_invalid_answers_become_failed_results():
    def broken(*args):
        raise OSError("resolver down")

    result = run_probe(target(), interface="awglan", resolver=broken,
                       exchange=lambda *args: (200, b""))
    assert result.ok is False and "DNS-Auflösung" in result.error

    result = run_probe(target(), interface="awglan",
                       resolver=lambda *args: [], exchange=lambda *args: (200, b""))
    assert result.ok is False and "keine IPv4" in result.error

    result = run_probe(
        target(), interface="awglan",
        resolver=lambda *args: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("kaputt", 0))],
        exchange=lambda *args: (200, b""),
    )
    assert result.ok is False and "keine gültige IPv4" in result.error


def test_resolve_public_ipv4_deduplicates_and_uses_first_public_address():
    def resolver(*args):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (PUBLIC_IP_2, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (PUBLIC_IP, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (PUBLIC_IP_2, 0)),
        ]

    assert resolve_public_ipv4("probe.example.test", resolver=resolver) == PUBLIC_IP_2
    assert resolve_public_ipv4(PUBLIC_IP, resolver=resolver) == PUBLIC_IP
    with pytest.raises(ProbeFailure):
        resolve_public_ipv4("127.0.0.1", resolver=resolver)
    with pytest.raises(ProbeFailure):
        resolve_public_ipv4("224.0.0.1", resolver=resolver)


def test_dns_resolution_is_bounded_by_total_deadline():
    release = threading.Event()
    exchanged = []

    def slow_resolver(*args):
        release.wait(2.0)
        return public_resolver(*args)

    started = time.monotonic()
    try:
        result = run_probe(
            target(), interface="awglan", timeout=0.15, resolver=slow_resolver,
            exchange=lambda *args: exchanged.append(args) or (200, b"awg-probe-ok"),
        )
    finally:
        release.set()
    elapsed = time.monotonic() - started
    assert result.ok is False
    assert "Zeitbudget" in result.error and "DNS" in result.error
    assert elapsed < 2.5
    assert exchanged == []


@pytest.mark.parametrize(("interface", "mark", "timeout"), [
    ("bad/interface", None, 1.0),
    ("", None, 1.0),
    ("x" * 16, None, 1.0),
    ("awglan", 0, 1.0),
    ("awglan", True, 1.0),
    ("awglan", 0x80000000, 1.0),
    ("awglan", 1 << 32, 1.0),
    ("awglan", None, 0.0),
    ("awglan", None, float("nan")),
    ("awglan", None, True),
])
def test_invalid_probe_options_fail_before_network(interface, mark, timeout):
    result = run_probe(
        target(), interface=interface, mark=mark, timeout=timeout,
        resolver=lambda *args: pytest.fail("resolver must not be called"),
        exchange=lambda *args: pytest.fail("exchange must not be called"),
    )
    assert result.ok is False
    assert result.http_status is None


def test_invalid_target_and_mark_without_interface_fail_before_network():
    result = run_probe(
        ProbeTarget(url="ftp://probe.example.test/file"), interface="awglan",
        resolver=lambda *args: pytest.fail("resolver must not be called"),
        exchange=lambda *args: pytest.fail("exchange must not be called"),
    )
    assert result.ok is False
    with pytest.raises(ProbeFailure):
        _exchange(target(), PUBLIC_IP, None, 1, 1.0)


def test_exchange_exception_is_reported_and_keeps_timing():
    def exchange(*args):
        raise TimeoutError("simuliert")

    result = run_probe(
        target(), interface="awglan", resolver=public_resolver, exchange=exchange,
        now=lambda: 200.0, monotonic=iter([3.0, 3.2]).__next__,
    )
    assert result.ok is False
    assert "TimeoutError: simuliert" in result.error
    assert result.resolved_ip == PUBLIC_IP
    assert result.latency_ms == pytest.approx(200.0)
    assert result.checked_at == 200.0


def test_oversized_exchange_response_fails_closed():
    result = run_probe(
        target(), interface="awglan", resolver=public_resolver,
        exchange=lambda *args: (200, b"x" * (MAX_RESPONSE_BYTES + 1)),
    )
    assert result.ok is False
    assert "größer" in result.error
    assert result.bytes_read == MAX_RESPONSE_BYTES
    assert ProbeResult.from_dict(result.to_dict()) == result


def test_real_http_exchange_reads_response_from_local_server():
    body = b"local awg-probe-ok"
    seen = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen["path"] = self.path
            seen["host"] = self.headers.get("Host")
            seen["connection"] = self.headers.get("Connection")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        # Der Exchange wird hier direkt getestet; der normale Probe-Pfad lehnt
        # Loopback-Adressen bewusst vorher ab.
        t = ProbeTarget.from_dict({
            "url": f"http://probe.example.test:{port}/status?probe=1",
            "expect_contains": "awg-probe-ok",
        })
        status, received = _exchange(t, "127.0.0.1", None, None, 2.0)
        assert status == 200
        assert received == body
        assert seen == {
            "path": "/status?probe=1",
            "host": f"probe.example.test:{port}",
            "connection": "close",
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


class ConnectStopSocket:
    instances = []

    def __init__(self, family, kind, proto):
        self.arguments = (family, kind, proto)
        self.options = []
        self.timeout = None
        self.connected_to = None
        self.closed = False
        ConnectStopSocket.instances.append(self)

    def settimeout(self, timeout):
        self.timeout = timeout

    def setsockopt(self, level, option, value):
        self.options.append((level, option, value))

    def connect(self, address):
        self.connected_to = address
        raise OSError("connect simuliert gestoppt")

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def _reset_connectstop_sockets():
    """Kein Test sieht Instanzen eines vorherigen Tests (geteilter Zustand)."""
    ConnectStopSocket.instances.clear()
    yield
    ConnectStopSocket.instances.clear()


def test_real_exchange_binds_interface_sets_mark_and_connects_to_resolved_ip():
    ConnectStopSocket.instances.clear()
    result = run_probe(
        target(), interface="awglan", mark=0x4D50, timeout=1.25,
        resolver=public_resolver, socket_factory=ConnectStopSocket,
    )
    assert result.ok is False
    assert "connect simuliert gestoppt" in result.error
    assert result.resolved_ip == PUBLIC_IP
    assert len(ConnectStopSocket.instances) == 1
    fake = ConnectStopSocket.instances[0]
    assert fake.arguments == (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    # Das gemeinsame Zeitbudget wird nach der DNS-Auflösung fortgeschrieben.
    # Die Thread-Auflösung kann je nach Last einige 100 ms brauchen; deshalb
    # nur eine großzügige Untergrenze statt 1.2.
    assert 1.0 < fake.timeout <= 1.25
    assert (socket.SOL_SOCKET, _SO_BINDTODEVICE, b"awglan\0") in fake.options
    assert (socket.SOL_SOCKET, _SO_MARK, 0x4D50) in fake.options
    assert fake.connected_to == (PUBLIC_IP, 443)


def test_largest_python_supported_so_mark_is_accepted():
    ConnectStopSocket.instances.clear()
    result = run_probe(
        target(), interface="awglan", mark=0x7FFFFFFF,
        resolver=public_resolver, socket_factory=ConnectStopSocket,
    )
    assert result.ok is False
    fake = ConnectStopSocket.instances[0]
    assert (socket.SOL_SOCKET, _SO_MARK, 0x7FFFFFFF) in fake.options
    assert fake.closed is True


def test_real_exchange_can_omit_mark_but_still_binds_interface():
    ConnectStopSocket.instances.clear()
    result = run_probe(
        target(), interface="awglan", resolver=public_resolver,
        socket_factory=ConnectStopSocket,
    )
    assert result.ok is False
    fake = ConnectStopSocket.instances[0]
    assert (socket.SOL_SOCKET, _SO_BINDTODEVICE, b"awglan\0") in fake.options
    assert not any(option == _SO_MARK for _, option, _ in fake.options)
    assert fake.connected_to == (PUBLIC_IP, 443)


def test_exchange_enforces_total_deadline_against_slow_trickling_response():
    class TrickleHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                self.send_response(200)
                self.send_header("Content-Length", "20")
                self.end_headers()
                for _ in range(20):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.15)
            except OSError:
                pass

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TrickleHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        t = ProbeTarget(url=f"http://probe.example.test:{port}/", expect_contains=None)
        started = time.monotonic()
        with pytest.raises(ProbeFailure, match="Zeitbudget"):
            _exchange(t, "127.0.0.1", None, None, 0.3)
        elapsed = time.monotonic() - started
        assert elapsed < 3.0
        assert elapsed >= 0.2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_https_exchange_verifies_certificate_and_hostname():
    fixtures = Path(__file__).with_name("fixtures")
    cert_file = fixtures / "probe_test_cert.pem"
    key_file = fixtures / "probe_test_key.pem"
    body = b"tls awg-probe-ok"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    class QuietServer(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass

    server = QuietServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    # Das selbstsignierte Zertifikat ist ausschließlich ein Test-Fixture.
    server.socket = server_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        client_context = ssl.create_default_context(cafile=str(cert_file))
        good = ProbeTarget(
            url=f"https://probe.example.test:{port}/status",
            expect_contains="awg-probe-ok",
        )
        status, received = _exchange(
            good, "127.0.0.1", None, None, 2.0, tls_context=client_context
        )
        assert status == 200
        assert received == body

        wrong_name = ProbeTarget(
            url=f"https://wrong.example.test:{port}/status",
            expect_contains="awg-probe-ok",
        )
        with pytest.raises(ssl.SSLCertVerificationError):
            _exchange(wrong_name, "127.0.0.1", None, None, 2.0, tls_context=client_context)

        # Ohne eigens vertraute CA muss das selbstsignierte Zertifikat scheitern.
        with pytest.raises(ssl.SSLCertVerificationError):
            _exchange(good, "127.0.0.1", None, None, 2.0)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_https_exchange_enforces_total_deadline_against_trickling_response():
    fixtures = Path(__file__).with_name("fixtures")
    cert_file = fixtures / "probe_test_cert.pem"
    key_file = fixtures / "probe_test_key.pem"

    class TrickleHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                self.send_response(200)
                self.send_header("Content-Length", "20")
                self.end_headers()
                for _ in range(20):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.15)
            except OSError:
                pass

        def log_message(self, *args):
            pass

    class QuietServer(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass

    server = QuietServer(("127.0.0.1", 0), TrickleHandler)
    server.daemon_threads = True
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    server.socket = server_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        client_context = ssl.create_default_context(cafile=str(cert_file))
        t = ProbeTarget(url=f"https://probe.example.test:{port}/", expect_contains=None)
        started = time.monotonic()
        with pytest.raises(ProbeFailure, match="Zeitbudget"):
            _exchange(t, "127.0.0.1", None, None, 0.3, tls_context=client_context)
        elapsed = time.monotonic() - started
        assert elapsed < 3.0
        assert elapsed >= 0.2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_expired_timer_during_tls_wrap_cannot_escape_deadline_check():
    class RawSocket:
        def settimeout(self, timeout):
            pass

        def setsockopt(self, *args):
            pass

        def connect(self, address):
            pass

        def shutdown(self, how):
            # Das eigentlich laufende TLS-Socket ist hier nicht mehr dieses
            # Rohsocket-Objekt; genau dieses Fenster war die Race-Lücke.
            raise OSError("raw socket detached")

        def close(self):
            pass

    class Stream:
        def settimeout(self, timeout):
            pass

        def close(self):
            pass

    class Context:
        def wrap_socket(self, raw, *, server_hostname, do_handshake_on_connect):
            assert server_hostname == "probe.example.test"
            assert do_handshake_on_connect is False
            time.sleep(0.2)
            return Stream()

    t = ProbeTarget(url="https://probe.example.test/status", expect_contains=None)
    started = time.monotonic()
    with pytest.raises(ProbeFailure, match="Zeitbudget"):
        _exchange(
            t, PUBLIC_IP, "awglan", None, 0.08,
            socket_factory=lambda *args: RawSocket(),
            tls_context=Context(),
        )
    elapsed = time.monotonic() - started
    assert elapsed < 3.0


def test_https_handshake_is_bounded_even_if_server_never_answers():
    fixtures = Path(__file__).with_name("fixtures")
    client_context = ssl.create_default_context(cafile=str(fixtures / "probe_test_cert.pem"))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    accepted = threading.Event()
    release = threading.Event()

    def silent_server():
        try:
            listener.settimeout(2.0)
            connection, _ = listener.accept()
            accepted.set()
            release.wait(2.0)
            connection.close()
        except OSError:
            pass
        finally:
            listener.close()

    thread = threading.Thread(target=silent_server, daemon=True)
    thread.start()
    try:
        t = ProbeTarget(url=f"https://probe.example.test:{port}/", expect_contains=None)
        started = time.monotonic()
        with pytest.raises((ProbeFailure, TimeoutError), match="Zeitbudget|timed out"):
            _exchange(t, "127.0.0.1", None, None, 0.3, tls_context=client_context)
        elapsed = time.monotonic() - started
        assert elapsed < 3.0
        assert accepted.wait(1.0)
    finally:
        release.set()
        thread.join(timeout=2.0)
