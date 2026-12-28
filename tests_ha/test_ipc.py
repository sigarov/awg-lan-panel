from __future__ import annotations

import json
import os
import socket
import stat
import threading

import pytest

from ha.ipc import (
    MAX_REQUEST_BYTES,
    IpcClientError,
    IpcError,
    IpcServer,
    Request,
    call,
    dispatch_request,
    parse_request,
    request,
    serve_connection,
)


def test_parse_request_accepts_minimal_and_full_forms():
    assert parse_request(b'{"command":"status"}\n') == Request("status", {})
    assert parse_request('{"command": "maintenance", "args": {"active": true}}\n') == Request(
        "maintenance", {"active": True}
    )
    assert parse_request(b'{"command":"probe_now","args":{}}   ').command == "probe_now"


def test_parse_request_rejects_malformed_input():
    for raw in (
        b"",
        b"kein json",
        b"[]",
        b'"text"',
        b'{"command":"Status"}',
        b'{"command":""}',
        b'{"command":"status","extra":1}',
        b'{"command":"status","args":[]}',
        b'{"command":"status","args":{},"command":"enable"}',
        b"\xff\xfe",
        json.dumps({"command": "status", "args": {"x": "y" * MAX_REQUEST_BYTES}}).encode(),
    ):
        with pytest.raises(IpcError) as excinfo:
            parse_request(raw)
        assert excinfo.value.code == "bad_request"


def test_dispatch_request_returns_ok_result_and_errors():
    def handler(command, args):
        if command == "boom":
            raise IpcError("invalid_state", "nicht erlaubt")
        if command == "crash":
            raise RuntimeError("geheime Details")
        return {"command": command, "args": args}

    success = dispatch_request(handler, b'{"command":"status","args":{}}\n')
    assert success == {"ok": True, "result": {"command": "status", "args": {}}}
    denied = dispatch_request(handler, b'{"command":"boom"}\n')
    assert denied == {
        "ok": False,
        "error": {"code": "invalid_state", "message": "nicht erlaubt"},
    }
    crashed = dispatch_request(handler, b'{"command":"crash"}\n')
    assert crashed["ok"] is False
    assert crashed["error"]["code"] == "internal"
    assert "geheime" not in crashed["error"]["message"]
    assert dispatch_request(handler, b"kaputt")["error"]["code"] == "bad_request"


def _roundtrip(raw: bytes, handler, **kwargs):
    client, server = socket.socketpair()
    try:
        thread = threading.Thread(
            target=serve_connection, args=(server, handler), kwargs=kwargs, daemon=True
        )
        thread.start()
        client.sendall(raw)
        client.settimeout(5.0)
        data = bytearray()
        while b"\n" not in data:
            chunk = client.recv(65536)
            if not chunk:
                break
            data.extend(chunk)
        thread.join(timeout=5.0)
        assert not thread.is_alive()
        assert data, "keine Antwort erhalten"
        return json.loads(data.split(b"\n", 1)[0].decode("utf-8"))
    finally:
        client.close()
        server.close()


def test_serve_connection_answers_one_request():
    response = _roundtrip(
        b'{"command":"status","args":{}}\n',
        lambda command, args: {"echo": command},
    )
    assert response == {"ok": True, "result": {"echo": "status"}}


def test_serve_connection_enforces_allowed_uids():
    called = []
    handler = lambda command, args: called.append(command) or {"ok": True}
    forbidden = _roundtrip(
        b'{"command":"status"}\n', handler,
        allowed_uids=frozenset({1000}), peer_uid=lambda conn: 2000,
    )
    assert forbidden["ok"] is False and forbidden["error"]["code"] == "forbidden"
    assert called == []
    allowed = _roundtrip(
        b'{"command":"status"}\n', handler,
        allowed_uids=frozenset({1000}), peer_uid=lambda conn: 1000,
    )
    assert allowed == {"ok": True, "result": {"ok": True}}
    assert called == ["status"]
    unreadable = _roundtrip(
        b'{"command":"status"}\n', handler,
        allowed_uids=frozenset({1000}), peer_uid=lambda conn: None,
    )
    assert unreadable["error"]["code"] == "forbidden"


def test_serve_connection_rejects_oversized_request_without_newline():
    huge = b'{"command":"' + b"a" * (MAX_REQUEST_BYTES + 100)
    response = _roundtrip(huge, lambda command, args: {"nie": True})
    assert response["ok"] is False
    assert response["error"]["code"] == "bad_request"


def test_serve_connection_ignores_empty_input():
    client, server = socket.socketpair()
    try:
        client.sendall(b"\n")
        serve_connection(server, lambda command, args: {"nie": True}, timeout=0.3)
        client.settimeout(0.2)
        with pytest.raises(socket.timeout):
            client.recv(100)
    finally:
        client.close()
        server.close()


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Unix-Sockets nur mit AF_UNIX")
def test_unix_server_and_client_roundtrip(tmp_path):
    path = tmp_path / "agent.sock"
    server = IpcServer(path, lambda command, args: {"echo": command, "args": args})
    server.start_listening()
    server.start()
    try:
        raw = request(path, "status")
        assert raw == {"ok": True, "result": {"echo": "status", "args": {}}}
        assert call(path, "enable") == {"echo": "enable", "args": {}}
    finally:
        server.stop()
    assert not path.exists()
    assert server.error is None


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Unix-Sockets nur mit AF_UNIX")
def test_unix_client_reports_error_response(tmp_path):
    path = tmp_path / "agent.sock"
    server = IpcServer(
        path, lambda command, args: (_ for _ in ()).throw(IpcError("invalid_state", "nein"))
    )
    server.start_listening()
    server.start()
    try:
        with pytest.raises(IpcClientError) as excinfo:
            call(path, "switch")
        assert excinfo.value.code == "invalid_state"
        assert "nein" in str(excinfo.value)
    finally:
        server.stop()


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Unix-Sockets nur mit AF_UNIX")
def test_start_listening_refuses_socket_of_running_instance(tmp_path):
    path = tmp_path / "agent.sock"
    first = IpcServer(path, lambda command, args: {"first": True})
    first.start_listening()
    first.start()
    try:
        second = IpcServer(path, lambda command, args: {"second": True})
        with pytest.raises(OSError, match="Instanz"):
            second.start_listening()
        # Der laufende Server wird weder ersetzt noch gelöscht.
        assert request(path, "status") == {"ok": True, "result": {"first": True}}
    finally:
        first.stop()


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Unix-Sockets nur mit AF_UNIX")
def test_start_listening_replaces_stale_socket(tmp_path):
    path = tmp_path / "agent.sock"
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(os.fspath(path))
    stale.close()  # Socket-Datei bleibt ohne aktiven Listener zurück.
    server = IpcServer(path, lambda command, args: {"ok": True})
    server.start_listening()
    server.start()
    try:
        assert request(path, "status") == {"ok": True, "result": {"ok": True}}
    finally:
        server.stop()
    assert not path.exists()


def test_start_listening_refuses_live_socket_without_unlink(tmp_path, monkeypatch):
    from ha import ipc

    path = tmp_path / "agent.sock"
    path.write_bytes(b"belegt")
    monkeypatch.setattr(ipc, "fcntl", None)
    monkeypatch.setattr(ipc.socket, "AF_UNIX", 1, raising=False)
    monkeypatch.setattr(ipc.stat, "S_ISSOCK", lambda mode: True)
    monkeypatch.setattr(ipc, "_socket_accepts_connections", lambda candidate: True)
    server = IpcServer(path, lambda command, args: None)
    with pytest.raises(OSError, match="Instanz"):
        server.start_listening()
    assert path.read_bytes() == b"belegt"


def test_unavailable_unix_sockets_raise_clear_error(tmp_path):
    if hasattr(socket, "AF_UNIX"):
        pytest.skip("nur für Plattformen ohne AF_UNIX")
    server = IpcServer(tmp_path / "agent.sock", lambda command, args: None)
    with pytest.raises(RuntimeError):
        server.start_listening()
    with pytest.raises(IpcClientError):
        call(tmp_path / "agent.sock", "status")


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Unix-Sockets nur mit AF_UNIX")
def test_start_listening_creates_socket_directory_0700(tmp_path):
    nested = tmp_path / "tief" / "versteckt"
    server = IpcServer(nested / "agent.sock", lambda command, args: {"ok": True})
    server.start_listening()
    try:
        assert stat.S_IMODE(nested.stat().st_mode) == 0o700
    finally:
        server.stop()
