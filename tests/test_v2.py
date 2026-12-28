from __future__ import annotations

import io
import os
import shutil
import sqlite3
import sys
import threading
import time
import types
from datetime import date, timedelta
from pathlib import Path

import pytest

from conftest import csrf, login, sample_conf, wg_key


# --------------------------------------------------------------------- conf

def test_conf_from_awg_router_is_parsed_and_sanitized(panel):
    out = panel.validate_conf(sample_conf())
    for expected in ["PrivateKey =", "Address = 10.8.1.2/32", "Jc = 4", "Jmin = 10",
                     "S1 = 12", "H4 = 4", "I1 = <r 2><b 0x00>", "HeaderProtectionKey =",
                     "ContentPaddingAddition = 10-100", "PresharedKey =",
                     "Endpoint = 192.168.10.97:4310", "PersistentKeepalive = 25"]:
        assert expected in out
    assert "PostUp" not in out and "must-not-run" not in out
    assert "SaveConfig" not in out
    assert "DNS =" not in out
    assert out.count("Table = off") == 1
    assert "Table = auto" not in out


@pytest.mark.parametrize("old,new", [
    ("PrivateKey = " + wg_key(1), "PrivateKey = not-base64"),
    ("Address = 10.8.1.2/32", "Address = ::1/128"),
    ("Endpoint = 192.168.10.97:4310", "Endpoint = kein-port"),
    ("AllowedIPs = 0.0.0.0/0, ::/0", ""),
    ("PublicKey = " + wg_key(2), "PublicKey = " + wg_key(9)[:-2]),
    ("MTU = 1376", "MTU = 12"),
])
def test_invalid_conf_is_rejected(panel, old, new):
    with pytest.raises(ValueError):
        panel.validate_conf(sample_conf().replace(old, new))


def test_missing_peer_or_private_key_is_rejected(panel):
    with pytest.raises(ValueError, match="Peer"):
        panel.validate_conf(sample_conf().split("[Peer]")[0])
    with pytest.raises(ValueError, match="PrivateKey"):
        panel.validate_conf(sample_conf().replace("PrivateKey =", "XKey ="))


def test_conf_file_is_private_and_roundtrips(panel):
    normalized = panel.validate_conf(sample_conf())
    panel._write_tunnel_conf(normalized)
    assert panel.TUNNEL_CONF.read_text(encoding="utf-8") == normalized
    if os.name == "posix":
        assert panel.TUNNEL_CONF.stat().st_mode & 0o777 == 0o600
    assert panel.validate_conf(panel.TUNNEL_CONF.read_text(encoding="utf-8")) == normalized


def test_allowed_ips_drops_ipv6_and_keeps_ipv4(panel):
    out = panel.validate_conf(sample_conf())
    assert "AllowedIPs = 0.0.0.0/0\n" in out
    assert "::" not in out

    mixed = sample_conf().replace(
        "AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = 10.0.0.1/8, ::/0, 192.168.0.0/16"
    )
    out = panel.validate_conf(mixed)
    assert "AllowedIPs = 10.0.0.0/8, 192.168.0.0/16\n" in out
    assert "::" not in out


def test_allowed_ips_rejects_ipv6_only_and_invalid_entries(panel):
    with pytest.raises(ValueError, match="IPv4"):
        panel.validate_conf(sample_conf().replace(
            "AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = ::/0"
        ))
    with pytest.raises(ValueError, match="AllowedIPs"):
        panel.validate_conf(sample_conf().replace(
            "AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = 0.0.0.0/0, kein-netz"
        ))


def test_conf_rejects_duplicate_keys_in_a_section(panel):
    with pytest.raises(ValueError, match="doppelt"):
        panel.validate_conf(sample_conf().replace("MTU = 1376", "MTU = 1376\nMTU = 1400"))
    with pytest.raises(ValueError, match="doppelt"):
        panel.validate_conf(sample_conf().replace(
            "PersistentKeepalive = 25",
            "PersistentKeepalive = 25\npersistentkeepalive = 30",
        ))
    # Verworfene Interface-Felder dürfen mehrfach vorkommen (z. B. PostUp-Hooks).
    out = panel.validate_conf(sample_conf().replace(
        "PostUp = touch /tmp/must-not-run", "PostUp = a\nPostUp = b"
    ))
    assert "PostUp" not in out
    # Gleiche Schlüssel in verschiedenen [Peer]-Abschnitten sind erlaubt.
    second_peer = (
        f"\n[Peer]\nPublicKey = {wg_key(4)}\nAllowedIPs = 10.0.0.0/8\n"
        "Endpoint = 192.168.10.98:4310\n"
    )
    out = panel.validate_conf(sample_conf() + second_peer)
    assert out.count("[Peer]") == 2


@pytest.mark.parametrize("endpoint", [
    "192.168.10.97:1",
    "192.168.10.97:4310",
    "host.example:65535",
    "[2001:db8::1]:51820",
])
def test_conf_accepts_valid_endpoint_ports(panel, endpoint):
    panel.validate_conf(sample_conf().replace("Endpoint = 192.168.10.97:4310", f"Endpoint = {endpoint}"))


@pytest.mark.parametrize("endpoint", [
    "192.168.10.97:0",
    "host.example:65536",
    "host.example:99999",
    "192.168.10.97",
    "a:b:1:2",
    "[2001:db8::1]51820",
])
def test_conf_rejects_invalid_endpoint_ports(panel, endpoint):
    with pytest.raises(ValueError, match="Endpoint"):
        panel.validate_conf(sample_conf().replace("Endpoint = 192.168.10.97:4310", f"Endpoint = {endpoint}"))


# ---------------------------------------------------------------- login/UI

def test_fresh_database_creates_admin_admin(panel):
    with panel.db() as conn:
        row = conn.execute("SELECT username,password_hash FROM users").fetchone()
    assert row["username"] == "admin"
    assert row["password_hash"] != "admin"
    assert panel.check_password_hash(row["password_hash"], "admin")


def test_guard_redirects_to_login(client, panel):
    response = client.get("/")
    assert response.status_code == 302 and "/login" in response.headers["Location"]
    response = client.post("/add", data={"ip": "192.168.10.50"})
    assert response.status_code in (302, 401)
    assert panel.read_list() == []


def test_wrong_password_is_rejected(client, panel):
    response = login(client, panel, password="wrong")
    assert response.status_code == 200
    assert b"falsch" in response.data
    assert client.get("/").status_code == 302


@pytest.mark.parametrize("target,expected", [
    ("/\\evil.example", "/"),
    ("//evil.example", "/"),
    ("https://evil.example/", "/"),
    ("/\t/evil.example", "/"),
    ("/settings", "/settings"),
])
def test_login_redirect_only_allows_local_paths(client, panel, target, expected):
    assert client.get("/login").status_code == 200
    with client.session_transaction() as sess:
        token = sess["csrf_token"]
    response = client.post(
        "/login", query_string={"next": target},
        data={"username": "admin", "password": "admin", "csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert response.headers["Location"] == expected


class _FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_login_throttle_exponential_lockout_and_reset(panel):
    clock = _FakeClock()
    throttle = panel.LoginThrottle(3, 10.0, 25.0, reset_after=60.0, clock=clock)
    key = ("192.0.2.1", "admin")
    throttle.failure(key)
    throttle.failure(key)
    assert throttle.retry_after(key) == 0.0
    throttle.failure(key)
    assert throttle.retry_after(key) == 10.0
    clock.now += 10.0
    assert throttle.retry_after(key) == 0.0
    throttle.failure(key)
    assert throttle.retry_after(key) == 20.0  # verdoppelt
    clock.now += 20.0
    throttle.failure(key)
    assert throttle.retry_after(key) == 25.0  # gedeckelt
    clock.now += 25.0 + 61.0
    assert throttle.retry_after(key) == 0.0  # nach Ruhephase zurückgesetzt
    for _ in range(2):
        throttle.failure(key)
    assert throttle.retry_after(key) == 0.0
    throttle.failure(key)
    assert throttle.retry_after(key) == 10.0
    throttle.success(key)
    assert throttle.retry_after(key) == 0.0


def test_login_lockout_returns_429_without_blocking_sleep(client, panel, monkeypatch):
    monkeypatch.setattr(panel, "LOGIN_THROTTLE", panel.LoginThrottle(3, 60.0, 120.0))

    def no_sleep(*args, **kwargs):
        raise AssertionError("Login darf den Request-Thread nicht mit sleep blockieren")

    monkeypatch.setattr(panel.time, "sleep", no_sleep)
    for _ in range(3):
        response = login(client, panel, password="wrong")
        assert response.status_code == 200
        assert b"falsch" in response.data
    response = login(client, panel, password="admin")
    assert response.status_code == 429
    assert b"Zu viele Fehlversuche" in response.data
    assert client.get("/").status_code == 302


def test_main_passes_configurable_threads_to_waitress(panel, monkeypatch):
    captured: dict = {}
    fake_waitress = types.ModuleType("waitress")
    fake_waitress.serve = lambda application, **kwargs: captured.update(kwargs)
    monkeypatch.setitem(sys.modules, "waitress", fake_waitress)
    monkeypatch.setattr(panel, "validate_config", lambda: None)
    monkeypatch.setattr(panel, "init_db", lambda: None)
    monkeypatch.setattr(panel, "load_tunnel_on_start", lambda: None)
    started: list = []
    monkeypatch.setattr(
        panel, "threading",
        types.SimpleNamespace(
            Thread=lambda **kwargs: types.SimpleNamespace(
                start=lambda: started.append(kwargs)
            )
        ),
    )
    assert panel.main() == 0
    assert panel.THREADS >= 8
    assert captured["threads"] == panel.THREADS
    assert captured["port"] == panel.PORT
    assert captured["host"] == panel.BIND
    assert started and started[0]["daemon"] is True


@pytest.mark.parametrize(("raw", "expected"), [
    (None, 8080),
    ("", 8080),
    ("  ", 8080),
    ("2388", 2388),
    (" 65535 ", 65535),
])
def test_panel_port_from_env_accepts_valid_values(panel, raw, expected):
    assert panel._port_from_env(raw) == expected


@pytest.mark.parametrize("raw", ["0", "65536", "-1", "abc"])
def test_panel_port_from_env_rejects_invalid_values(panel, raw):
    with pytest.raises(ValueError):
        panel._port_from_env(raw)


def test_login_throttle_edge_cases(panel):
    # max_failures=1 sperrt nach dem ersten Fehlversuch ...
    throttle = panel.LoginThrottle(1, 30.0, 900.0)
    throttle.failure("k")
    assert throttle.retry_after("k") > 0
    # ... außer die Sperrzeit ist 0 (bewusst deaktiviert).
    off = panel.LoginThrottle(1, 0.0, 0.0)
    off.failure("k")
    assert off.retry_after("k") == 0.0
    # Erfolg löscht den Eintrag.
    throttle.success("k")
    assert throttle.retry_after("k") == 0.0


def test_login_works_and_settings_reachable(admin_client, panel):
    response = admin_client.get("/settings")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Tunnel / AWG Router" in body and "Einstellungen" in body
    assert "PrivateKey" in body  # nur als Platzhalter im leeren Textfeld
    assert "Speichern und verbinden" in body


def test_password_change_is_optional_not_forced(admin_client, panel):
    assert admin_client.get("/").status_code == 200
    data = {"csrf_token": csrf(admin_client), "username": "admin",
            "current_password": "admin", "new_password": "neues-passwort-123",
            "new_password2": "neues-passwort-123"}
    assert admin_client.post("/settings/account", data=data).status_code == 302
    admin_client.post("/logout", data={"csrf_token": csrf(admin_client)})
    assert login(admin_client, panel, password="admin").status_code == 200
    assert login(admin_client, panel, password="neues-passwort-123").status_code == 302


@pytest.mark.parametrize("weak", ["password", "Password", "change-me", "changeme"])
def test_password_change_rejects_weak_passwords(admin_client, panel, weak):
    data = {"csrf_token": csrf(admin_client), "username": "admin",
            "current_password": "admin", "new_password": weak,
            "new_password2": weak}
    response = admin_client.post("/settings/account", data=data, follow_redirects=True)
    assert response.status_code == 200
    assert "zu schwach" in response.get_data(as_text=True)
    # Das alte Passwort gilt weiter.
    admin_client.post("/logout", data={"csrf_token": csrf(admin_client)})
    assert login(admin_client, panel, password="admin").status_code == 302


def test_post_without_csrf_is_rejected(admin_client, panel):
    response = admin_client.post("/add", data={"ip": "192.168.10.50"})
    assert response.status_code == 400
    assert panel.read_list() == []


def test_client_config_page_shows_ip_mask_gateway_dns(admin_client, panel, monkeypatch):
    monkeypatch.setattr(panel, "_replace_clients", lambda old, new: None)
    with panel.db() as conn:
        conn.execute("INSERT INTO clients(ip,created_at) VALUES(?,?)", ("192.168.10.92", "x"))
    monkeypatch.setattr(panel, "host_ip_info", lambda: ("192.168.10.97", "255.255.255.0"))
    body = admin_client.get("/client/192.168.10.92").get_data(as_text=True)
    for expected in ("192.168.10.92", "255.255.255.0", "192.168.10.97", "1.1.1.1",
                     "9.9.9.9", "IPv6", "deaktiviert", "nicht"):
        assert expected in body
    assert "PrivateKey" not in body
    assert admin_client.get("/client/192.168.10.200").status_code == 404


def test_index_shows_counters_and_client_config_link(admin_client, panel, monkeypatch):
    monkeypatch.setattr(panel, "neigh", lambda: {"192.168.10.92": "REACHABLE"})
    monkeypatch.setattr(panel, "hostname", lambda ip: "test.fritz.box")
    monkeypatch.setattr(panel, "tunnel_info", lambda: "awglan: up")
    with panel.db() as conn:
        conn.execute("INSERT INTO clients(ip,created_at) VALUES('192.168.10.92','x')")
        conn.execute("INSERT INTO traffic VALUES('192.168.10.92',?,?,?)", (panel.local_today(), 1000, 2000))
    body = admin_client.get("/").get_data(as_text=True)
    for expected in ("192.168.10.92", "Heute", "7 Tage", "30 Tage", "Gesamt",
                     "Konfiguration", "Reparieren", "test.fritz.box", "2.0 KB"):
        assert expected in body


def test_hostname_uses_cache_and_bounds_slow_lookups(panel, monkeypatch):
    calls = []

    def fast(ip):
        calls.append(ip)
        return ("phone.fritz.box", [], [ip])

    monkeypatch.setattr(panel.socket, "gethostbyaddr", fast)
    assert panel.hostname("192.168.10.20") == "phone.fritz.box"
    assert panel.hostname("192.168.10.20") == "phone.fritz.box"
    assert calls == ["192.168.10.20"]

    release = threading.Event()

    def slow(ip):
        calls.append(ip)
        release.wait(5.0)
        return ("spaet.fritz.box", [], [ip])

    monkeypatch.setattr(panel.socket, "gethostbyaddr", slow)
    monkeypatch.setattr(panel, "HOSTNAME_TIMEOUT", 0.05)
    started = time.monotonic()
    try:
        assert panel.hostname("192.168.10.21") == ""
        assert time.monotonic() - started < 2.0
        # Der Fehlschlag wird kurz gecacht: kein neuer Thread je Seitenaufruf.
        assert panel.hostname("192.168.10.21") == ""
        assert calls.count("192.168.10.21") == 1
    finally:
        release.set()


def test_hostnames_resolves_all_ips_in_parallel(panel, monkeypatch):
    seen = []

    def fake_hostname(ip):
        seen.append(ip)
        return ip + ".fritz.box"

    monkeypatch.setattr(panel, "hostname", fake_hostname)
    result = panel.hostnames(["192.168.10.1", "192.168.10.2", "192.168.10.3"])
    assert result == {
        "192.168.10.1": "192.168.10.1.fritz.box",
        "192.168.10.2": "192.168.10.2.fritz.box",
        "192.168.10.3": "192.168.10.3.fritz.box",
    }
    assert sorted(seen) == ["192.168.10.1", "192.168.10.2", "192.168.10.3"]
    assert panel.hostnames([]) == {}


def test_healthz_reports_lost_tunnel_after_first_success(client, panel, monkeypatch):
    assert client.get("/healthz").status_code == 200
    panel.TUNNEL_CONF.write_text("[Interface]\n", encoding="utf-8")
    monkeypatch.setattr(panel, "_interface_exists", lambda: False)
    # Vor dem ersten erfolgreichen Aufbau: kein 503 (keine Restart-Schleife).
    assert client.get("/healthz").status_code == 200
    monkeypatch.setattr(panel, "_TUNNEL_SEEN_UP", True)
    response = client.get("/healthz")
    assert response.status_code == 503
    assert b"tunnel down" in response.data


def test_bind_addr_env_rejects_invalid_values(panel):
    assert panel._bind_from_env(None) == "0.0.0.0"
    assert panel._bind_from_env("192.168.10.97") == "192.168.10.97"
    for bad in ("a b", "evil\thost", '"quoted"'):
        with pytest.raises(ValueError, match="PANEL_BIND_ADDR"):
            panel._bind_from_env(bad)


def test_add_surfaces_database_errors_as_flash(admin_client, panel, monkeypatch):
    def broken(old, new):
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(panel, "_replace_clients", broken)
    response = admin_client.post(
        "/add", data={"ip": "192.168.10.50", "csrf_token": csrf(admin_client)},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert "konnte nicht hinzugefügt werden" in response.get_data(as_text=True)


# ----------------------------------------------------------------- commands

def test_sh_passes_timeout_and_reports_timeout(panel, monkeypatch):
    seen = {}

    def fake_run(args, **kwargs):
        seen.update(args=args, **kwargs)
        raise panel.subprocess.TimeoutExpired(cmd=args, timeout=kwargs.get("timeout"))

    monkeypatch.setattr(panel.shutil, "which", lambda n: "/usr/bin/ip")
    monkeypatch.setattr(panel.subprocess, "run", fake_run)
    result = panel.sh("ip", "route")
    assert seen["timeout"] == 15.0
    assert result.returncode == 124
    assert result.stdout == ""
    assert "Zeitüberschreitung" in result.stderr

    result = panel.sh("ip", "route", timeout=2.5)
    assert seen["timeout"] == 2.5
    assert result.returncode == 124


def test_sh_real_timeout_terminates_hung_command(panel):
    started = time.monotonic()
    result = panel.sh(sys.executable, "-c", "import time; time.sleep(30)", timeout=0.2)
    assert result.returncode == 124
    assert "Zeitüberschreitung" in result.stderr
    assert time.monotonic() - started < 10.0


def test_sh_capture_false_redirects_to_devnull(panel, monkeypatch):
    seen = {}

    def fake_run(args, **kwargs):
        seen.update(args=args, **kwargs)
        return panel.subprocess.CompletedProcess(args, 0, None, None)

    monkeypatch.setattr(panel.shutil, "which", lambda n: "/usr/bin/ip")
    monkeypatch.setattr(panel.subprocess, "run", fake_run)
    result = panel.sh("ip", "route", capture=False)
    assert result.returncode == 0
    assert "capture_output" not in seen
    assert seen["stdout"] is panel.subprocess.DEVNULL
    assert seen["stderr"] is panel.subprocess.DEVNULL


def test_sh_no_capture_does_not_wait_for_inherited_output(panel):
    # Ein Enkelprozess, der die Ausgabe offen hält, darf den Aufruf nicht
    # bis zum Timeout blockieren, wenn nicht gecaptured wird (das war der
    # awg-quick-Start-Hang mit Userspace-Binary).
    code = ("import subprocess, sys; "
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(2)'])")
    started = time.monotonic()
    result = panel.sh(sys.executable, "-c", code, capture=False, timeout=5.0)
    assert result.returncode == 0
    assert time.monotonic() - started < 2.0


def test_tunnel_up_runs_awg_quick_without_capture(panel, monkeypatch, tmp_path):
    calls = []

    def fake_sh(*args, **kwargs):
        calls.append((args, kwargs))
        if args[:2] == ("ip", "route"):
            return panel.subprocess.CompletedProcess(args, 0, "", "")
        if args[:2] == ("awg-quick", "up"):
            return panel.subprocess.CompletedProcess(args, 0, "", "")
        raise AssertionError(args)

    conf = tmp_path / "awglan.conf"
    conf.write_text("", encoding="utf-8")
    monkeypatch.setattr(panel, "TUNNEL_CONF", conf)
    monkeypatch.setattr(panel.shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(panel, "_interface_exists", lambda: False)
    monkeypatch.setattr(panel, "sh", fake_sh)
    panel.tunnel_up()
    ups = [c for c in calls if c[0][:2] == ("awg-quick", "up")]
    assert len(ups) == 1
    assert ups[0][1].get("capture") is False
    assert str(conf) in " ".join(ups[0][0])


def test_tunnel_up_requires_userspace_binary_when_configured(panel, monkeypatch, tmp_path):
    conf = tmp_path / "awglan.conf"
    conf.write_text("", encoding="utf-8")
    monkeypatch.setattr(panel, "TUNNEL_CONF", conf)
    monkeypatch.setenv("WG_QUICK_USERSPACE_IMPLEMENTATION", "/opt/awg-bin/amneziawg-go")
    monkeypatch.setattr(panel.shutil, "which",
                        lambda n: "/usr/bin/" + n if not n.startswith("/") else None)
    with pytest.raises(panel.PanelError) as exc:
        panel.tunnel_up()
    assert "amneziawg-go" in str(exc.value)


# ------------------------------------------------------------------ traffic

def test_traffic_totals_use_calendar_days(panel, monkeypatch):
    fixed_today = date(2026, 12, 25)
    monkeypatch.setattr(panel, "local_today",
                        lambda offset=0: (fixed_today - timedelta(days=offset)).isoformat())
    with panel.db() as conn:
        for idx, day in enumerate(["2026-12-25", "2026-12-24", "2026-12-19", "2026-11-26", "2026-11-25"]):
            conn.execute("INSERT INTO traffic VALUES('192.168.10.92',?,?,?)", (day, 10 ** idx, 2 * 10 ** idx))
    result = panel.traffic_for("192.168.10.92")
    assert result["today"] == {"up": 1, "down": 2}
    assert result["d7"] == {"up": 1 + 10 + 100, "down": 2 + 20 + 200}
    assert result["d30"] == {"up": 1 + 10 + 100 + 1000, "down": 2 + 20 + 200 + 2000}
    assert result["all"]["up"] == 11111
    assert result["all"]["down"] == 22222


def test_traffic_uses_cached_timezone_and_one_db_connection(panel, monkeypatch):
    with panel.db() as conn:
        conn.execute("INSERT INTO traffic VALUES('192.168.10.92',?,?,?)",
                     (panel.local_today(), 1000, 2000))
    connects = []
    real_connect = panel.sqlite3.connect

    def counting_connect(*args, **kwargs):
        connects.append(args)
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(panel.sqlite3, "connect", counting_connect)
    assert panel.local_today() == panel.local_today(0)
    assert connects == []
    assert panel.traffic_for("192.168.10.92")["today"] == {"up": 1000, "down": 2000}
    assert len(connects) == 1


def test_add_traffic_uses_cached_timezone(panel, monkeypatch):
    connects = []
    real_connect = panel.sqlite3.connect

    def counting_connect(*args, **kwargs):
        connects.append(args)
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(panel.sqlite3, "connect", counting_connect)
    panel.add_traffic("192.168.10.92", 10, 20)
    assert len(connects) == 1
    assert panel.traffic_for("192.168.10.92")["today"] == {"up": 10, "down": 20}


def test_set_setting_timezone_updates_cache(panel):
    panel.set_setting("timezone", "UTC")
    assert panel._TZ_CACHE[panel.DB_PATH] == "UTC"


def test_samples_add_only_the_delta(panel, monkeypatch):
    # iptables-save (nft-backend) setzt Kommentare in Anführungszeichen.
    lines = ['[100:1000] -A AWG_LAN_ACCT -s 192.168.10.92/32 -o awglan -m comment --comment "awg-panel:up:192.168.10.92" -j RETURN',
             '[200:8000] -A AWG_LAN_ACCT -d 192.168.10.92/32 -i awglan -m comment --comment "awg-panel:down:192.168.10.92" -j RETURN']
    monkeypatch.setattr(panel.shutil, "which", lambda n: "/usr/sbin/iptables-save")
    monkeypatch.setattr(panel, "sh", lambda *a: panel.subprocess.CompletedProcess(a, 0, "\n".join(lines), ""))
    monkeypatch.setattr(panel, "local_today", lambda offset=0: "2026-12-25")
    panel.sample_counters()
    first = panel.traffic_for("192.168.10.92")
    assert first["today"] == {"up": 1000, "down": 8000}
    lines[0] = lines[0].replace("[100:1000]", "[150:1300]")
    lines[1] = lines[1].replace("[200:8000]", "[250:8600]")
    panel.sample_counters()
    second = panel.traffic_for("192.168.10.92")
    assert second["today"] == {"up": 1300, "down": 8600}
    panel.sample_counters()
    assert panel.traffic_for("192.168.10.92")["today"] == {"up": 1300, "down": 8600}


def test_restart_does_not_double_count_kernel_counters(panel, monkeypatch):
    lines = ['[100:1000] -A AWG_LAN_ACCT -s 192.168.10.92/32 -o awglan -m comment --comment "awg-panel:up:192.168.10.92" -j RETURN',
             '[200:8000] -A AWG_LAN_ACCT -d 192.168.10.92/32 -i awglan -m comment --comment "awg-panel:down:192.168.10.92" -j RETURN']
    monkeypatch.setattr(panel.shutil, "which", lambda n: "/usr/sbin/iptables-save")
    monkeypatch.setattr(panel, "sh", lambda *a: panel.subprocess.CompletedProcess(a, 0, "\n".join(lines), ""))
    monkeypatch.setattr(panel, "local_today", lambda offset=0: "2026-12-25")
    panel.sample_counters()
    assert panel.traffic_for("192.168.10.92")["all"] == {"up": 1000, "down": 8000}
    # Neustart: In-Memory-Baseline weg, Kernelzähler laufen weiter.
    panel._last_counts.clear()
    lines[0] = lines[0].replace("[100:1000]", "[160:1600]")
    lines[1] = lines[1].replace("[200:8000]", "[260:8800]")
    panel.sample_counters()
    assert panel.traffic_for("192.168.10.92")["all"] == {"up": 1600, "down": 8800}
    # Beim Leeren der Zählerkette wird die persistente Baseline zurückgesetzt.
    with panel.db() as conn:
        conn.execute("DELETE FROM counter_state")
    panel.sample_counters()
    assert panel.traffic_for("192.168.10.92")["all"] == {"up": 1600, "down": 8800}


# ------------------------------------------------------------- tunnel/config

def test_save_tunnel_writes_conf_and_applies(panel, monkeypatch):
    calls = []
    monkeypatch.setattr(panel, "tunnel_up", lambda: calls.append("up"))
    monkeypatch.setattr(panel, "apply_rules", lambda: calls.append("rules"))
    panel.save_tunnel_config(sample_conf())
    assert panel.TUNNEL_CONF.exists()
    assert "PrivateKey" in panel.TUNNEL_CONF.read_text(encoding="utf-8")
    assert calls == ["up", "rules"]


def test_failed_new_config_rolls_back_to_old(panel, monkeypatch):
    old = panel.validate_conf(sample_conf().replace("Jc = 4", "Jc = 7"))
    panel._write_tunnel_conf(old)
    attempts = []

    def fake_up():
        attempts.append(panel.TUNNEL_CONF.read_text(encoding="utf-8"))
        if len(attempts) == 1:
            raise panel.PanelError("simulierter Fehler")

    monkeypatch.setattr(panel, "tunnel_up", fake_up)
    monkeypatch.setattr(panel, "apply_rules", lambda: None)
    with pytest.raises(panel.PanelError):
        panel.save_tunnel_config(sample_conf())
    assert "Jc = 7" in panel.TUNNEL_CONF.read_text(encoding="utf-8")
    assert len(attempts) == 2
    assert "Jc = 4" in attempts[0] and "Jc = 7" in attempts[1]


def test_upload_via_settings_reaches_save(admin_client, panel, monkeypatch):
    saved = []
    monkeypatch.setattr(panel, "save_tunnel_config", lambda text: saved.append(text))
    data = {"csrf_token": csrf(admin_client),
            "config_file": (io.BytesIO(sample_conf().encode()), "test.conf")}
    response = admin_client.post("/settings/tunnel", data=data,
                                 content_type="multipart/form-data")
    assert response.status_code == 302
    assert saved and "PrivateKey =" in saved[0]
    # Nach dem Speichern wird der Private Key nie in die Antwort geschrieben.
    body = admin_client.get("/settings").get_data(as_text=True)
    assert wg_key(1) not in body


def test_paste_textarea_via_settings_reaches_save(admin_client, panel, monkeypatch):
    saved = []
    monkeypatch.setattr(panel, "save_tunnel_config", lambda text: saved.append(text))
    response = admin_client.post("/settings/tunnel",
                                 data={"csrf_token": csrf(admin_client), "config_text": sample_conf()})
    assert response.status_code == 302
    assert saved and "PresharedKey =" in saved[0]


def test_apply_rules_builds_lan_bypass_accounting_and_priority(panel, monkeypatch):
    panel._write_legacy(["192.168.10.50"])
    calls = []

    def fake_sh(*args):
        calls.append(args)
        if args[:4] == ("ip", "-4", "rule", "show"):
            return panel.subprocess.CompletedProcess(args, 0, "0: from all lookup local\n32766: from all lookup main\n", "")
        if args[:2] == ("ip", "route") or args[:3] == ("ip", "-4", "rule"):
            return panel.subprocess.CompletedProcess(args, 0, "", "")
        if args[:2] == ("iptables", "-w"):
            if "-C" in args or "-L" in args:
                return panel.subprocess.CompletedProcess(args, 1, "", "not found")
            return panel.subprocess.CompletedProcess(args, 0, "", "")
        return panel.subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(panel, "sh", fake_sh)
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(panel, "ensure_forward", lambda: None)
    monkeypatch.setattr(panel, "sample_counters", lambda: None)
    monkeypatch.setattr(panel, "lan_network", lambda: panel.ipaddress.IPv4Network("192.168.10.0/24"))
    panel.apply_rules(["192.168.10.50"])
    flat = [" ".join(c) for c in calls]
    assert "ip route replace default dev awglan table 100" in flat
    assert "ip route replace 192.168.10.0/24 dev enp1s0 table 100" in flat
    assert "ip -4 rule add from 192.168.10.50 lookup 100 priority 100" in flat
    assert any("iptables -w 5 -A AWG_LAN_ACCT -s 192.168.10.50 -o awglan" in c for c in flat)
    assert any("--comment awg-panel:down:192.168.10.50 -j RETURN" in c for c in flat)
    assert any("iptables -w 5 -I FORWARD 1 -j AWG_LAN_ACCT" in c for c in flat)
    assert any("TCPMSS" in c for c in flat)


def test_rules_healthy_detects_missing_rule_or_route(panel, monkeypatch):
    def save_text(*, missing: str | None = None) -> str:
        lines = [
            "[0:0] -A FORWARD -j AWG_LAN_ACCT",
            '[0:0] -A AWG_LAN_ACCT -s 192.168.10.50/32 -o awglan -m comment --comment "awg-panel:up:192.168.10.50" -j RETURN',
            '[0:0] -A AWG_LAN_ACCT -d 192.168.10.50/32 -i awglan -m comment --comment "awg-panel:down:192.168.10.50" -j RETURN',
        ]
        return "\n".join(line for line in lines if missing is None or missing not in line) + "\n"

    state = {
        "rules": "100: from 192.168.10.50 lookup 100\n32766: from all lookup main\n",
        "routes": "default dev awglan scope link\n192.168.10.0/24 dev enp1s0 scope link\n",
        "save": save_text(),
        "save_rc": 0,
    }

    def fake_sh(*args):
        if args[:4] == ("ip", "-4", "rule", "show"):
            return panel.subprocess.CompletedProcess(args, 0, state["rules"], "")
        if args[:2] == ("ip", "-4") and args[2:3] == ("route",):
            return panel.subprocess.CompletedProcess(args, 0, state["routes"], "")
        if args[:1] == ("iptables-save",):
            return panel.subprocess.CompletedProcess(args, state["save_rc"], state["save"], "")
        raise AssertionError(args)

    monkeypatch.setattr(panel, "sh", fake_sh)
    monkeypatch.setattr(panel, "_interface_exists", lambda: True)
    monkeypatch.setattr(panel, "lan_network", lambda: panel.ipaddress.IPv4Network("192.168.10.0/24"))
    assert panel.rules_healthy(["192.168.10.50"]) is True
    state["rules"] = "32766: from all lookup main\n"
    assert panel.rules_healthy(["192.168.10.50"]) is False
    state["rules"] = "100: from 192.168.10.50 lookup 100\n"
    state["routes"] = "default dev awglan scope link\n"
    assert panel.rules_healthy(["192.168.10.50"]) is False
    state["routes"] = "default dev awglan scope link\n192.168.10.0/24 dev enp1s0 scope link\n"
    state["save"] = save_text(missing="up")
    assert panel.rules_healthy(["192.168.10.50"]) is False
    state["save"] = save_text(missing="FORWARD")
    assert panel.rules_healthy(["192.168.10.50"]) is False
    state["save"] = save_text()
    state["save_rc"] = 1
    assert panel.rules_healthy(["192.168.10.50"]) is False
    monkeypatch.setattr(panel, "_interface_exists", lambda: False)
    assert panel.rules_healthy(["192.168.10.50"]) is True


# ---------------------------------------------------- UI 2.1 / live speed

def test_period_dropdown_is_global_and_selects_column(admin_client, panel, monkeypatch):
    monkeypatch.setattr(panel, "neigh", lambda: {"192.168.10.92": "REACHABLE"})
    monkeypatch.setattr(panel, "hostname", lambda ip: "test.fritz.box")
    monkeypatch.setattr(panel, "tunnel_info", lambda: "awglan: up")
    monkeypatch.setattr(panel, "local_today", lambda offset=0: {0: "2026-12-25", 6: "2026-12-19", 29: "2026-11-26"}.get(offset, "0000"))
    with panel.db() as conn:
        conn.execute("INSERT INTO clients(ip,created_at) VALUES('192.168.10.92','x')")
        conn.execute("INSERT INTO traffic VALUES('192.168.10.92','2026-12-25',1000,2000)")
        conn.execute("INSERT INTO traffic VALUES('192.168.10.92','2026-12-20',2000,4000)")
        conn.execute("INSERT INTO traffic VALUES('192.168.10.92','2026-11-30',3000,8000)")
        conn.execute("INSERT INTO traffic VALUES('192.168.10.92','2026-11-01',10000,100000)")
    body = admin_client.get("/?period=7d").get_data(as_text=True)
    assert body.count("name=period") == 1 + 2 + 1  # Dropdown + Reparieren/Entfernen + Hinzufügen
    assert "<option value='7d' selected>7 Tage</option>" in body
    assert "<option value='30d'>30 Tage</option>" in body
    assert "<option value='all'>Gesamt</option>" in body
    head_start = body.index("<th class=period-head>")
    head_end = body.index("</th>", head_start)
    head = body[head_start:head_end]
    assert ">Anzeigen<" not in head  # kein sichtbarer Button; Dropdown löst automatisch aus
    assert head.index("<select id=period") < head.index("class=period-label>Zeitraum</label>")
    assert "min-width:8.2em" in body
    assert "thead th{vertical-align:bottom" in body
    assert "class=period-cell>" in body
    assert body.count("class=period-cell>") == 1
    assert panel.human(6000) in body  # 7 Tage Download: 2000 + 4000
    assert panel.human(14000) not in body  # 30 Tage nicht in 7-Tage-Ansicht
    assert panel.human(114000) not in body  # Gesamt nicht in 7-Tage-Ansicht
    body30 = admin_client.get("/?period=30d").get_data(as_text=True)
    assert "<option value='30d' selected>30 Tage</option>" in body30
    assert panel.human(14000) in body30
    assert panel.human(114000) not in body30
    body_all = admin_client.get("/?period=all").get_data(as_text=True)
    assert "<option value='all' selected>Gesamt</option>" in body_all
    assert panel.human(114000) in body_all
    # Aktionen stehen im IP-Feld und der Geschwindigkeitsblock ganz rechts.
    assert body.count("class=actions") == 1
    assert "class=speed-cell" in body and "Mbit/s" in body
    assert "data-speed-ip='192.168.10.92'" in body


def test_delete_requires_second_confirmation(admin_client, panel, monkeypatch):
    with panel.db() as conn:
        conn.execute("INSERT INTO clients(ip,created_at) VALUES('192.168.10.92','x')")
    monkeypatch.setattr(panel, "apply_rules", lambda *a, **k: None)
    monkeypatch.setattr(panel, "_write_legacy", lambda ips: None)
    monkeypatch.setattr(panel, "sample_counters", lambda: None)
    monkeypatch.setattr(panel, "neigh", lambda: {})
    monkeypatch.setattr(panel, "hostname", lambda ip: "")
    monkeypatch.setattr(panel, "tunnel_info", lambda: "ok")
    token = csrf(admin_client)
    first = admin_client.post("/del", data={"csrf_token": token, "ip": "192.168.10.92", "period": "30d"})
    assert first.status_code == 302
    assert "confirm_del=192.168.10.92" in first.headers["Location"]
    assert "period=30d" in first.headers["Location"]
    assert panel.read_list() == ["192.168.10.92"]  # erster Klick hat nichts gelöscht
    warning = admin_client.get(first.headers["Location"]).get_data(as_text=True)
    assert "Wirklich entfernen?" in warning
    assert "Ja, entfernen" in warning and "Abbrechen" in warning
    second = admin_client.post("/del", data={"csrf_token": token, "ip": "192.168.10.92",
                                             "period": "30d", "confirm": "yes"})
    assert second.status_code == 302
    assert panel.read_list() == []


def test_speed_api_requires_login_and_returns_snapshot(admin_client, panel, client, monkeypatch):
    polled = []
    monkeypatch.setattr(panel, "poll_speed", lambda: polled.append(1))
    panel._speed_state["192.168.10.92"] = {"down": 12.5, "up": 1.25}
    body = admin_client.get("/api/speed").get_json()
    assert body["clients"]["192.168.10.92"] == {"down": 12.5, "up": 1.25}
    assert polled == [1]
    assert admin_client.get("/speed.js").status_code == 200
    script = admin_client.get("/speed.js").get_data(as_text=True)
    assert "/api/speed" in script
    assert f"setInterval(update, {panel.SPEED_INTERVAL * 1000})" in script
    assert "__SPEED_INTERVAL_MS__" not in script
    # Ohne Anmeldung wird weder die API noch das Skript ausgeliefert.
    anon = panel.app.test_client()
    assert anon.get("/api/speed").status_code == 302
    assert anon.get("/speed.js").status_code == 302


def test_poll_speed_computes_megabits_per_second(panel, monkeypatch):
    readings = iter([{"192.168.10.92": [1000, 10000]}, {"192.168.10.92": [2000, 30000]}])
    times = iter([10.0, 12.0])
    monkeypatch.setattr(panel, "read_accounting", lambda: next(readings))
    monkeypatch.setattr(panel.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(panel.shutil, "which", lambda n: "/usr/sbin/iptables-save")
    panel.poll_speed()
    assert panel.speed_snapshot()["192.168.10.92"] == {"up": None, "down": None}
    panel.poll_speed()
    snap = panel.speed_snapshot()["192.168.10.92"]
    assert snap["up"] == pytest.approx(1000 * 8 / 2 / 1_000_000)
    assert snap["down"] == pytest.approx(20000 * 8 / 2 / 1_000_000)
    # Ein Zähler-Reset darf keine negativen Werte liefern.
    readings2 = iter([{"192.168.10.92": [100, 200]}])
    monkeypatch.setattr(panel, "read_accounting", lambda: next(readings2))
    monkeypatch.setattr(panel.time, "monotonic", lambda: 14.0)
    panel.poll_speed()
    snap = panel.speed_snapshot()["192.168.10.92"]
    assert snap["up"] == pytest.approx(100 * 8 / 2 / 1_000_000)
    assert snap["down"] == pytest.approx(200 * 8 / 2 / 1_000_000)


def test_poll_speed_is_throttled_to_interval(panel, monkeypatch):
    calls = []
    monkeypatch.setattr(panel, "read_accounting", lambda: calls.append(1) or {})
    monkeypatch.setattr(panel.shutil, "which", lambda n: "/usr/sbin/iptables-save")
    times = iter([100.0, 100.5, 102.0])
    monkeypatch.setattr(panel.time, "monotonic", lambda: next(times))
    panel.poll_speed()
    panel.poll_speed()
    panel.poll_speed()
    assert len(calls) == 2


def test_no_idle_speed_thread(panel):
    assert not hasattr(panel, "speed_loop")


def test_index_contains_script_and_csp_allows_it(admin_client, panel, monkeypatch):
    monkeypatch.setattr(panel, "neigh", lambda: {})
    monkeypatch.setattr(panel, "tunnel_info", lambda: "ok")
    response = admin_client.get("/")
    body = response.get_data(as_text=True)
    assert "<script src='/speed.js' defer></script>" in body
    csp = response.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "connect-src 'self'" in csp
