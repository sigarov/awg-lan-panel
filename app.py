#!/usr/bin/env python3
"""AWG LAN Panel: LAN-Geräte durch einen AmneziaWG-Client-Tunnel leiten."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.request
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import (Flask, Response, flash, get_flashed_messages, redirect,
                   render_template_string, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from ha import common as ha_common
from ha import ipc as ha_ipc
from ha import panel as ha_panel
from ha.fileutil import atomic_write_bytes
from ha.model import ClusterConfig, NodeConfig, ValidationError, normalize_device_name

log = logging.getLogger("awg-lan-panel")

LIST_FILE = Path(os.environ.get("AWG_LIST", "/config/clients.list"))
DATA_DIR = Path(os.environ.get("PANEL_DATA", str(LIST_FILE.parent)))
DB_PATH = Path(os.environ.get("PANEL_DB", str(DATA_DIR / "panel.db")))
DEV = os.environ.get("AWG_DEV", "awglan")
LAN_DEV = os.environ.get("LAN_DEV", "enp1s0")
TABLE = os.environ.get("AWG_TABLE", "100")
RULE_PRIO = os.environ.get("AWG_RULE_PRIO", "100")
ALLOWED_NET = os.environ.get("PANEL_ALLOWED_NET", "").strip()
LAN_CIDR = os.environ.get("LAN_CIDR", "").strip()
CLIENT_DNS = [x.strip() for x in os.environ.get("CLIENT_DNS", "1.1.1.1, 9.9.9.9").split(",") if x.strip()]
SAMPLE_INTERVAL = max(10, int(os.environ.get("SAMPLE_INTERVAL", "30")))
SPEED_INTERVAL = max(1, int(os.environ.get("SPEED_INTERVAL", "2")))
THREADS = max(1, int(os.environ.get("PANEL_THREADS", "8")))
LOGIN_MAX_FAILURES = max(1, int(os.environ.get("PANEL_LOGIN_MAX_FAILURES", "5")))
LOGIN_LOCKOUT_BASE = max(0.0, float(os.environ.get("PANEL_LOGIN_LOCKOUT", "30")))
LOGIN_LOCKOUT_MAX = max(LOGIN_LOCKOUT_BASE, float(os.environ.get("PANEL_LOGIN_LOCKOUT_MAX", "900")))
FORWARD_FILE = Path("/proc/sys/net/ipv4/ip_forward")
TUNNEL_CONF = Path(os.environ.get("PANEL_TUNNEL_CONF", str(DATA_DIR / f"{DEV}.conf")))
HA_CONFIG_DIR = Path(os.environ.get("AWG_HA_CONFIG_DIR", str(DATA_DIR / "ha")))
HA_SOCKET = Path(os.environ.get("AWG_HA_SOCKET", "/run/awg-ha-panel/agent.sock"))
HA_IPC_TIMEOUT = float(os.environ.get("AWG_HA_TIMEOUT", "5"))
ACCT_CHAIN = "AWG_LAN_ACCT"
WEAK_PASSWORDS = {"admin", "changeme", "change-me", "change_me", "password"}
IFNAME_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,15}$")
KNOWN_NEIGH_STATES = {"INCOMPLETE", "REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT", "NOARP", "FAILED"}
DROP_IFACE_KEYS = {"preup", "postup", "predown", "postdown", "saveconfig", "dns", "table"}
# Wird bei unbekanntem Benutzernamen geprüft, damit die Antwortzeit nicht
# verrät, ob der Benutzername existiert (ohne im Request zu schlafen).
_DUMMY_PASSWORD_HASH = generate_password_hash("dummy-timing-password", method="pbkdf2:sha256")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("PANEL_SECRET") or secrets.token_hex(32),
    SESSION_COOKIE_NAME="awg_panel_session", SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=os.environ.get("PANEL_COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=256 * 1024,
)

STATE_LOCK = threading.RLock()
STOP_EVENT = threading.Event()
_last_counts: dict[str, tuple[int, int]] = {}
SPEED_LOCK = threading.Lock()
_speed_prev: dict[str, tuple[int, int, float]] = {}
_speed_state: dict[str, dict[str, float | None]] = {}
_speed_last_poll = 0.0
_TZ_CACHE: dict[Path, str] = {}

# HA-Sync: integritätsgeschützt (HMAC), zeitfenster-begrenzt und pro
# Absender-IP gedrosselt, damit ein L2-Angreifer oder ein defekter Peer
# weder Gerätelisten manipulieren noch den Panel-Lock lahmlegen kann.
SYNC_TS_WINDOW = 60.0
SYNC_RATE_WINDOW = 60.0
SYNC_RATE_MAX = 30
_SYNC_RATE_LOCK = threading.Lock()
_SYNC_RATE: dict[str, list[float]] = {}

# Tunnel-Überwachung: /healthz meldet den verlorenen Tunnel erst, nachdem er
# einmal erfolgreich aufgebaut war; der Sampler versucht ihn höchstens alle
# TUNNEL_RECONNECT_INTERVAL Sekunden neu aufzubauen.
_TUNNEL_SEEN_UP = False
TUNNEL_RECONNECT_INTERVAL = 60.0
_last_reconnect_attempt = 0.0


def _port_from_env(raw: str | None) -> int:
    value = (raw or "").strip() or "8080"
    try:
        port = int(value)
    except ValueError as exc:
        raise ValueError(f"PANEL_PORT muss eine ganze Zahl sein: {value!r}") from exc
    if not 1 <= port <= 65535:
        raise ValueError("PANEL_PORT muss zwischen 1 und 65535 liegen.")
    return port


def _bind_from_env(raw: str | None) -> str:
    value = (raw or "").strip() or "0.0.0.0"
    if (any(ch.isspace() for ch in value) or any(ord(ch) < 0x20 for ch in value)
            or not re.fullmatch(r"[A-Za-z0-9._:-]+", value) or value.startswith(("-", "."))):
        raise ValueError(f"PANEL_BIND_ADDR ist keine gültige Lauschadresse: {value!r}")
    return value


PORT = _port_from_env(os.environ.get("PANEL_PORT"))
BIND = _bind_from_env(os.environ.get("PANEL_BIND_ADDR"))


class PanelError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# SQLite / state
# --------------------------------------------------------------------------

@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS clients (ip TEXT PRIMARY KEY, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS device_names (ip TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS traffic (client_ip TEXT NOT NULL, day TEXT NOT NULL,
    up_bytes INTEGER NOT NULL DEFAULT 0, down_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (client_ip, day));
CREATE TABLE IF NOT EXISTS counter_state (client_ip TEXT PRIMARY KEY,
    up_bytes INTEGER NOT NULL, down_bytes INTEGER NOT NULL);
"""


def _now_iso() -> str:
    return datetime.now(ZoneInfo("UTC")).isoformat(timespec="seconds")


def init_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with db() as conn:
        conn.executescript(SCHEMA)
        conn.execute("PRAGMA journal_mode=WAL")
        if not conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            conn.execute("INSERT INTO users VALUES(?,?)",
                         ("admin", generate_password_hash("admin", method="pbkdf2:sha256")))
        if _get_setting_conn(conn, "timezone", "") == "":
            conn.execute("INSERT OR REPLACE INTO settings VALUES('timezone','Europe/Berlin')")
        _TZ_CACHE[DB_PATH] = _get_setting_conn(conn, "timezone", "Europe/Berlin")
        if not _get_setting_conn(conn, "legacy_import_done", ""):
            for ip in _read_legacy_list():
                conn.execute("INSERT OR IGNORE INTO clients(ip,created_at) VALUES(?,?)", (ip, _now_iso()))
            conn.execute("INSERT OR REPLACE INTO settings VALUES('legacy_import_done','1')")
    # Passwort-Hashes gehören nicht in für andere Host-Benutzer lesbare
    # Dateien. Der Container läuft als root; der Bind (DATA_DIR) selbst
    # bleibt unangetastet, damit Backups außerhalb des Containers weiter
    # funktionieren.
    for path in (DB_PATH, Path(str(DB_PATH) + "-wal"), Path(str(DB_PATH) + "-shm")):
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _get_setting_conn(conn, key: str, default: str) -> str:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def get_setting(key: str, default: str = "") -> str:
    with db() as conn:
        return _get_setting_conn(conn, key, default)


def set_setting(key: str, value: str) -> None:
    with db() as conn:
        conn.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (key, value))
    if key == "timezone":
        _TZ_CACHE[DB_PATH] = value


def _read_legacy_list() -> list[str]:
    try:
        text = LIST_FILE.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    ips: list[str] = []
    for line in text.splitlines():
        try:
            ip = str(ipaddress.IPv4Address(line.strip()))
        except ValueError:
            continue
        if not line.lstrip().startswith("#") and ip not in ips:
            ips.append(ip)
    return ips


def read_list() -> list[str]:
    with db() as conn:
        return [row["ip"] for row in conn.execute("SELECT ip FROM clients ORDER BY rowid")]


def _all_device_names() -> dict[str, str]:
    with db() as conn:
        return {
            row["ip"]: row["name"]
            for row in conn.execute("SELECT ip, name FROM device_names ORDER BY ip")
        }


def read_names() -> dict[str, str]:
    """Eigene Gerätenamen; Waisen (IP nicht in clients) werden ignoriert."""
    with db() as conn:
        rows = conn.execute(
            "SELECT n.ip, n.name FROM device_names n "
            "JOIN clients c ON c.ip = n.ip ORDER BY n.ip"
        )
        return {row["ip"]: row["name"] for row in rows}


def set_device_name(ip: str, name: str) -> None:
    with db() as conn:
        conn.execute("INSERT OR REPLACE INTO device_names(ip, name) VALUES(?,?)", (ip, name))


def clear_device_name(ip: str) -> None:
    with db() as conn:
        conn.execute("DELETE FROM device_names WHERE ip=?", (ip,))


def _restore_names_conn(conn, names: dict[str, str]) -> None:
    conn.execute("DELETE FROM device_names")
    conn.executemany(
        "INSERT INTO device_names(ip, name) VALUES(?,?)", sorted(names.items())
    )


def _replace_device_names(names: dict[str, str]) -> None:
    with db() as conn:
        _restore_names_conn(conn, names)


def _write_legacy(ips: list[str]) -> None:
    LIST_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{LIST_FILE.name}.", suffix=".tmp", dir=LIST_FILE.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("# awg-lan-panel: IPv4-Adressen, die durch den Tunnel gehen\n")
            for ip in ips:
                handle.write(ip + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, LIST_FILE)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _timezone_name() -> str:
    tz_name = _TZ_CACHE.get(DB_PATH)
    if tz_name is None:
        tz_name = get_setting("timezone", "Europe/Berlin")
        _TZ_CACHE[DB_PATH] = tz_name
    return tz_name


def local_today(day_offset: int = 0) -> str:
    tz_name = _timezone_name()
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        tz = ZoneInfo("UTC")
    return (datetime.now(tz).date() - timedelta(days=day_offset)).isoformat()


def add_traffic(ip: str, up: int, down: int) -> None:
    if up <= 0 and down <= 0:
        return
    with db() as conn:
        conn.execute(
            "INSERT INTO traffic(client_ip,day,up_bytes,down_bytes) VALUES(?,?,?,?) "
            "ON CONFLICT(client_ip,day) DO UPDATE SET up_bytes=up_bytes+excluded.up_bytes, "
            "down_bytes=down_bytes+excluded.down_bytes", (ip, local_today(), up, down))


def traffic_for(ip: str) -> dict[str, dict[str, int]]:
    with db() as conn:
        rows = conn.execute("SELECT day,up_bytes,down_bytes FROM traffic WHERE client_ip=?", (ip,)).fetchall()
    sums = {"up": 0, "down": 0}
    result = {k: dict(sums) for k in ("today", "d7", "d30", "all")}
    today = local_today()
    start7, start30 = local_today(6), local_today(29)
    for row in rows:
        day, up, down = row["day"], row["up_bytes"], row["down_bytes"]
        sums["up"] += up
        sums["down"] += down
        if day == today:
            result["today"]["up"] += up
            result["today"]["down"] += down
        if day >= start7:
            result["d7"]["up"] += up
            result["d7"]["down"] += down
        if day >= start30:
            result["d30"]["up"] += up
            result["d30"]["down"] += down
    result["all"] = sums
    return result


# --------------------------------------------------------------------------
# Host commands / network
# --------------------------------------------------------------------------

def sh(*args: str, timeout: float = 15.0, capture: bool = True) -> subprocess.CompletedProcess[str]:
    if not shutil.which(args[0]):
        return subprocess.CompletedProcess(args, 127, "", f"{args[0]} not found")
    kwargs: dict = dict(text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if capture:
        kwargs["capture_output"] = True
    else:
        # Keine Pipes anlegen: Ein Userspace-Binary (amneziawg-go) kann die
        # stdout/stderr-Pipes erben (z. B. bei gesetztem LOG_LEVEL) und hält
        # sie als Hintergrundprozess offen. run() wartet dann trotz beendetem
        # Hauptprozess auf EOF und läuft ins Timeout (Start-Hang).
        kwargs["stdout"] = subprocess.DEVNULL
        kwargs["stderr"] = subprocess.DEVNULL
    try:
        return subprocess.run(args, **kwargs)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", f"Zeitüberschreitung nach {timeout:g}s.")


def _detail(proc) -> str:
    return (proc.stderr or proc.stdout or "").strip()


def _require_tool(name: str) -> None:
    if not shutil.which(name):
        raise PanelError(f"Benötigtes Programm '{name}' fehlt im Container.")


def _check(*args: str):
    proc = sh(*args)
    if proc.returncode != 0:
        raise PanelError(f"Befehl fehlgeschlagen: {' '.join(args)} – {_detail(proc)}")
    return proc


def allowed_networks() -> tuple[ipaddress.IPv4Network, ...]:
    if not ALLOWED_NET:
        return ()
    try:
        return tuple(ipaddress.IPv4Network(x.strip(), strict=False) for x in ALLOWED_NET.split(",") if x.strip())
    except ValueError as exc:
        raise PanelError(f"PANEL_ALLOWED_NET ist keine gültige IPv4-CIDR: {exc}") from exc


def parse_client_ip(raw: str | None) -> str:
    raw = (raw or "").strip()
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise ValueError("Ungültige IPv4-Adresse.") from exc
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_reserved:
        raise ValueError("Diese Adresse ist nicht als LAN-Geräteadresse erlaubt.")
    nets = allowed_networks()
    if nets:
        if not any(addr in net for net in nets):
            raise ValueError("Diese Adresse liegt nicht im erlaubten LAN-Netz (PANEL_ALLOWED_NET).")
        if any(net.prefixlen < 31 and addr in (net.network_address, net.broadcast_address) for net in nets if addr in net):
            raise ValueError("Netzwerk- und Broadcast-Adresse können kein Gerät sein.")
    # Netz-/Broadcast-Schutz auch ohne PANEL_ALLOWED_NET (aus LAN_CIDR).
    try:
        lan = lan_network()
    except PanelError:
        lan = None
    if lan is not None and lan.prefixlen < 31 and addr in (lan.network_address, lan.broadcast_address):
        raise ValueError("Netzwerk- und Broadcast-Adresse können kein Gerät sein.")
    # Node-/Peer-IP und VIP sind immer für die HA-Infrastruktur reserviert –
    # ein Gerät mit der eigenen Host-IP würde den gesamten Host-Verkehr
    # (SSH, HTTP, VRRP) in den Tunnel lenken.
    try:
        ha_raw = get_setting("ha_settings", "")
    except sqlite3.Error:
        ha_raw = ""
    if ha_raw:
        try:
            ha_settings = ha_panel.HaPanelSettings.from_json(ha_raw)
        except ValidationError:
            ha_settings = None
        if ha_settings is not None:
            reserved = {ha_settings.local.physical_ip,
                        ha_settings.peer.physical_ip,
                        ha_settings.cluster.vip}
            if str(addr) in reserved:
                raise ValueError("Diese Adresse ist für die HA-Infrastruktur reserviert.")
    return str(addr)


def validate_config() -> None:
    problems = []
    if not (TABLE.isdigit() and 1 <= int(TABLE) <= 252):
        problems.append("AWG_TABLE muss eine Zahl zwischen 1 und 252 sein.")
    if not (RULE_PRIO.isdigit() and 1 <= int(RULE_PRIO) <= 32765):
        problems.append("AWG_RULE_PRIO muss eine Zahl zwischen 1 und 32765 sein.")
    for name, value in (("AWG_DEV", DEV), ("LAN_DEV", LAN_DEV)):
        if not IFNAME_RE.fullmatch(value) or value.startswith("-"):
            problems.append(f"{name} ist kein gültiger Interface-Name.")
    try:
        allowed_networks()
    except PanelError as exc:
        problems.append(str(exc))
    if LAN_CIDR:
        try:
            ipaddress.IPv4Network(LAN_CIDR, strict=False)
        except ValueError:
            problems.append("LAN_CIDR ist keine gültige IPv4-CIDR.")
    if problems:
        raise PanelError("Ungültige Konfiguration:\n- " + "\n- ".join(problems))


def lan_network() -> ipaddress.IPv4Network:
    if LAN_CIDR:
        return ipaddress.IPv4Network(LAN_CIDR, strict=False)
    out = sh("ip", "-4", "route", "show", "dev", LAN_DEV, "scope", "link").stdout
    for token in out.split():
        if "/" in token:
            try:
                net = ipaddress.IPv4Network(token, strict=False)
            except ValueError:
                continue
            if not net.is_loopback and net.prefixlen < 32:
                return net
    raise PanelError("LAN-Netz konnte nicht ermittelt werden. Bitte LAN_CIDR setzen.")


def host_ip_info() -> tuple[str, str]:
    """Return (host IPv4, subnet mask) of LAN_DEV."""
    out = sh("ip", "-4", "-o", "addr", "show", "dev", LAN_DEV, "scope", "global").stdout
    match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out)
    if not match:
        raise PanelError("IPv4-Adresse von LAN_DEV konnte nicht gelesen werden.")
    iface = ipaddress.IPv4Interface(f"{match.group(1)}/{match.group(2)}")
    return str(iface.ip), str(iface.netmask)


def ensure_forward() -> None:
    try:
        if FORWARD_FILE.read_text(encoding="ascii").strip() == "1":
            return
    except OSError as exc:
        raise PanelError(f"net.ipv4.ip_forward konnte nicht gelesen werden: {exc}") from exc
    try:
        FORWARD_FILE.write_text("1\n", encoding="ascii")
    except OSError as exc:
        raise PanelError("IPv4-Weiterleitung ist auf dem Host ausgeschaltet. Bitte dort aktivieren: "
                         "sudo sysctl -w net.ipv4.ip_forward=1") from exc
    if FORWARD_FILE.read_text(encoding="ascii").strip() != "1":
        raise PanelError("IPv4-Weiterleitung konnte nicht aktiviert werden.")


def _managed_rule_tokens(line: str) -> list[str] | None:
    priority, sep, rest = line.partition(":")
    if not sep or priority.strip() != RULE_PRIO:
        return None
    tokens = rest.split()
    lookup_ok = any(t == "lookup" and i + 1 < len(tokens) and tokens[i + 1] == TABLE for i, t in enumerate(tokens))
    if not lookup_ok or "from" not in tokens:
        return None
    idx = tokens.index("from")
    if idx + 1 >= len(tokens) or tokens[idx + 1] == "all":
        return None
    return tokens


def remove_managed_rules() -> None:
    out = _check("ip", "-4", "rule", "show").stdout
    for line in out.splitlines():
        tokens = _managed_rule_tokens(line)
        if tokens:
            _check("ip", "-4", "rule", "del", *tokens)


def _iptables(*args: str):
    return _check("iptables", "-w", "5", *args)


def ensure_nat() -> None:
    pairs = [
        (["-t", "nat", "-C", "POSTROUTING", "-o", DEV, "-j", "MASQUERADE"],
         ["-t", "nat", "-A", "POSTROUTING", "-o", DEV, "-j", "MASQUERADE"]),
        (["-C", "FORWARD", "-i", LAN_DEV, "-o", DEV, "-j", "ACCEPT"],
         ["-A", "FORWARD", "-i", LAN_DEV, "-o", DEV, "-j", "ACCEPT"]),
        (["-C", "FORWARD", "-i", DEV, "-o", LAN_DEV, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
         ["-A", "FORWARD", "-i", DEV, "-o", LAN_DEV, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]),
        (["-t", "mangle", "-C", "FORWARD", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
         ["-t", "mangle", "-A", "FORWARD", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"]),
    ]
    for check_args, add_args in pairs:
        result = sh("iptables", "-w", "5", *check_args)
        if result.returncode == 0:
            continue
        if result.returncode != 1:
            raise PanelError(f"iptables-Prüfung fehlgeschlagen: {_detail(result)}")
        _check("iptables", "-w", "5", *add_args)


def _ensure_accounting(ips: list[str]) -> None:
    """Create our own accounting chain and jump before all ACCEPT rules."""
    global _speed_last_poll
    if sh("iptables", "-w", "5", "-L", ACCT_CHAIN).returncode != 0:
        _iptables("-N", ACCT_CHAIN)
    _iptables("-F", ACCT_CHAIN)
    for ip in ips:
        _iptables("-A", ACCT_CHAIN, "-s", ip, "-o", DEV, "-m", "comment",
                  "--comment", f"awg-panel:up:{ip}", "-j", "RETURN")
        _iptables("-A", ACCT_CHAIN, "-d", ip, "-i", DEV, "-m", "comment",
                  "--comment", f"awg-panel:down:{ip}", "-j", "RETURN")
    if sh("iptables", "-w", "5", "-C", "FORWARD", "-j", ACCT_CHAIN).returncode != 0:
        _iptables("-I", "FORWARD", "1", "-j", ACCT_CHAIN)
    _last_counts.clear()
    with SPEED_LOCK:
        _speed_prev.clear()
        _speed_state.clear()
        _speed_last_poll = 0.0
    # Die Kette wurde geleert: gespeicherte Rohzähler-Baseline gilt nicht mehr.
    with db() as conn:
        conn.execute("DELETE FROM counter_state")


_SAVE_LINE = re.compile(
    r'^\[(\d+):(\d+)\] -A ' + ACCT_CHAIN + r' .*--comment "?awg-panel:(up|down):([0-9.]+)"?'
)


def read_accounting() -> dict[str, list[int]]:
    out = sh("iptables-save", "-c", "-t", "filter").stdout
    result: dict[str, list[int]] = {}
    for line in out.splitlines():
        m = _SAVE_LINE.match(line)
        if not m:
            continue
        _, nbytes, direction, ip = m.groups()
        result.setdefault(ip, [0, 0])[0 if direction == "up" else 1] = int(nbytes)
    return result


def sample_counters() -> None:
    with STATE_LOCK:
        if shutil.which("iptables-save") is None:
            return
        proc = sh("iptables-save", "-c", "-t", "filter")
        if proc.returncode != 0:
            log.warning("Zähler konnten nicht gelesen werden: %s", _detail(proc))
            return
        current: dict[str, list[int]] = {}
        for line in proc.stdout.splitlines():
            m = _SAVE_LINE.match(line)
            if m:
                _, nbytes, direction, ip = m.groups()
                current.setdefault(ip, [0, 0])[0 if direction == "up" else 1] = int(nbytes)
        # Baseline persistent halten, damit ein Neustart bereits gespeicherte
        # Kernelzähler nicht erneut addiert.
        with db() as conn:
            saved = {row["client_ip"]: (row["up_bytes"], row["down_bytes"])
                     for row in conn.execute("SELECT client_ip,up_bytes,down_bytes FROM counter_state")}
        for ip, (up, down) in current.items():
            prev_up, prev_down = _last_counts.get(ip, saved.get(ip, (0, 0)))
            d_up = up - prev_up if up >= prev_up else up
            d_down = down - prev_down if down >= prev_down else down
            try:
                add_traffic(ip, d_up, d_down)
            except Exception:
                log.exception("Verbrauch für %s konnte nicht gespeichert werden", ip)
        with db() as conn:
            conn.execute("DELETE FROM counter_state")
            conn.executemany(
                "INSERT INTO counter_state(client_ip,up_bytes,down_bytes) VALUES(?,?,?)",
                [(ip, values[0], values[1]) for ip, values in current.items()],
            )
        _last_counts.clear()
        _last_counts.update({ip: (v[0], v[1]) for ip, v in current.items()})


def poll_speed() -> None:
    """Lese die Kernelzähler auf Abruf und berechne Mbit/s je Gerät.

    Der Poll läuft nur, wenn ``/api/speed`` von einer geöffneten Geräteseite
    abgefragt wird, und höchstens einmal pro ``SPEED_INTERVAL``. Ohne offene
    Seite wird kein ``iptables-save`` ausgeführt.
    """
    global _speed_last_poll
    if shutil.which("iptables-save") is None:
        return
    with SPEED_LOCK:
        now = time.monotonic()
        if (_speed_last_poll and
                now - _speed_last_poll < max(0.5, SPEED_INTERVAL - 0.25)):
            return
        if _speed_last_poll and now - _speed_last_poll > max(10.0, 5.0 * SPEED_INTERVAL):
            # Nach längerer Pause keine Durchschnittsrate über die Pausendauer
            # anzeigen; der nächste Poll kurz danach liefert die Live-Rate.
            _speed_prev.clear()
            _speed_state.clear()
        current = read_accounting()
        _speed_last_poll = now
        current_ips = set(current)
        for ip in list(_speed_state):
            if ip not in current_ips:
                _speed_state.pop(ip, None)
                _speed_prev.pop(ip, None)
        for ip, (up, down) in current.items():
            prev = _speed_prev.get(ip)
            if prev is None:
                _speed_state[ip] = {"up": None, "down": None}
            else:
                prev_up, prev_down, prev_at = prev
                elapsed = max(now - prev_at, 0.05)
                d_up = up - prev_up if up >= prev_up else up
                d_down = down - prev_down if down >= prev_down else down
                _speed_state[ip] = {
                    "up": d_up * 8.0 / elapsed / 1_000_000,
                    "down": d_down * 8.0 / elapsed / 1_000_000,
                }
            _speed_prev[ip] = (up, down, now)


def speed_snapshot() -> dict[str, dict[str, float | None]]:
    with SPEED_LOCK:
        return {ip: dict(values) for ip, values in _speed_state.items()}


def _fmt_mbps(value: float | None) -> str:
    if value is None:
        return "–"
    if value == 0:
        return "0"
    if value < 1:
        return f"{value:.2f}".replace(".", ",")
    return f"{value:.1f}".replace(".", ",")


def _speed_cell(ip: str, snapshot: dict[str, dict[str, float | None]]) -> str:
    values = snapshot.get(ip, {})
    return (f"<td class=speed-cell data-speed-ip='{_esc(ip)}'>"
            f"<span class=speed-down>↓ {_esc(_fmt_mbps(values.get('down')))}</span> "
            f"<span class=speed-up>↑ {_esc(_fmt_mbps(values.get('up')))}</span>"
            "<div class=speed-unit>Mbit/s</div></td>")


def apply_rules(ips: list[str] | None = None, *, refresh_rules: bool = True) -> None:
    if ips is None:
        ips = read_list()
    for tool in ("ip", "iptables", "iptables-save"):
        _require_tool(tool)
    sample_counters()
    ensure_forward()
    _check("ip", "route", "replace", "default", "dev", DEV, "table", TABLE)
    lan = lan_network()
    _check("ip", "route", "replace", str(lan), "dev", LAN_DEV, "table", TABLE)
    if refresh_rules:
        remove_managed_rules()
    for ip in ips:
        _check("ip", "-4", "rule", "add", "from", ip, "lookup", TABLE, "priority", RULE_PRIO)
    ensure_nat()
    _ensure_accounting(ips)


def _replace_clients(old_ips: list[str], new_ips: list[str]) -> None:
    """Persist the list and reapply rules; roll back on failure."""
    sample_counters()
    old_names = _all_device_names()
    _write_clients_db(old_ips, new_ips)
    try:
        _write_legacy(new_ips)
        apply_rules(new_ips)
        ha_sync_devices(new_ips)
    except Exception:
        with db() as conn:
            conn.execute("DELETE FROM clients")
            conn.executemany("INSERT INTO clients(ip,created_at) VALUES(?,?)",
                             [(ip, _now_iso()) for ip in old_ips])
            _restore_names_conn(conn, old_names)
        try:
            _write_legacy(old_ips)
            apply_rules(old_ips)
        except Exception:
            log.exception("Rollback fehlgeschlagen")
        raise


def _write_clients_db(old_ips: list[str], new_ips: list[str]) -> None:
    """Aktualisiert die Geräteliste; Namen entfernter Geräte werden gelöscht."""
    with db() as conn:
        if new_ips != old_ips:
            conn.execute("DELETE FROM clients")
            conn.executemany("INSERT INTO clients(ip,created_at) VALUES(?,?)",
                             [(ip, _now_iso()) for ip in new_ips])
            for ip in set(old_ips) - set(new_ips):
                conn.execute("DELETE FROM device_names WHERE ip=?", (ip,))


# --------------------------------------------------------------------------
# AmneziaWG client configuration
# --------------------------------------------------------------------------

def _key_ok(value: str) -> bool:
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeError):
        return False
    return len(raw) == 32


def validate_conf(text: str) -> str:
    """Validate an awg-router client .conf and return a safe, normalized copy.

    Only the client fields are kept; awg-quick hook commands, DNS and routing
    overrides are removed. Table=off is enforced because the panel owns routing.
    """
    if not text or len(text) > 64 * 1024:
        raise ValueError("Konfiguration ist leer oder zu groß.")
    if "\x00" in text:
        raise ValueError("Konfiguration enthält ungültige Zeichen.")
    sections: list[tuple[str, list[tuple[str, str]]]] = []
    current: tuple[str, list[tuple[str, str]]] | None = None
    for lineno, raw in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip().lower()
            if name not in ("interface", "peer"):
                raise ValueError(f"Zeile {lineno}: unbekannter Abschnitt [{name}].")
            current = (name, [])
            sections.append(current)
            continue
        if current is None or "=" not in line:
            raise ValueError(f"Zeile {lineno}: erwartet 'Schlüssel = Wert'.")
        key, value = (part.strip() for part in line.split("=", 1))
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", key):
            raise ValueError(f"Zeile {lineno}: ungültiger Feldname.")
        if current[0] == "interface" and key.lower() in DROP_IFACE_KEYS:
            continue  # Sicherheits-/Routingfelder werden bewusst nicht übernommen.
        lowered = key.lower()
        if any(existing.lower() == lowered for existing, _ in current[1]):
            raise ValueError(f"Zeile {lineno}: doppeltes Feld '{key}' in [{current[0]}].")
        current[1].append((key, value))

    interfaces = [fields for name, fields in sections if name == "interface"]
    peers = [fields for name, fields in sections if name == "peer"]
    if len(interfaces) != 1:
        raise ValueError("Die Konfiguration muss genau einen [Interface]-Abschnitt enthalten.")
    if not peers:
        raise ValueError("Die Konfiguration enthält keinen [Peer].")
    iface = dict(interfaces[0])
    lower = {k.lower(): v for k, v in iface.items()}
    if not _key_ok(lower.get("privatekey", "")):
        raise ValueError("PrivateKey fehlt oder ist kein gültiger WireGuard-Schlüssel.")
    address = lower.get("address", "")
    try:
        addr_parts = [ipaddress.IPv4Interface(a.strip()) for a in address.split(",") if a.strip()]
    except ValueError:
        addr_parts = []
    if not addr_parts or any(":" in a for a in address.split(",")):
        raise ValueError("Address muss eine gültige IPv4-Adresse mit Präfix sein (IPv6 wird nicht unterstützt).")
    if "mtu" in lower:
        try:
            if not 576 <= int(lower["mtu"]) <= 65535:
                raise ValueError
        except ValueError as exc:
            raise ValueError("MTU ist ungültig.") from exc
    for idx, fields in enumerate(peers, 1):
        pd = {k.lower(): v for k, v in fields}
        if not _key_ok(pd.get("publickey", "")):
            raise ValueError(f"Peer {idx}: PublicKey fehlt oder ist ungültig.")
        if pd.get("presharedkey") and not _key_ok(pd["presharedkey"]):
            raise ValueError(f"Peer {idx}: PresharedKey ist ungültig.")
        endpoint = pd.get("endpoint", "")
        # IPv6 nur in Klammern; nackte Doppelpunkte im Hostnamen lehnt der
        # Parser ab (awg-quick würde sonst erst beim Verbinden scheitern).
        match = re.fullmatch(r"(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9_.-]+):(\d{1,5})", endpoint)
        if not match or not 1 <= int(match.group(2)) <= 65535:
            raise ValueError(f"Peer {idx}: Endpoint fehlt oder ist ungültig.")
        if not pd.get("allowedips"):
            raise ValueError(f"Peer {idx}: AllowedIPs fehlt.")
        # Das Panel routet ausschließlich IPv4. IPv6-Einträge (z. B. das in
        # awg-router-Configs übliche ::/0) werden entfernt, statt sie
        # ungeprüft an awg-quick weiterzureichen.
        v4_allowed: list[str] = []
        for entry in pd["allowedips"].split(","):
            entry = entry.strip()
            if not entry:
                continue
            try:
                network = ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"Peer {idx}: AllowedIPs enthält eine ungültige Angabe: {entry}"
                ) from exc
            if network.version == 4:
                v4_allowed.append(str(network))
        if not v4_allowed:
            raise ValueError(
                f"Peer {idx}: AllowedIPs muss mindestens eine IPv4-Angabe enthalten "
                "(IPv6 wird nicht unterstützt)."
            )
        fields[:] = [
            (k, ", ".join(v4_allowed) if k.lower() == "allowedips" else v)
            for k, v in fields
        ]

    lines = ["# Von awg-router importiert – wird vom AWG LAN Panel verwaltet.", "[Interface]"]
    lines += [f"{k} = {v}" for k, v in interfaces[0]]
    lines.append("Table = off")
    for fields in peers:
        lines.append("")
        lines.append("[Peer]")
        lines += [f"{k} = {v}" for k, v in fields]
    return "\n".join(lines) + "\n"


def _write_tunnel_conf(text: str) -> None:
    TUNNEL_CONF.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".awg-conf.", dir=TUNNEL_CONF.parent)
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, TUNNEL_CONF)
        os.chmod(TUNNEL_CONF, 0o600)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _interface_exists() -> bool:
    return (Path("/sys/class/net") / DEV).exists()


def tunnel_down() -> None:
    if shutil.which("ip") and _interface_exists():
        _check("ip", "link", "del", DEV)
    # Kein Leck zum normalen Internet, wenn der Tunnel getrennt ist.
    if shutil.which("ip"):
        sh("ip", "route", "replace", "blackhole", "default", "table", TABLE)


def tunnel_up() -> None:
    global _TUNNEL_SEEN_UP
    for tool in ("awg", "awg-quick", "ip", "iptables"):
        _require_tool(tool)
    # Userspace-Fallback (z. B. Host ohne amneziawg-Kernelmodul): das
    # konfigurierte amneziawg-go muss vorhanden sein, sonst scheitert
    # awg-quick erst mitten im Aufbau.
    userspace = os.environ.get("WG_QUICK_USERSPACE_IMPLEMENTATION", "").strip()
    if userspace:
        _require_tool(userspace)
    if not TUNNEL_CONF.exists():
        raise PanelError("Keine Tunnel-Konfiguration gespeichert. Bitte .conf vom awg-router einfügen.")
    tunnel_down()
    # Bewusst ohne capture_output (siehe sh()): sonst hängt der Aufruf bei
    # gesetztem LOG_LEVEL bis zum Timeout, weil das Userspace-Binary die
    # geerbten Pipes als Hintergrundprozess offen hält.
    proc = sh("awg-quick", "up", str(TUNNEL_CONF), capture=False)
    if proc.returncode != 0:
        raise PanelError(f"Befehl fehlgeschlagen: awg-quick up {TUNNEL_CONF} (Code {proc.returncode})")
    _TUNNEL_SEEN_UP = True


def save_tunnel_config(text: str) -> None:
    """Validate + activate a new config; restore the previous one on failure."""
    normalized = validate_conf(text)
    old = TUNNEL_CONF.read_text(encoding="utf-8") if TUNNEL_CONF.exists() else None
    _write_tunnel_conf(normalized)
    try:
        tunnel_up()
        apply_rules()
    except Exception:
        log.exception("Neue Tunnel-Konfiguration fehlgeschlagen, versuche Rollback")
        if old is not None:
            try:
                _write_tunnel_conf(old)
                tunnel_up()
                apply_rules()
            except Exception:
                log.exception("Rollback der Tunnel-Konfiguration fehlgeschlagen")
        else:
            TUNNEL_CONF.unlink(missing_ok=True)
            try:
                tunnel_down()
            except Exception:
                log.exception("Tunnel konnte nach Fehler nicht gestoppt werden")
        raise


def load_tunnel_on_start() -> None:
    if TUNNEL_CONF.exists():
        tunnel_up()
        apply_rules()
    else:
        validate_config()


def tunnel_info() -> str:
    lines: list[str] = []
    try:
        lines.append("ip_forward=" + FORWARD_FILE.read_text(encoding="ascii").strip())
    except OSError:
        lines.append("ip_forward=?")
    netdir = Path("/sys/class/net") / DEV
    if netdir.exists():
        try:
            rx = int((netdir / "statistics/rx_bytes").read_text().strip())
            tx = int((netdir / "statistics/tx_bytes").read_text().strip())
            state = (netdir / "operstate").read_text().strip()
            lines.append(f"{DEV}: {state} – RX {human(rx)} / TX {human(tx)}")
        except (OSError, ValueError):
            lines.append(f"{DEV}: vorhanden")
    else:
        lines.append(f"{DEV}: nicht verbunden")
    if shutil.which("awg"):
        out = sh("awg", "show", DEV)
        if out.returncode == 0:
            for line in out.stdout.splitlines():
                s = line.strip()
                if s.startswith(("interface:", "latest handshake:", "transfer:", "endpoint:")):
                    lines.append(s)
    lines.append("Konfiguration: " + ("gespeichert (0600)" if TUNNEL_CONF.exists() else "nicht vorhanden"))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Information shown in the UI
# --------------------------------------------------------------------------

HOSTNAME_TIMEOUT = 0.5
HOSTNAME_TTL = 300.0
HOSTNAME_FAILURE_TTL = 60.0
_HOSTNAME_CACHE: dict[str, tuple[float, str]] = {}
_HOSTNAME_CACHE_LOCK = threading.Lock()


def hostname(ip: str) -> str:
    """Reverse-DNS mit Zeitlimit und Cache (Erfolg 5 min, Fehlschlag 1 min)."""
    now = time.monotonic()
    with _HOSTNAME_CACHE_LOCK:
        cached = _HOSTNAME_CACHE.get(ip)
        if cached is not None and cached[0] > now:
            return cached[1]
    result: list[str] = []
    done = threading.Event()

    def lookup() -> None:
        try:
            result.append(str(socket.gethostbyaddr(ip)[0]))
        except Exception:
            pass
        finally:
            done.set()

    threading.Thread(target=lookup, daemon=True, name="awg-panel-rdns").start()
    done.wait(HOSTNAME_TIMEOUT)
    name = result[0] if result else ""
    ttl = HOSTNAME_TTL if name else HOSTNAME_FAILURE_TTL
    with _HOSTNAME_CACHE_LOCK:
        if len(_HOSTNAME_CACHE) >= 4096:
            _HOSTNAME_CACHE.clear()
        _HOSTNAME_CACHE[ip] = (time.monotonic() + ttl, name)
    return name


def hostnames(ips: list[str]) -> dict[str, str]:
    """Reverse-DNS für alle Geräte parallel statt sequenziell je 0,5 s."""
    if not ips:
        return {}
    with ThreadPoolExecutor(max_workers=min(16, len(ips)), thread_name_prefix="awg-rdns") as pool:
        return dict(zip(ips, pool.map(hostname, ips)))


def neigh() -> dict[str, str]:
    result = sh("ip", "-4", "neigh", "show", "dev", LAN_DEV)
    if result.returncode != 0:
        return {}
    res: dict[str, str] = {}
    for line in result.stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        try:
            ip = str(ipaddress.IPv4Address(parts[0]))
        except ValueError:
            continue
        state = next((p.upper() for p in parts[1:] if p.upper() in KNOWN_NEIGH_STATES), "UNKNOWN")
        res[ip] = state
    return res


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# --------------------------------------------------------------------------
# Auth / CSRF / headers
# --------------------------------------------------------------------------

def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def csrf_token() -> str:
    token = session.get("csrf_token")
    if not isinstance(token, str) or not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _csrf_ok() -> bool:
    expected = session.get("csrf_token")
    supplied = request.form.get("csrf_token", "")
    return (isinstance(expected, str) and bool(expected)
            and hmac.compare_digest(expected.encode(), supplied.encode()))


def current_user() -> str | None:
    return session.get("user")


def _safe_next_target(nxt: str) -> str:
    """Nur lokale absolute Pfade als Redirect-Ziel zulassen."""
    if not nxt.startswith("/") or nxt.startswith("//") or "\\" in nxt:
        return url_for("index")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in nxt):
        return url_for("index")
    parsed = urlsplit(nxt)
    if parsed.scheme or parsed.netloc:
        return url_for("index")
    return nxt


class LoginThrottle:
    """Sperrt einen Schlüssel (Client-IP, Benutzername) nach Fehlversuchen.

    Der Zustand liegt im Speicher und blockiert keinen Request-Thread: Ein
    gesperrter Schlüssel wird sofort mit 429 beantwortet. Ab der Grenze
    verdoppelt sich die Sperrzeit mit jedem weiteren Fehlversuch bis
    ``max_seconds``. Nach ``reset_after`` Sekunden ohne Fehlversuch beginnt
    die Zählung von vorn.
    """

    def __init__(
        self,
        max_failures: int,
        base_seconds: float,
        max_seconds: float,
        *,
        reset_after: float = 3600.0,
        clock=time.monotonic,
        max_entries: int = 4096,
    ) -> None:
        self.max_failures = max(1, int(max_failures))
        self.base_seconds = max(0.0, float(base_seconds))
        self.max_seconds = max(self.base_seconds, float(max_seconds))
        self.reset_after = max(0.0, float(reset_after))
        self._clock = clock
        self._max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        # key -> (Fehlversuche, Zeitpunkt des letzten Fehlversuchs, gesperrt bis)
        self._entries: dict[object, tuple[int, float, float]] = {}

    def retry_after(self, key: object) -> float:
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return 0.0
            failures, last_failure, locked_until = entry
            if locked_until <= now and now - last_failure > self.reset_after:
                del self._entries[key]
                return 0.0
            return max(0.0, locked_until - now)

    def failure(self, key: object) -> None:
        now = self._clock()
        with self._lock:
            failures, last_failure, _locked_until = self._entries.get(key, (0, now, 0.0))
            if now - last_failure > self.reset_after:
                failures = 0
            failures += 1
            locked_until = 0.0
            if failures >= self.max_failures and self.base_seconds > 0:
                exponent = min(failures - self.max_failures, 20)
                locked_until = now + min(self.max_seconds, self.base_seconds * (2 ** exponent))
            self._entries[key] = (failures, now, locked_until)
            if len(self._entries) > self._max_entries:
                self._entries = {k: v for k, v in self._entries.items() if v[2] > now}

    def success(self, key: object) -> None:
        with self._lock:
            self._entries.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


LOGIN_THROTTLE = LoginThrottle(LOGIN_MAX_FAILURES, LOGIN_LOCKOUT_BASE, LOGIN_LOCKOUT_MAX)


@app.before_request
def guard():
    if request.endpoint in ("healthz", "login", "ha_sync_receive"):
        return None
    if not current_user():
        if request.method == "GET":
            return redirect(url_for("login", next=request.path))
        return Response("Nicht angemeldet\n", 401, mimetype="text/plain")
    if request.method == "POST" and not _csrf_ok():
        return Response("Ungültiges oder fehlendes CSRF-Token. Seite neu laden.\n", 400, mimetype="text/plain")
    return None


@app.after_request
def security_headers(response: Response) -> Response:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Content-Security-Policy",
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


BASE_CSS = """
body{font-family:system-ui,sans-serif;margin:0;background:#f3f6fa;color:#1f2933}
main{max-width:1100px;margin:0 auto;padding:1.2em}
nav{display:flex;gap:.6em;align-items:center;background:#14324f;padding:.7em 1.2em;color:white}
nav a,nav button{color:white;background:#244c70;border:0;padding:.5em .8em;border-radius:5px;text-decoration:none;cursor:pointer;font-size:14px}
nav .brand{font-weight:700;margin-right:auto}
.card{background:white;border-radius:9px;padding:1em 1.2em;margin:1em 0;box-shadow:0 1px 3px #0002}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #d9dee3;padding:8px 6px;text-align:left;vertical-align:top}
button,.btn{background:#1f6fb2;color:white;border:0;padding:.5em .85em;border-radius:5px;cursor:pointer;text-decoration:none;display:inline-block;font-size:14px}
button.secondary,.btn.secondary{background:#64748b}button.danger{background:#b42318}
input[type=text],input[type=password],input[type=file],textarea,select{padding:.5em;border:1px solid #9aa5b1;border-radius:5px;font-size:15px}
textarea{width:100%;box-sizing:border-box;font-family:ui-monospace,monospace}
pre{background:#f4f6f8;padding:12px;border-radius:6px;white-space:pre-wrap;overflow-wrap:anywhere}
label{display:block;margin:.7em 0 .25em;font-weight:600}
.flash{background:#e6f4ea;border-left:4px solid #16794a;padding:.7em 1em;margin:.6em 0}
.flash.error{background:#fde8e7;border-color:#b42318}
.small{color:#6b7280;font-size:13px}.muted{color:#6b7280}.stat{white-space:nowrap}
code{background:#eef2f6;padding:2px 5px;border-radius:4px}
.actions{display:flex;flex-wrap:nowrap;gap:.35em;margin-top:.55em;align-items:center}
.actions form{margin:0;display:inline-flex}
.actions .btn,.actions button{padding:.32em .55em;font-size:12.5px;white-space:nowrap}
.speed-cell{white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums}
.speed-cell .speed-unit{color:#6b7280;font-size:12px;margin-top:.15em}
.period-head{text-align:center;white-space:nowrap}
thead th{vertical-align:bottom;line-height:1.2}
.period-cell{text-align:center}
.period-form{display:flex;flex-direction:column;align-items:center;gap:.28em;margin:0}
.period-select{font-weight:700;padding:.35em .5em;font-size:15px;min-width:8.2em;text-align:center;box-sizing:border-box}
.period-label{display:block;font-weight:700;line-height:1.2}
.confirm-box{margin-top:.55em;max-width:300px;background:#fde8e7;border-left:3px solid #b42318;padding:.5em .65em;border-radius:4px;font-size:13px}
.confirm-box .actions{margin-top:.4em}
.confirm-box a.btn{background:#64748b}
.device-name-form{display:flex;gap:.3em;align-items:center;margin-top:.3em;flex-wrap:wrap}
.device-name-form input[type=text]{min-width:8em;flex:1;padding:.3em .45em;font-size:13px}
.device-name-form button{padding:.32em .55em;font-size:12.5px}
"""


def page(title: str, body: str, active: str = "", extra_head: str = "") -> str:
    token = csrf_token()
    nav = ""
    if current_user():
        nav = (
            f"<a href='{url_for('index')}'>Geräte</a>"
            f"<a href='{url_for('settings')}'>Einstellungen</a>"
            f"<a href='{url_for('ha_status')}'>HA</a>"
            f"<form method=post action='{url_for('logout')}' style='display:inline'>"
            f"<input type=hidden name=csrf_token value='{_esc(token)}'><button class=secondary>Abmelden</button></form>"
        )
    messages = "".join(f"<div class='flash {_esc(category)}'>{_esc(message)}</div>"
                       for category, message in get_flashed_messages(with_categories=True))
    return (f"<!doctype html><html lang=de><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>{extra_head}"
            f"<title>{_esc(title)} – AWG LAN Panel</title><style>{BASE_CSS}</style></head><body>"
            f"<nav><span class=brand>AWG LAN Panel</span>{nav}</nav><main>{messages}{body}</main></body></html>")


def _error(message: str, status: int) -> Response:
    return Response(message.rstrip() + "\n", status=status, mimetype="text/plain")


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------

@app.get("/healthz")
def healthz() -> Response:
    # Verlorener Tunnel: Der Docker-Healthcheck soll den Container neu
    # starten, damit load_tunnel_on_start() den Tunnel wieder aufbaut –
    # aber erst, wenn er zuvor schon einmal erfolgreich aufgebaut war
    # (sonst Start-Restart-Schleife, solange der Router nicht erreichbar ist).
    if TUNNEL_CONF.exists() and _TUNNEL_SEEN_UP and not _interface_exists():
        return Response("tunnel down\n", status=503, mimetype="text/plain")
    return Response("ok\n", mimetype="text/plain")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("index"))
    error = ""
    status = 200
    if request.method == "POST":
        if not _csrf_ok():
            return _error("Ungültiges oder fehlendes CSRF-Token. Seite neu laden.", 400)
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        throttle_key = (request.remote_addr or "-", username)
        retry_after = LOGIN_THROTTLE.retry_after(throttle_key)
        if retry_after > 0:
            error = (f"Zu viele Fehlversuche. Bitte in {int(retry_after) + 1} Sekunden "
                     "erneut versuchen.")
            status = 429
        else:
            with db() as conn:
                row = conn.execute("SELECT username,password_hash FROM users WHERE username=?", (username,)).fetchone()
            password_ok = check_password_hash(row["password_hash"] if row else _DUMMY_PASSWORD_HASH, password)
            if row and password_ok:
                LOGIN_THROTTLE.success(throttle_key)
                session.clear()
                session["user"] = row["username"]
                session["csrf_token"] = secrets.token_urlsafe(32)
                nxt = _safe_next_target(request.args.get("next", ""))
                return redirect(nxt)
            LOGIN_THROTTLE.failure(throttle_key)
            error = "Benutzername oder Passwort ist falsch."
    token = csrf_token()
    body = render_template_string(page("Anmelden", f"""
<div class=card style="max-width:420px;margin:2em auto">
<h1>Anmelden</h1>
{'<div class=flash>'+_esc(error)+'</div>' if error else ''}
<form method=post>
<input type=hidden name=csrf_token value='{_esc(token)}'>
<label for=u>Benutzername</label><input id=u type=text name=username autocomplete=username autofocus required style=width:100%;box-sizing:border-box>
<label for=p>Passwort</label><input id=p type=password name=password autocomplete=current-password required style=width:100%;box-sizing:border-box>
<p><button type=submit>Anmelden</button></p>
</form>
<p class=small>Erststart: <code>admin</code> / <code>admin</code>. Das Passwort kann in den Einstellungen geändert werden.</p>
</div>"""))
    return (body, status) if status != 200 else body


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


def _fmt_volume(stats: dict[str, int]) -> str:
    return (f"<span class=stat>↓ {human(stats['down'])}<br>↑ {human(stats['up'])}</span>")


def _period_from_form() -> str:
    value = request.form.get("period") or request.args.get("period") or "7d"
    return value if value in ("7d", "30d", "all") else "7d"


@app.get("/")
def index():
    ips = read_list()
    nb = neigh()
    period = request.args.get("period", "7d")
    period_labels = {"7d": ("7 Tage", "d7"), "30d": ("30 Tage", "d30"), "all": ("Gesamt", "all")}
    if period not in period_labels:
        period = "7d"
    period_label, period_key = period_labels[period]
    confirm_del = request.args.get("confirm_del", "")
    speeds = speed_snapshot()
    hosts = hostnames(ips)
    names = read_names()

    def host_for(ip: str) -> str:
        return hosts.get(ip, "")

    token = csrf_token()
    rows = ""
    for ip in ips:
        state = nb.get(ip)
        if state is None:
            seen, colour = "nicht im ARP", "#6b7280"
        elif state in ("FAILED", "INCOMPLETE"):
            seen, colour = f"nicht erreichbar ({state.lower()})", "#b42318"
        else:
            seen, colour = f"gesehen ({state.lower()})", "#16794a"
        tr = traffic_for(ip)
        custom_name = names.get(ip, "")
        rdns = host_for(ip)
        display_name = custom_name or rdns
        name_extra = (
            f"<div class='small'>Reverse-DNS: {_esc(rdns)}</div>"
            if custom_name and rdns else ""
        )
        hidden = (f"<input type=hidden name=csrf_token value='{_esc(token)}'>"
                  f"<input type=hidden name=ip value='{_esc(ip)}'>"
                  f"<input type=hidden name=period value='{_esc(period)}'>")
        name_hidden = (f"<input type=hidden name=csrf_token value='{_esc(token)}'>"
                       f"<input type=hidden name=ip value='{_esc(ip)}'>")
        if confirm_del == ip:
            actions = (
                "<div class=confirm-box><b>Wirklich entfernen?</b> Das Gerät verliert sofort die Tunnelverbindung."
                "<div class=actions>"
                f"<form method=post action='{url_for('delete')}'>{hidden}"
                "<input type=hidden name=confirm value=yes>"
                "<button type=submit class=danger>Ja, entfernen</button></form>"
                f"<a class='btn secondary' href='{url_for('index', period=period)}'>Abbrechen</a>"
                "</div></div>"
            )
        else:
            actions = (
                "<div class=actions>"
                f"<a class=btn href='{url_for('client_config', ip=ip)}'>Konfiguration</a>"
                f"<form method=post action='{url_for('repair')}'>{hidden}"
                "<button type=submit class=secondary>Reparieren</button></form>"
                f"<form method=post action='{url_for('delete')}'>{hidden}"
                "<button type=submit class=danger>Entfernen</button></form>"
                "</div>"
            )
        name_cell = (
            f"{_esc(display_name)}{name_extra}"
            f"<form method=post action='{url_for('device_name', period=period)}' class=device-name-form>{name_hidden}"
            f"<input type=text name=name value='{_esc(custom_name)}' "
            f"placeholder='{_esc(rdns or 'Reverse-DNS')}' maxlength=64 "
            f"aria-label='Eigener Name für {_esc(ip)}'>"
            "<button type=submit class=secondary>Speichern</button></form>"
        )
        rows += (
            f"<tr><td><b>{_esc(ip)}</b>{actions}</td><td>{name_cell}</td>"
            f"<td style='color:{colour}'>{_esc(seen)}</td>"
            f"<td>{_fmt_volume(tr['today'])}</td><td class=period-cell>{_fmt_volume(tr[period_key])}</td>"
            f"{_speed_cell(ip, speeds)}</tr>"
        )
    if not rows:
        rows = "<tr><td colspan=6 class=muted>Noch keine Geräte eingetragen.</td></tr>"
    opts = "".join(
        f"<option value='{_esc(ip)}'>{_esc(ip)} {_esc(names.get(ip) or host_for(ip))}</option>"
        for ip, state in nb.items() if ip not in ips and state not in ("FAILED", "INCOMPLETE")
    )
    period_options = "".join(
        f"<option value='{value}'{' selected' if value == period else ''}>{label}</option>"
        for value, (label, _) in period_labels.items()
    )
    status = tunnel_info()
    body = f"""
<h1>LAN-Geräte in den Tunnel</h1>
<div class=card><code>Tunnel: {_esc(DEV)}</code> &nbsp; <code>LAN: {_esc(LAN_DEV)}</code>
<pre>{_esc(status)}</pre></div>
<div class=card><h2>Geräte</h2>
<div style="overflow-x:auto"><table>
<thead><tr><th>IP / Aktionen</th><th>Hostname</th><th>Status</th><th>Heute</th>
<th class=period-head><form method=get action='{url_for('index')}' class=period-form>
<select id=period name=period class=period-select aria-label=Zeitraum>{period_options}</select>
<label for=period class=period-label>Zeitraum</label>
</form></th><th style='text-align:right'>Aktuell</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<p class=small>↓ Download (aus dem Tunnel zum Gerät) · ↑ Upload (vom Gerät in den Tunnel). Datenmengen werden etwa minütlich aktualisiert, die Geschwindigkeit alle {SPEED_INTERVAL} Sekunden, solange diese Seite geöffnet ist.</p></div>
<div class=card><h3>Gerät hinzufügen</h3>
<form method=post action='{url_for('add')}'>
<input type=hidden name=csrf_token value='{_esc(token)}'>
<input type=hidden name=period value='{_esc(period)}'>
<label for=ip>IPv4-Adresse</label>
<input id=ip name=ip list=nb placeholder="192.168.10.x" required>
<datalist id=nb>{opts}</datalist>
<button type=submit>Hinzufügen</button>
</form>
<p class=small>Vorschläge stammen aus der ARP-Tabelle des Hosts und können veraltet sein.</p></div>"""
    return render_template_string(page(
        "Geräte", body,
        extra_head=f"<meta http-equiv=refresh content=60 data-auto-refresh><script src='{url_for('speed_js')}' defer></script>",
    ))


SPEED_JS = r"""
(function () {
  "use strict";
  var autoRefresh = document.querySelector("meta[data-auto-refresh]");
  var nameDirty = false;
  function pauseAutoRefresh() {
    if (autoRefresh && autoRefresh.parentNode) autoRefresh.parentNode.removeChild(autoRefresh);
  }
  function resumeAutoRefresh() {
    if (!nameDirty && autoRefresh && !autoRefresh.parentNode) document.head.appendChild(autoRefresh);
  }
  document.querySelectorAll("form.device-name-form").forEach(function (form) {
    form.addEventListener("focusin", pauseAutoRefresh);
    form.addEventListener("input", function () { nameDirty = true; pauseAutoRefresh(); });
    form.addEventListener("focusout", function () {
      setTimeout(function () { if (!form.contains(document.activeElement)) resumeAutoRefresh(); }, 0);
    });
  });
  var period = document.getElementById("period");
  if (period) {
    period.addEventListener("change", function () { if (period.form) period.form.submit(); });
  }
  var nodes = document.querySelectorAll("[data-speed-ip]");
  if (!nodes.length) return;
  function fmt(v) {
    if (v === null || v === undefined) return "–";
    if (v === 0) return "0";
    if (v < 1) return Number(v.toFixed(2)).toLocaleString("de-DE");
    return Number(v.toFixed(1)).toLocaleString("de-DE");
  }
  function update() {
    fetch("/api/speed", { credentials: "same-origin", cache: "no-store" })
      .then(function (res) { if (!res.ok) throw new Error("HTTP " + res.status); return res.json(); })
      .then(function (data) {
        var clients = data.clients || {};
        nodes.forEach(function (node) {
          var s = clients[node.getAttribute("data-speed-ip")];
          if (!s) return;
          var down = node.querySelector(".speed-down");
          var up = node.querySelector(".speed-up");
          if (down) down.textContent = "↓ " + fmt(s.down);
          if (up) up.textContent = "↑ " + fmt(s.up);
        });
      })
      .catch(function () { /* Server kurz nicht erreichbar: letzte Werte stehen lassen */ });
  }
  update();
  setInterval(update, __SPEED_INTERVAL_MS__);
})();
"""


@app.get("/speed.js")
def speed_js() -> Response:
    script = SPEED_JS.replace("__SPEED_INTERVAL_MS__", str(SPEED_INTERVAL * 1000))
    return Response(script, mimetype="application/javascript")


@app.get("/api/speed")
def api_speed() -> Response:
    poll_speed()
    return Response(json.dumps({"clients": speed_snapshot()}), mimetype="application/json")


@app.post("/add")
def add():
    period = _period_from_form()
    try:
        ip = parse_client_ip(request.form.get("ip"))
    except ValueError as exc:
        return _error(str(exc), 400)
    with STATE_LOCK:
        ips = read_list()
        if ip not in ips:
            try:
                _replace_clients(ips, ips + [ip])
            except (OSError, PanelError, sqlite3.Error) as exc:
                log.exception("Hinzufügen von %s fehlgeschlagen", ip)
                flash(f"Gerät konnte nicht hinzugefügt werden: {exc}", "error")
                return redirect(url_for("index", period=period))
            log.info("Gerät %s hinzugefügt", ip)
    return redirect(url_for("index", period=period))


@app.post("/del")
def delete():
    period = _period_from_form()
    try:
        ip = str(ipaddress.IPv4Address((request.form.get("ip") or "").strip()))
    except ValueError:
        return _error("Ungültige IPv4-Adresse.", 400)
    if request.form.get("confirm") != "yes":
        # Erster Klick entfernt nichts: zuerst die Warnung mit Bestätigung anzeigen.
        return redirect(url_for("index", period=period, confirm_del=ip))
    with STATE_LOCK:
        ips = read_list()
        if ip in ips:
            try:
                _replace_clients(ips, [x for x in ips if x != ip])
            except (OSError, PanelError, sqlite3.Error) as exc:
                log.exception("Entfernen von %s fehlgeschlagen", ip)
                flash(f"Gerät konnte nicht entfernt werden: {exc}", "error")
                return redirect(url_for("index", period=period))
            log.info("Gerät %s entfernt", ip)
    return redirect(url_for("index", period=period))


@app.post("/device/name")
def device_name():
    period = _period_from_form()
    try:
        ip = str(ipaddress.IPv4Address((request.form.get("ip") or "").strip()))
    except ValueError:
        return _error("Ungültige IPv4-Adresse.", 400)
    raw = request.form.get("name") or ""
    if not raw.strip():
        name = ""
    else:
        try:
            name = normalize_device_name(raw)
        except ValidationError as exc:
            return _error(str(exc), 400)
    with STATE_LOCK:
        ips = read_list()
        if ip not in ips:
            return _error("Unbekanntes Gerät.", 400)
        names = read_names()
        if names.get(ip, "") == name:
            return redirect(url_for("index", period=period))
        snapshot = _all_device_names()
        try:
            if name:
                set_device_name(ip, name)
            else:
                clear_device_name(ip)
            ha_sync_devices(ips)
        except (OSError, PanelError, sqlite3.Error) as exc:
            with db() as conn:
                _restore_names_conn(conn, snapshot)
            log.exception("Gerätename für %s konnte nicht gespeichert werden", ip)
            flash(f"Name konnte nicht gespeichert werden: {exc}", "error")
            return redirect(url_for("index", period=period))
        log.info("Gerätename für %s %s", ip, "gesetzt" if name else "gelöscht")
    return redirect(url_for("index", period=period))


@app.post("/repair")
def repair():
    raw = (request.form.get("ip") or "").strip()
    period = _period_from_form()
    with STATE_LOCK:
        ips = read_list()
        try:
            if raw not in ips:
                raise ValueError("Unbekanntes Gerät.")
            sample_counters()
            if shutil.which("conntrack"):
                sh("conntrack", "-D", "-s", raw)
            apply_rules(ips)
            if shutil.which("ip"):
                sh("ip", "neigh", "flush", "to", raw, "dev", LAN_DEV)
            flash(f"Verbindung für {raw} wurde neu aufgebaut.")
        except (ValueError, PanelError) as exc:
            flash(f"Verbindung konnte nicht repariert werden: {exc}", "error")
    return redirect(url_for("index", period=period))


def rules_healthy(ips: list[str]) -> bool:
    """Prüfe die von uns verwalteten Regeln, ohne etwas zu verändern."""
    if not _interface_exists():
        return True
    rules = sh("ip", "-4", "rule", "show")
    if rules.returncode != 0:
        return False
    present: set[str] = set()
    for line in rules.stdout.splitlines():
        tokens = _managed_rule_tokens(line)
        if tokens and "from" in tokens:
            idx = tokens.index("from")
            if idx + 1 < len(tokens):
                present.add(tokens[idx + 1])
    if not set(ips).issubset(present):
        return False
    routes = sh("ip", "-4", "route", "show", "table", TABLE).stdout.splitlines()
    if not any(line.split()[0] == "default" and f"dev {DEV}" in line for line in routes if line.split()):
        return False
    try:
        lan = str(lan_network())
    except PanelError:
        return False
    if not any(line.split()[0] == lan and f"dev {LAN_DEV}" in line for line in routes if line.split()):
        return False
    # Ein einziger iptables-save-Aufruf statt 1+2N iptables -C (je bis 15 s):
    # Bei vielen Geräten blockierte der Sampler sonst minutenlang STATE_LOCK
    # und damit /add, /del, Einstellungen und HA-Speichern.
    saved = sh("iptables-save", "-c", "-t", "filter")
    if saved.returncode != 0:
        return False
    forward_ok = False
    needed = {f"awg-panel:up:{ip}" for ip in ips} | {f"awg-panel:down:{ip}" for ip in ips}
    found: set[str] = set()
    for line in saved.stdout.splitlines():
        tokens = line.split()
        try:
            at = tokens.index("-A")
        except ValueError:
            continue
        if at + 2 < len(tokens) and tokens[at + 1] == "FORWARD":
            try:
                jump = tokens.index("-j", at + 2)
            except ValueError:
                jump = -1
            if jump >= 0 and jump + 1 < len(tokens) and tokens[jump + 1] == ACCT_CHAIN:
                forward_ok = True
        for tag in needed - found:
            if f'--comment "{tag}"' in line:
                found.add(tag)
    return forward_ok and found == needed


@app.get("/client/<ip>")
def client_config(ip: str):
    if ip not in read_list():
        return _error("Gerät ist nicht eingetragen.", 404)
    try:
        gateway, netmask = host_ip_info()
        lan = lan_network()
    except PanelError as exc:
        return _error(str(exc), 503)
    # Im HA-Betrieb müssen die Geräte die VIP als Gateway verwenden, sonst
    # bringt der Failover für sie nichts.
    vip = None
    try:
        ha_raw = get_setting("ha_settings", "")
    except sqlite3.Error:
        ha_raw = ""
    if ha_raw:
        try:
            vip = ha_panel.HaPanelSettings.from_json(ha_raw).cluster.vip
        except ValidationError:
            vip = None
    if vip is not None:
        gateway = vip
    net = ipaddress.IPv4Network(f"{gateway}/{netmask}", strict=False)
    prefix = str(net.prefixlen)
    body = f"""
<h1>Client-Konfiguration</h1>
<p><a class=btn secondary href='{url_for('index')}'>Zurück zu den Geräten</a></p>
<div class=card><h2>{_esc(ip)}</h2>
<p>Diese Netzwerkdaten am Gerät einstellen. Eine WireGuard-App oder ein Schlüssel wird auf dem LAN-Gerät <b>nicht</b> benötigt.</p>
<table>
<tr><th>IPv4-Adresse</th><td><code>{_esc(ip)}</code></td></tr>
<tr><th>Subnetzmaske</th><td><code>{_esc(netmask)}</code> (Präfix /{_esc(prefix)})</td></tr>
<tr><th>Standardgateway</th><td><code>{_esc(gateway)}</code></td></tr>
<tr><th>Bevorzugter DNS</th><td><code>{_esc(CLIENT_DNS[0] if CLIENT_DNS else '')}</code></td></tr>
<tr><th>Alternativer DNS</th><td><code>{_esc(CLIENT_DNS[1] if len(CLIENT_DNS) > 1 else '')}</code></td></tr>
<tr><th>IPv6</th><td>deaktiviert (im Router abgeschaltet)</td></tr>
</table>
<p class=small>{'Das Gateway ist die HA-VIP; beide Nodes kündigen sie bei Bedarf an.' if vip else 'Das Gateway muss der Ubuntu-Host sein, nicht der Router.'} DNS nicht auf den Router stellen, damit DNS durch den Tunnel läuft.</p></div>"""
    return render_template_string(page("Client-Konfiguration", body))


@app.route("/settings", methods=["GET"])
def settings():
    tz = get_setting("timezone", "Europe/Berlin")
    tunnel = tunnel_info()
    body = f"""
<h1>Einstellungen</h1>
<div class=card><h2>Tunnel / AWG Router</h2>
<p>Im <code>awg-router</code> ist das Panel als Client angelegt. Die <code>.conf</code> dieses Clients hier einfügen oder als Datei hochladen. Der Tunnel wird nur als Client zum awg-router aufgebaut.</p>
<form method=post action='{url_for('save_tunnel')}' enctype='multipart/form-data'>
<input type=hidden name=csrf_token value='{_esc(csrf_token())}'>
<label for=conf>Inhalt der .conf einfügen</label>
<textarea id=conf name=config_text rows=16 spellcheck=false autocomplete=off placeholder="[Interface]&#10;PrivateKey = …&#10;Address = …&#10;…&#10;&#10;[Peer]&#10;PublicKey = …&#10;Endpoint = …"></textarea>
<label for=file>… oder .conf-Datei auswählen</label>
<input id=file type=file name=config_file accept=".conf,text/plain">
<p><button type=submit>Speichern und verbinden</button></p>
<p class=small>Die Konfiguration wird nicht erneut angezeigt. PrivateKey und PresharedKey werden nicht in Logs geschrieben.</p>
</form>
<form method=post action='{url_for('reconnect')}' style='display:inline'><input type=hidden name=csrf_token value='{_esc(csrf_token())}'><button type=submit class=secondary>Neu verbinden</button></form>
<form method=post action='{url_for('disconnect')}' style='display:inline'><input type=hidden name=csrf_token value='{_esc(csrf_token())}'><button type=submit class=secondary>Trennen</button></form>
<pre>{_esc(tunnel)}</pre></div>
<div class=card><h2>Konto</h2>
<form method=post action='{url_for('account')}'>
<input type=hidden name=csrf_token value='{_esc(csrf_token())}'>
<label for=user>Benutzername</label><input id=user type=text name=username value='{_esc(current_user())}' required>
<label for=cur>Aktuelles Passwort</label><input id=cur type=password name=current_password autocomplete=current-password required>
<label for=new>Neues Passwort (leer lassen = nicht ändern)</label><input id=new type=password name=new_password autocomplete=new-password>
<label for=new2>Neues Passwort wiederholen</label><input id=new2 type=password name=new_password2 autocomplete=new-password>
<p><button type=submit>Konto speichern</button></p>
</form>
<p class=small>Beim Erststart gilt <code>admin</code> / <code>admin</code>. Eine Passwortänderung ist möglich, wird aber nicht erzwungen.</p></div>
<div class=card><h2>Anzeige</h2>
<form method=post action='{url_for('timezone')}'>
<input type=hidden name=csrf_token value='{_esc(csrf_token())}'>
<label for=tz>Zeitzone für Tageszähler</label>
<input id=tz name=timezone value='{_esc(tz)}' required>
<p><button type=submit>Zeitzone speichern</button></p>
</form></div>"""
    return render_template_string(page("Einstellungen", body))


@app.post("/settings/account")
def account():
    username = (request.form.get("username") or "").strip()
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    new2 = request.form.get("new_password2", "")
    with db() as conn:
        row = conn.execute("SELECT username,password_hash FROM users WHERE username=?", (current_user(),)).fetchone()
        if not row or not check_password_hash(row["password_hash"], current):
            flash("Das aktuelle Passwort ist falsch.", "error")
            return redirect(url_for("settings"))
        if not re.fullmatch(r"[A-Za-z0-9_.-]{2,32}", username):
            flash("Benutzername: 2–32 Zeichen (Buchstaben, Ziffern, . _ -).", "error")
            return redirect(url_for("settings"))
        if new:
            if new != new2:
                flash("Die neuen Passwörter stimmen nicht überein.", "error")
                return redirect(url_for("settings"))
            if len(new) < 8:
                flash("Das neue Passwort muss mindestens 8 Zeichen haben.", "error")
                return redirect(url_for("settings"))
            if new.lower() in WEAK_PASSWORDS:
                flash("Das neue Passwort ist zu schwach (üblicher Standardwert).", "error")
                return redirect(url_for("settings"))
            conn.execute("UPDATE users SET username=?, password_hash=? WHERE username=?",
                         (username, generate_password_hash(new, method="pbkdf2:sha256"), row["username"]))
        else:
            conn.execute("UPDATE users SET username=? WHERE username=?", (username, row["username"]))
    session["user"] = username
    flash("Konto wurde gespeichert.")
    return redirect(url_for("settings"))


@app.post("/settings/timezone")
def timezone():
    name = (request.form.get("timezone") or "").strip()
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        flash("Unbekannte Zeitzone. Beispiel: Europe/Berlin", "error")
        return redirect(url_for("settings"))
    set_setting("timezone", name)
    flash("Zeitzone gespeichert.")
    return redirect(url_for("settings"))


@app.post("/settings/tunnel")
def save_tunnel():
    upload = request.files.get("config_file")
    text = ""
    if upload and upload.filename:
        text = upload.read().decode("utf-8", errors="replace")
    if not text.strip():
        text = request.form.get("config_text", "")
    if not text.strip():
        flash("Bitte den Inhalt der .conf einfügen oder eine Datei auswählen.", "error")
        return redirect(url_for("settings"))
    with STATE_LOCK:
        try:
            save_tunnel_config(text)
        except (ValueError, OSError, PanelError) as exc:
            log.warning("Tunnel-Konfiguration abgelehnt/fehlgeschlagen: %s", exc)
            flash(f"Konfiguration konnte nicht übernommen werden: {exc}", "error")
            return redirect(url_for("settings"))
    log.info("Tunnel-Konfiguration vom awg-router übernommen")
    flash("Konfiguration gespeichert und Tunnel verbunden.")
    return redirect(url_for("settings"))


@app.post("/settings/tunnel/reconnect")
def reconnect():
    with STATE_LOCK:
        try:
            tunnel_up()
            apply_rules()
            flash("Tunnel neu verbunden.")
        except (OSError, PanelError) as exc:
            flash(f"Neu verbinden fehlgeschlagen: {exc}", "error")
    return redirect(url_for("settings"))


@app.post("/settings/tunnel/disconnect")
def disconnect():
    with STATE_LOCK:
        try:
            sample_counters()
            tunnel_down()
            flash("Tunnel getrennt. Ausgewählte Geräte haben keinen Internetzugang, solange er getrennt ist.")
        except (OSError, PanelError) as exc:
            flash(f"Trennen fehlgeschlagen: {exc}", "error")
    return redirect(url_for("settings"))


@app.get("/status")
def status() -> Response:
    return Response(tunnel_info(), mimetype="text/plain")


# --------------------------------------------------------------------------
# Hochverfügbarkeit: Panel-Anbindung an den Host-Agenten
# --------------------------------------------------------------------------

_HA_IPC_ERROR_CODES = {"bad_request", "unknown_command", "invalid_state",
                       "invalid_config", "forbidden", "internal"}
_HA_ERROR_LABELS = (
    ("config", "Konfiguration"),
    ("keepalived", "Keepalived"),
    ("routing", "Probe-Route"),
    ("probe", "Probe"),
)


def _ha_mapping(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _ha_ipc_message(exc: ha_ipc.IpcClientError) -> str:
    if exc.code in _HA_IPC_ERROR_CODES:
        return f"Agent meldet {exc.code}: {exc}"
    return f"Agent nicht erreichbar: {exc}"


def _ha_time(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "–"
    try:
        tz = ZoneInfo(_timezone_name())
        return datetime.fromtimestamp(float(value), tz).strftime("%d.%m.%Y %H:%M:%S")
    except (OverflowError, OSError, ValueError, ZoneInfoNotFoundError):
        return "–"


def _ha_number(value: object, digits: int = 1) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "?"
    return f"{float(value):.{digits}f}"


def _ha_ja(value: object) -> str:
    if value is True:
        return "ja"
    if value is False:
        return "nein"
    return "?"


def _ha_last_known_status() -> tuple[dict | None, float | None]:
    raw = get_setting("ha_last_status", "")
    if not raw:
        return None, None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return None, None
    if not isinstance(data, dict):
        return None, None
    cached = data.get("status")
    saved_at = data.get("saved_at")
    if (not isinstance(cached, dict) or isinstance(saved_at, bool)
            or not isinstance(saved_at, (int, float))):
        return None, None
    return cached, float(saved_at)


def _ha_fetch_status() -> tuple[dict | None, str | None, float | None]:
    """Fragt den Agenten; fällt bei Fehlern auf den zuletzt bekannten Stand zurück."""
    try:
        result = ha_ipc.call(HA_SOCKET, "status", {}, timeout=HA_IPC_TIMEOUT)
    except ha_ipc.IpcClientError as exc:
        cached, saved_at = _ha_last_known_status()
        return cached, _ha_ipc_message(exc), saved_at
    except Exception as exc:  # die Statusseite darf daran nicht scheitern
        log.exception("HA-Statusabfrage fehlgeschlagen")
        cached, saved_at = _ha_last_known_status()
        return cached, f"HA-Statusabfrage fehlgeschlagen: {type(exc).__name__}: {exc}", saved_at
    if not isinstance(result, dict):
        cached, saved_at = _ha_last_known_status()
        return cached, "Agent lieferte einen unerwarteten Status.", saved_at
    now = time.time()
    try:
        set_setting("ha_last_status",
                    json.dumps({"saved_at": now, "status": result}, ensure_ascii=False))
    except sqlite3.Error:
        log.warning("Letzter HA-Status konnte nicht gespeichert werden")
    return result, None, now


def _ha_stored_settings() -> tuple[ha_panel.HaPanelSettings | None, str | None]:
    raw = get_setting("ha_settings", "")
    if not raw:
        return None, None
    try:
        return ha_panel.HaPanelSettings.from_json(raw), None
    except (ValueError, TypeError) as exc:
        return None, f"Gespeicherte HA-Einstellungen sind unlesbar: {exc}"


def _ha_file_pair() -> tuple[tuple[NodeConfig, ClusterConfig] | None, str | None]:
    if not (HA_CONFIG_DIR / "node.json").exists() and not (HA_CONFIG_DIR / "cluster.json").exists():
        return None, None
    try:
        return ha_panel.read_config_files(HA_CONFIG_DIR), None
    except (ha_panel.ConfigError, OSError, ValueError) as exc:
        return None, f"Vorhandene HA-Konfigurationsdateien sind ungültig: {exc}"


def _ha_files_snapshot() -> dict[str, bytes | None]:
    """Merkt sich die HA-Dateien, damit sie bei einem Fehler exakt zurückrollen."""
    snapshot: dict[str, bytes | None] = {}
    for name in ("node.json", "cluster.json"):
        try:
            snapshot[name] = (HA_CONFIG_DIR / name).read_bytes()
        except FileNotFoundError:
            snapshot[name] = None
    return snapshot


def _ha_files_restore(snapshot: dict[str, bytes | None]) -> bool:
    restored = True
    for name, data in snapshot.items():
        path = HA_CONFIG_DIR / name
        try:
            if data is None:
                path.unlink(missing_ok=True)
            else:
                atomic_write_bytes(path, data, mode=ha_panel.CONFIG_FILE_MODE)
        except OSError:
            log.exception("HA-Datei %s konnte nicht zurückgerollt werden", path)
            restored = False
    return restored


def _ha_default_values() -> dict[str, str]:
    lan_cidr = ""
    if LAN_CIDR.strip():
        try:
            lan_cidr = str(ipaddress.IPv4Network(LAN_CIDR.strip(), strict=False))
        except ValueError:
            lan_cidr = ""
    return ha_panel.default_form_values(
        lan_interface=LAN_DEV, tunnel_interface=DEV,
        tunnel_file=str(TUNNEL_CONF), lan_cidr=lan_cidr,
    )


def _ha_config_defaults() -> tuple[dict[str, str], str | None]:
    pair, file_error = _ha_file_pair()
    if pair is not None:
        node, cluster = pair
        notice = ("Vorhandene Agent-Dateien gefunden. Die Felder der Gegen-Node sind mit den "
                  "lokalen Werten vorbelegt – bitte prüfen. Beim Speichern übernimmt das Panel "
                  "die Verwaltung der Dateien.")
        return ha_panel.form_values_from_files(node, cluster), notice
    return _ha_default_values(), file_error


def _ha_values_from_form(form) -> dict[str, str]:
    return {key: value for key, value in form.items() if isinstance(value, str)}


def ha_sync_devices(ips: list[str], *, names: Mapping[str, str] | None = None) -> None:
    """Übernimmt Geräteliste und eigene Namen in den Cluster (eine Revision)."""
    raw = get_setting("ha_settings", "")
    if not raw:
        return
    try:
        settings = ha_panel.HaPanelSettings.from_json(raw)
    except ValidationError as exc:
        raise PanelError(f"HA-Einstellungen sind unlesbar: {exc}") from exc
    ip_list = list(ips)
    if names is None:
        names = read_names()
    ip_set = set(ip_list)
    name_map = {
        ip: name for ip, name in names.items()
        if ip in ip_set and isinstance(name, str) and name
    }
    if (list(settings.cluster.devices) == ip_list
            and dict(settings.cluster.device_names) == name_map):
        return
    try:
        raw_cluster = settings.cluster.to_dict()
        raw_cluster["devices"] = ip_list
        raw_cluster["revision"] = settings.cluster.revision + 1
        if name_map:
            raw_cluster["device_names"] = name_map
        else:
            raw_cluster.pop("device_names", None)
        cluster = ClusterConfig.from_dict(raw_cluster)
        updated = ha_panel.HaPanelSettings(
            local=settings.local, peer=settings.peer, cluster=cluster,
            vip_pool=settings.vip_pool,
        )
    except ValidationError as exc:
        raise PanelError(f"HA-Konfiguration: {exc}") from exc
    _ha_store_settings(updated, rollback=settings)
    log.info("HA-Konfiguration: Geräteliste/Namen übernommen, Revision %d", cluster.revision)
    _ha_push_sync(updated)


def _ha_store_settings(
    updated: ha_panel.HaPanelSettings, *, rollback: ha_panel.HaPanelSettings | None = None
) -> None:
    """Schreibt Konfigdateien und Panel-DB; bei DB-Fehler werden die Dateien zurückgerollt."""
    ha_panel.write_config_files(HA_CONFIG_DIR, updated)
    try:
        set_setting("ha_settings", updated.to_json())
    except sqlite3.Error as exc:
        if rollback is not None:
            try:
                ha_panel.write_config_files(HA_CONFIG_DIR, rollback)
            except OSError:
                log.exception("HA-Konfiguration konnte nach Datenbankfehler nicht zurückgeschrieben werden")
        raise PanelError(f"HA-Einstellungen konnten nicht gespeichert werden: {exc}") from exc


def _sync_secret() -> str:
    """Gemeinsames Geheimnis beider Panels für den Sync-HMAC (fail-closed)."""
    return (os.environ.get("PANEL_SYNC_SECRET", "").strip()
            or os.environ.get("PANEL_SECRET", "").strip())


def _sync_hmac(cluster_raw: dict, ts: int, secret: str) -> str:
    canonical = json.dumps(
        {"cluster": cluster_raw, "ts": ts},
        separators=(",", ":"), sort_keys=True, ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def _sync_rate_ok(remote: str) -> bool:
    now = time.time()
    with _SYNC_RATE_LOCK:
        stamps = [t for t in _SYNC_RATE.get(remote, ()) if now - t < SYNC_RATE_WINDOW]
        if len(stamps) >= SYNC_RATE_MAX:
            _SYNC_RATE[remote] = stamps
            return False
        stamps.append(now)
        _SYNC_RATE[remote] = stamps
        return True


def _sync_devices_key(devices: Sequence[str]) -> str:
    return ",".join(sorted(devices))


def _sync_names_key(names) -> str:
    """Deterministischer Schlüssel für den Tie-Break beim Abgleich."""
    pairs = list(names.items()) if isinstance(names, Mapping) else list(names)
    items = sorted((str(ip), str(name)) for ip, name in pairs)
    if not items:
        return ""
    return json.dumps(items, separators=(",", ":"), ensure_ascii=False)


def _ha_push_sync(settings: ha_panel.HaPanelSettings) -> None:
    """Teilt der Gegen-Node die Cluster-Konfiguration mit (best effort, wirft nie).

    Der Payload ist mit einem HMAC über das gemeinsame ``PANEL_SYNC_SECRET``
    (Fallback ``PANEL_SECRET``) signiert; ohne konfiguriertes Secret wird
    nicht gesendet. Beide Panels müssen denselben ``PANEL_PORT`` verwenden,
    damit die Peer-URL stimmt.
    """
    peer_ip = settings.peer.physical_ip
    secret = _sync_secret()
    if not peer_ip or not secret:
        return
    ts = int(time.time())
    cluster_raw = settings.cluster.to_dict()
    payload = json.dumps(
        {"cluster": cluster_raw, "ts": ts, "mac": _sync_hmac(cluster_raw, ts, secret)},
        separators=(",", ":"),
    ).encode("utf-8")
    url = f"http://{peer_ip}:{PORT}/ha/sync"
    try:
        request_obj = urllib.request.Request(
            url, data=payload, headers={"Content-Type": "application/json"}, method="POST"
        )
        with urllib.request.urlopen(request_obj, timeout=3.0) as response:
            if response.status != 200:
                log.warning("HA-Sync zur Gegen-Node %s fehlgeschlagen (HTTP %s)",
                            url, response.status)
    except OSError as exc:
        log.info("HA-Sync zur Gegen-Node %s nicht möglich (offline?): %s", url, exc)


def _ha_adopt_cluster(cluster: ClusterConfig, revision: int) -> None:
    """Übernimmt eine bereits validierte Cluster-Konfiguration mit fester Revision."""
    raw = get_setting("ha_settings", "")
    if not raw:
        raise PanelError("HA ist auf dieser Node nicht konfiguriert.")
    try:
        settings = ha_panel.HaPanelSettings.from_json(raw)
    except ValidationError as exc:
        raise PanelError(f"HA-Einstellungen sind unlesbar: {exc}") from exc
    target = (
        cluster if cluster.revision == revision
        else cluster.with_devices(list(cluster.devices), revision)
    )
    updated = ha_panel.HaPanelSettings(
        local=settings.local, peer=settings.peer, cluster=target,
        vip_pool=settings.vip_pool,
    )
    _ha_store_settings(updated, rollback=settings)
    log.info("HA-Sync: Cluster-Konfiguration übernommen, Revision %d", target.revision)
    _ha_push_sync(updated)


@app.post("/ha/sync")
def ha_sync_receive():
    """Empfängt die Cluster-Konfiguration der Gegen-Node (HMAC statt Login).

    Authentifiziert über das gemeinsame Secret, ein Zeitfenster und eine
    Anfrage-Drossel; die Absender-IP ist keine Identität mehr (sie bricht
    hinter Docker-Port-Mappings ohnehin). Übernommen wird nur, wenn
    (Revision, Geräteliste) des Absenders strikt größer ist als der eigene
    Stand – das verhindert Ping-Pong bei gleichzeitigen Änderungen.
    """
    settings, _settings_error = _ha_stored_settings()
    if settings is None:
        return {"ok": False, "error": "HA ist auf dieser Node nicht konfiguriert."}, 404
    secret = _sync_secret()
    if not secret:
        log.warning("HA-Sync abgelehnt: PANEL_SYNC_SECRET/PANEL_SECRET ist nicht konfiguriert")
        return {"ok": False, "error": "forbidden"}, 403
    remote = request.remote_addr or "-"
    if not _sync_rate_ok(remote):
        log.warning("HA-Sync: zu viele Anfragen von %s", remote)
        return {"ok": False, "error": "too_many_requests"}, 429
    if not request.is_json:
        return {"ok": False, "error": "bad_request"}, 400
    try:
        data = json.loads(request.get_data(as_text=True) or "",
                          object_pairs_hook=ha_common.strict_object)
    except ValueError:
        return {"ok": False, "error": "bad_request"}, 400
    if not isinstance(data, dict):
        return {"ok": False, "error": "bad_request"}, 400
    mac_raw, ts_raw, cluster_raw = data.get("mac"), data.get("ts"), data.get("cluster")
    if (not isinstance(mac_raw, str) or isinstance(ts_raw, bool)
            or not isinstance(ts_raw, (int, float)) or not isinstance(cluster_raw, dict)):
        return {"ok": False, "error": "bad_request"}, 400
    ts = int(ts_raw)
    if abs(time.time() - ts) > SYNC_TS_WINDOW:
        return {"ok": False, "error": "forbidden"}, 403
    if not hmac.compare_digest(_sync_hmac(cluster_raw, ts, secret), mac_raw):
        log.warning("HA-Sync: ungültige Signatur von %s", remote)
        return {"ok": False, "error": "forbidden"}, 403
    try:
        cluster = ClusterConfig.from_dict(cluster_raw)
    except ValidationError as exc:
        return {"ok": False, "error": f"Ungültige Cluster-Daten: {exc}"}, 400
    if cluster.cluster_id != settings.cluster.cluster_id:
        return {"ok": False, "error": "forbidden"}, 403
    try:
        ha_panel.validate_pair(settings.local, settings.peer, cluster)
    except ValidationError as exc:
        return {"ok": False, "error": f"Ungültige Cluster-Daten: {exc}"}, 400
    try:
        validated = [parse_client_ip(item) for item in cluster.devices]
    except ValueError as exc:
        return {"ok": False, "error": f"Ungültiges Gerät: {exc}"}, 400
    if len(set(validated)) != len(validated):
        return {"ok": False, "error": "Ungültiges Gerät: doppelte Adressen."}, 400
    if list(validated) != list(cluster.devices):
        cluster = ClusterConfig.from_dict({**cluster.to_dict(), "devices": validated})
    with STATE_LOCK:
        current, _ = _ha_stored_settings()
        if current is None:
            return {"ok": False, "error": "HA ist auf dieser Node nicht konfiguriert."}, 404
        incoming = (cluster.revision, _sync_devices_key(cluster.devices),
                    _sync_names_key(cluster.device_names))
        local = (current.cluster.revision, _sync_devices_key(current.cluster.devices),
                 _sync_names_key(current.cluster.device_names))
        if incoming <= local:
            return {"ok": True, "adopted": False, "revision": current.cluster.revision}
        target_revision = (
            cluster.revision if cluster.revision > current.cluster.revision
            else current.cluster.revision + 1
        )
        old_ips = read_list()
        old_names = _all_device_names()
        new_ips = list(cluster.devices)
        devices_changed = new_ips != old_ips
        try:
            if devices_changed:
                sample_counters()
                _write_clients_db(old_ips, new_ips)
                _write_legacy(new_ips)
                apply_rules(new_ips)
            _replace_device_names(dict(cluster.device_names))
            _ha_adopt_cluster(cluster, target_revision)
        except (ValueError, PanelError, OSError, sqlite3.Error):
            with db() as conn:
                conn.execute("DELETE FROM clients")
                conn.executemany("INSERT INTO clients(ip,created_at) VALUES(?,?)",
                                 [(ip, _now_iso()) for ip in old_ips])
                _restore_names_conn(conn, old_names)
            if devices_changed:
                try:
                    _write_legacy(old_ips)
                    apply_rules(old_ips)
                except Exception:
                    log.exception("HA-Sync: Rollback der Geräteregeln fehlgeschlagen")
            log.exception("HA-Sync: Übernahme der Cluster-Konfiguration fehlgeschlagen")
            return {"ok": False, "error": "Übernahme der HA-Konfiguration fehlgeschlagen."}, 400
        updated, _ = _ha_stored_settings()
        return {"ok": True, "adopted": True,
                "revision": updated.cluster.revision if updated else target_revision}


def _ha_action_form(endpoint: str, label: str, *, field: tuple[str, str] | None = None,
                    disabled: bool = False, secondary: bool = False) -> str:
    hidden = f"<input type=hidden name=csrf_token value='{_esc(csrf_token())}'>"
    if field is not None:
        hidden += f"<input type=hidden name='{_esc(field[0])}' value='{_esc(field[1])}'>"
    attributes = " class=secondary" if secondary else ""
    if disabled:
        attributes += " disabled"
    return (
        f"<form method=post action='{url_for(endpoint)}' style='display:inline'>{hidden}"
        f"<button type=submit{attributes}>{_esc(label)}</button></form>"
    )


def _ha_input(name: str, label: str, value: str, *, kind: str = "text",
              placeholder: str = "", hint: str = "", attrs: str = "") -> str:
    placeholder_attr = f" placeholder='{_esc(placeholder)}'" if placeholder else ""
    hint_html = f"<p class=small>{_esc(hint)}</p>" if hint else ""
    return (
        f"<label for='ha-{name}'>{_esc(label)}</label>"
        f"<input id='ha-{name}' name='{name}' type='{kind}' value='{_esc(value)}'"
        f"{placeholder_attr} {attrs}>{hint_html}"
    )


def _ha_config_card(status: dict | None, error: str | None,
                    settings: ha_panel.HaPanelSettings | None) -> str:
    out: list[str] = ["<div class=card><h2>Konfiguration</h2>"]
    if settings is None:
        out.append("<p>Im Panel ist noch keine HA-Konfiguration gespeichert.</p>")
    else:
        own = settings.cluster
        out.append(
            f"<p>Cluster <code>{_esc(own.cluster_id)}</code> · Revision <b>{own.revision}</b> · "
            f"VIP <code>{_esc(own.vip)}</code> · VRID {own.vrid} · auto_return: "
            f"{'ja' if own.auto_return else 'nein'}</p>"
        )
        out.append(
            f"<p>Diese Node: <code>{_esc(settings.local.node_id)}</code> · "
            f"{_esc(settings.local.physical_ip)} · Priorität {settings.local.base_priority}<br>"
            f"Gegen-Node: <code>{_esc(settings.peer.node_id)}</code> · "
            f"{_esc(settings.peer.physical_ip)} · Priorität {settings.peer.base_priority}</p>"
        )
        out.append(
            f"<p>Geräte ({len(own.devices)}): {_esc(', '.join(own.devices) or 'keine')} · "
            f"Probe-Ziele: {_esc(', '.join(target.url for target in own.probe_targets))}</p>"
        )
        if error is None and isinstance(status, dict):
            cluster = _ha_mapping(status.get("cluster"))
            agent_revision = cluster.get("revision")
            if (agent_revision == own.revision
                    and status.get("config_hash") == own.config_hash()):
                out.append(
                    f"<p style='color:#16794a'>Panel und Agent sind synchron (Revision "
                    f"{own.revision}, Hash <code>{_esc(own.config_hash()[:16])}…</code>).</p>"
                )
            else:
                out.append(
                    f"<p style='color:#b42318'>Panel (Revision {own.revision}) und Agent "
                    f"(Revision {_esc(agent_revision)}) sind nicht synchron. Der Agent liest "
                    "die Dateien im nächsten Tick neu; sonst „Konfiguration neu laden“.</p>"
                )
    out.append("</div>")
    return "".join(out)


def _ha_status_body(status: dict | None, error: str | None, stamp: float | None,
                    settings: ha_panel.HaPanelSettings | None,
                    settings_error: str | None) -> str:
    out: list[str] = [
        "<h1>Hochverfügbarkeit (HA)</h1>",
        f"<p><a class=btn href='{url_for('ha_config')}'>HA-Konfiguration bearbeiten</a></p>",
    ]
    if settings_error:
        out.append(f"<div class='flash error'>{_esc(settings_error)}</div>")
    if error:
        suffix = (f" Angezeigt wird der zuletzt bekannte Stand vom {_ha_time(stamp)}."
                  if stamp is not None else "")
        out.append(f"<div class='flash error'>{_esc(error)}{_esc(suffix)}</div>")
    if not isinstance(status, dict):
        out.append("<div class=card><h2>Status</h2><p>Keine Statusdaten verfügbar. Läuft der "
                   "Host-Agent und ist der Socket eingebunden?</p></div>")
        out.append(_ha_config_card(None, error, settings))
        return "".join(out)

    cluster = _ha_mapping(status.get("cluster"))
    health = _ha_mapping(status.get("health"))
    priority = _ha_mapping(status.get("priority"))
    errors = _ha_mapping(status.get("errors"))

    out.append("<div class=card><h2>Status</h2><table>")
    out.append(
        f"<tr><th>Betrieb</th><td><b>{_esc(status.get('operating', '?'))}</b> – aktiviert: "
        f"{_ha_ja(status.get('enabled'))}, Wartung: {_ha_ja(status.get('maintenance'))}</td></tr>"
    )
    out.append(
        f"<tr><th>Rolle</th><td>angezeigt: <b>{_esc(status.get('display_role', '?'))}</b>, "
        f"beobachtet: <b>{_esc(status.get('observed_role', '?'))}</b> "
        f"(seit {_ha_time(status.get('role_since'))})</td></tr>"
    )
    out.append(
        f"<tr><th>Gesundheit</th><td><b>{_esc(health.get('state', '?'))}</b> – Erfolge: "
        f"{_esc(health.get('consecutive_success', '?'))}, Fehlschläge: "
        f"{_esc(health.get('consecutive_failure', '?'))}, zuletzt geprüft: "
        f"{_ha_time(health.get('last_checked_at'))}</td></tr>"
    )
    hold_text = "aktiv" if priority.get("hold_active") is True else "inaktiv"
    out.append(
        f"<tr><th>Priorität</th><td>Basis {_esc(priority.get('base', '?'))} · Gesundheit "
        f"{_esc(priority.get('health_contribution', '?'))} · Haltebonus "
        f"{_esc(priority.get('hold_contribution', '?'))} ({hold_text}) · "
        f"<b>effektiv {_esc(priority.get('effective', '?'))}</b></td></tr>"
    )
    remaining = status.get("yield_remaining_seconds")
    remaining_seconds = 0.0
    if not isinstance(remaining, bool) and isinstance(remaining, (int, float)):
        remaining_seconds = float(remaining)
    if remaining_seconds > 0:
        yield_text = (f"Manueller Wechsel läuft noch {_ha_number(remaining_seconds)} s "
                      f"(bis {_ha_time(status.get('yield_until'))}).")
    else:
        yield_text = "keine Schonfrist aktiv"
    out.append(f"<tr><th>Schonfrist</th><td>{_esc(yield_text)}</td></tr>")

    last_probe = status.get("last_probe")
    if isinstance(last_probe, dict):
        checks = last_probe.get("checks")
        checks = checks if isinstance(checks, list) else []
        check_rows = ""
        for check in checks:
            if not isinstance(check, dict):
                continue
            ok = check.get("ok") is True
            if ok:
                detail = (f"HTTP {check.get('http_status')} · "
                          f"{_ha_number(check.get('latency_ms'))} ms")
                colour = "#16794a"
            else:
                detail = str(check.get("error") or "fehlgeschlagen")
                colour = "#b42318"
            check_rows += (
                f"<tr><td><code>{_esc(check.get('url', ''))}</code></td>"
                f"<td style='color:{colour}'>{_esc(detail)}</td></tr>"
            )
        ok_text = "ok" if last_probe.get("ok") is True else "fehlgeschlagen"
        probe_html = (
            f"<b>{_esc(ok_text)}</b> ({len(checks)} Ziele), beendet "
            f"{_ha_time(last_probe.get('finished_at'))}"
            + (f"<table>{check_rows}</table>" if check_rows else "")
        )
        out.append(f"<tr><th>Letzte Probe</th><td>{probe_html}</td></tr>")
    else:
        out.append("<tr><th>Letzte Probe</th><td>noch keine</td></tr>")

    for key, label in _HA_ERROR_LABELS:
        message = errors.get(key)
        if message:
            value = f"<span style='color:#b42318'>{_esc(message)}</span>"
        else:
            value = "<span class=muted>–</span>"
        out.append(f"<tr><th>Fehler {_esc(label)}</th><td>{value}</td></tr>")

    transitions = status.get("transitions")
    transitions = transitions if isinstance(transitions, list) else []
    rows = "".join(
        f"<tr><td>{_ha_time(item.get('at'))}</td><td>{_esc(item.get('previous', '?'))} → "
        f"{_esc(item.get('current', '?'))}</td></tr>"
        for item in transitions if isinstance(item, dict)
    )
    if rows:
        out.append(f"<tr><th>Rollenwechsel</th><td><table>{rows}</table></td></tr>")
    else:
        out.append("<tr><th>Rollenwechsel</th><td>noch keine beobachtet</td></tr>")
    out.append("</table></div>")

    enabled = status.get("enabled") is True
    maintenance = status.get("maintenance") is True
    switch_allowed = (
        enabled and not maintenance
        and status.get("observed_role") == "MASTER"
        and health.get("state") == "healthy"
        and remaining_seconds <= 0
    )
    forms = [
        _ha_action_form("ha_enable", "HA aktivieren"),
        _ha_action_form("ha_disable", "HA deaktivieren", secondary=True),
        _ha_action_form(
            "ha_maintenance",
            "Wartung beenden" if maintenance else "Wartung starten",
            field=("active", "off" if maintenance else "on"),
            disabled=not enabled,
            secondary=True,
        ),
        _ha_action_form("ha_switch", "Manuell wechseln", disabled=not switch_allowed),
        _ha_action_form("ha_reload", "Konfiguration neu laden", secondary=True),
        _ha_action_form("ha_probe_now", "Probe jetzt auslösen", secondary=True),
    ]
    out.append("<div class=card><h2>Aktionen</h2><div class=actions>" + "".join(forms) + "</div>")
    if not switch_allowed:
        out.append("<p class=small>Manueller Wechsel ist derzeit nicht verfügbar: nur auf der "
                   "gesunden Master-Node, ohne Wartung und ohne laufende Schonfrist. Maßgeblich "
                   "ist immer die Antwort des Agenten (<code>invalid_state</code>).</p>")
    out.append("<p class=small>Befehle gehen über den Unix-Socket an den Host-Agenten. "
               "Fehlermeldungen des Agenten werden hier angezeigt.</p></div>")

    out.append(_ha_config_card(status, error, settings))
    return "".join(out)


def _ha_config_body(values: dict[str, str], stored_revision: int | None,
                    notice: str | None, error: str | None) -> str:
    def v(key: str) -> str:
        value = values.get(key, "")
        return value if isinstance(value, str) else str(value)

    clients = read_list()
    devices_text = ", ".join(clients) if clients else "keine"
    revision_text = str(stored_revision) if stored_revision is not None else "noch nicht gespeichert"
    out: list[str] = ["<h1>HA-Konfiguration</h1>"]
    out.append(f"<p><a class='btn secondary' href='{url_for('ha_status')}'>Zurück zum HA-Status</a></p>")
    if error:
        out.append(f"<div class='flash error'>{_esc(error)}</div>")
    if notice:
        out.append(f"<div class='flash'>{_esc(notice)}</div>")
    out.append(
        f"<p class=small>Gespeicherte Revision: <b>{_esc(revision_text)}</b>. Die Revision "
        "erhöht sich automatisch bei jeder Änderung an Cluster-Feldern oder an der "
        "Geräteliste; „erwartete Revision“ schützt vor gleichzeitigem Bearbeiten in zwei Tabs.</p>"
    )
    out.append(f"<form method=post action='{url_for('ha_config_save')}'>")
    out.append(f"<input type=hidden name=csrf_token value='{_esc(csrf_token())}'>")
    out.append(f"<input type=hidden name=expected_revision value='{_esc(v('expected_revision'))}'>")

    out.append("<div class=card><h2>Diese Node</h2>")
    out.append(_ha_input(
        "local_node_id", "Node-ID dieser Node (32 Hex)", v("local_node_id"),
        placeholder="leer = neue ID erzeugen",
        hint="Eine neue Node-ID beginnt mit einem frischen Agent-Zustand.",
    ))
    out.append(_ha_input("local_physical_ip", "Physische IP dieser Node", v("local_physical_ip"),
                         placeholder="192.168.10.11"))
    out.append(_ha_input("local_lan_interface", "LAN-Interface", v("local_lan_interface"),
                         placeholder="enp1s0"))
    out.append(_ha_input("local_tunnel_interface", "Tunnel-Interface", v("local_tunnel_interface"),
                         placeholder="awglan"))
    out.append(_ha_input("local_tunnel_file",
                         "Tunnel-Konfigurationsdatei (absoluter Pfad auf dieser Node)",
                         v("local_tunnel_file"), placeholder="/config/awglan.conf"))
    out.append(_ha_input("local_base_priority", "Basispriorität (61–150)",
                         v("local_base_priority"), kind="number",
                         attrs="min='61' max='150' step='1' required"))
    out.append(_ha_input("local_lan_cidr", "LAN-CIDR", v("local_lan_cidr"),
                         placeholder="192.168.10.0/24"))
    out.append("</div>")

    out.append("<div class=card><h2>Gegen-Node</h2>")
    out.append("<p class=small>Node-lokale Angaben der anderen Node. Sie gehören in deren "
               "eigene <code>node.json</code> und werden hier für die Paarungsprüfung und das "
               "Peer-Paket verwendet.</p>")
    out.append(_ha_input("peer_node_id", "Node-ID der Gegen-Node (32 Hex)", v("peer_node_id"),
                         placeholder="leer = neue ID erzeugen"))
    out.append(_ha_input("peer_physical_ip", "Physische IP der Gegen-Node", v("peer_physical_ip"),
                         placeholder="192.168.10.12"))
    out.append(_ha_input("peer_lan_interface", "LAN-Interface der Gegen-Node",
                         v("peer_lan_interface"), placeholder="enp1s0"))
    out.append(_ha_input("peer_tunnel_interface", "Tunnel-Interface der Gegen-Node",
                         v("peer_tunnel_interface"), placeholder="awglan"))
    out.append(_ha_input("peer_tunnel_file", "Tunnel-Konfigurationsdatei der Gegen-Node",
                         v("peer_tunnel_file"), placeholder="/config/awglan.conf"))
    out.append(_ha_input("peer_base_priority", "Basispriorität der Gegen-Node (61–150)",
                         v("peer_base_priority"), kind="number",
                         attrs="min='61' max='150' step='1' required",
                         hint="Muss sich von der Basispriorität dieser Node unterscheiden."))
    out.append("<p class=small>Beide Nodes verwenden dasselbe LAN-CIDR.</p></div>")

    out.append("<div class=card><h2>Cluster</h2>")
    out.append(_ha_input("cluster_id", "Cluster-ID (32 Hex)", v("cluster_id"),
                         placeholder="leer = neue ID erzeugen",
                         hint="Leer erzeugt eine neue Cluster-ID; beide Nodes brauchen dieselbe."))
    pool_start = v("vip_pool_start")
    pool_end = v("vip_pool_end")
    suggestions: list[str] = []
    if pool_start and pool_end:
        try:
            pool = ha_panel.VipPool.from_dict({"start": pool_start, "end": pool_end})
            cidr = v("local_lan_cidr") or LAN_CIDR
            if cidr:
                suggestions = list(
                    pool.candidates(
                        cidr,
                        excluded=[v("local_physical_ip"), v("peer_physical_ip"), v("vip"), *clients],
                    )
                )
        except ValidationError:
            suggestions = []
    out.append(_ha_input(
        "vip", "Virtuelle IP (VIP)", v("vip"), placeholder="192.168.10.200",
        hint="Muss im LAN liegen; weder Node- noch Peer-IP noch Geräte-IP.",
        attrs="list='ha-vip-suggestions'" if suggestions else "",
    ))
    if suggestions:
        out.append("<datalist id='ha-vip-suggestions'>")
        for candidate in suggestions[:8]:
            out.append(f"<option value='{_esc(candidate)}'></option>")
        out.append("</datalist>")
    out.append(_ha_input("vip_pool_start", "VIP-Pool von (optional, für Vorschläge)",
                         pool_start, placeholder="192.168.10.201"))
    out.append(_ha_input("vip_pool_end", "VIP-Pool bis (optional, für Vorschläge)",
                         pool_end, placeholder="192.168.10.210",
                         hint="Begrenzt den Bereich der VIP-Vorschläge; leer = keine Vorschläge."))
    out.append(_ha_input("vrid", "VRID (1–255)", v("vrid"), kind="number",
                         attrs="min='1' max='255' step='1' required"))
    out.append(
        "<label for='ha-probe_targets'>Probe-Ziele (eine URL pro Zeile)</label>"
        f"<textarea id='ha-probe_targets' name='probe_targets' rows='4' spellcheck=false>"
        f"{_esc(v('probe_targets'))}</textarea>"
        "<p class=small>Optional erwarteter Textinhalt nach <code>|</code>: "
        "<code>https://beispiel.test/health | ok</code>. Eine Probe-Runde ist nur ok, wenn "
        "alle Ziele ok sind (1–8 Ziele).</p>"
    )
    out.append(_ha_input("probe_interval", "Probe-Intervall in Sekunden (0,25–60)",
                         v("probe_interval"), kind="number",
                         attrs="min='0.25' max='60' step='0.05'"))
    out.append(_ha_input("probe_timeout", "Probe-Timeout in Sekunden (0,1–30)",
                         v("probe_timeout"), kind="number",
                         attrs="min='0.1' max='30' step='0.05'"))
    out.append(_ha_input("probe_fall", "Probe-Fall: Fehlschläge bis unhealthy (1–20)",
                         v("probe_fall"), kind="number", attrs="min='1' max='20' step='1'"))
    out.append(_ha_input("probe_rise", "Probe-Rise: Erfolge bis healthy (1–20)",
                         v("probe_rise"), kind="number", attrs="min='1' max='20' step='1'"))
    out.append(_ha_input("advert_int", "VRRP-Werbeintervall in Sekunden (0,2–10)",
                         v("advert_int"), kind="number",
                         attrs="min='0.2' max='10' step='0.05'"))
    out.append(_ha_input("switch_hold_seconds", "Schonfrist nach manuellem Wechsel (5–300 s)",
                         v("switch_hold_seconds"), kind="number",
                         attrs="min='5' max='300' step='1'"))
    checked = " checked" if v("auto_return").strip().lower() in {"1", "on", "true", "yes"} else ""
    out.append("<label for='ha-auto_return'>Automatische Rückkehr (auto_return)</label>"
               f"<input id='ha-auto_return' type='checkbox' name='auto_return' value='1'{checked}>")
    out.append("<p class=small>Ohne automatische Rückkehr bleibt ein gesunder Master mit "
               "Haltebonus, bis er manuell oder durch Krankheit abgelöst wird.</p>")
    out.append(
        f"<p><b>Geräte aus der Panel-Geräteliste ({len(clients)}):</b> {_esc(devices_text)}</p>"
        "<p class=small><code>cluster.devices</code> wird automatisch aus der Geräteliste "
        "abgeleitet. Wird ein Gerät hinzugefügt oder entfernt, schreibt das Panel "
        "<code>cluster.json</code> mit erhöhter Revision neu. Node- und Peer-IP dürfen "
        "nicht als Gerät eingetragen sein.</p>"
    )
    out.append("</div>")
    out.append("<p><button type=submit>Konfiguration prüfen und speichern</button></p></form>")

    out.append("<div class=card><h2>Peer-Paket für die Gegen-Node</h2>")
    out.append("<p class=small>Die Gegen-Node braucht ihre eigene <code>node.json</code> und "
               "dieselbe <code>cluster.json</code>. Das Paket enthält die Gegen-Node als lokale "
               "Node, diese Node als Peer und die Cluster-Konfiguration. Auf der Gegen-Node "
               "unter „HA-Konfiguration“ importieren; dort werden die Dateien atomar geschrieben. "
               "Die Geräteliste der Gegen-Node muss zur Cluster-Geräteliste passen.</p>")
    if stored_revision is not None:
        out.append(f"<p><a class=btn href='{url_for('ha_peer_bundle')}'>Peer-Paket herunterladen</a></p>")
    else:
        out.append("<p class=muted>Zuerst die Konfiguration speichern, dann steht das Peer-Paket bereit.</p>")
    out.append(
        f"<form method=post action='{url_for('ha_import')}' enctype='multipart/form-data'>"
        f"<input type=hidden name=csrf_token value='{_esc(csrf_token())}'>"
        "<label for='ha-bundle'>Peer-Paket einfügen</label>"
        "<textarea id='ha-bundle' name='bundle' rows='4' spellcheck=false></textarea>"
        "<label for='ha-bundle_file'>… oder JSON-Datei auswählen</label>"
        "<input id='ha-bundle_file' type='file' name='bundle_file' accept='.json,application/json'>"
        "<p><button type=submit class=secondary>Peer-Paket übernehmen</button></p></form></div>"
    )
    return "".join(out)


def _ha_config_response(values: dict[str, str], stored_revision: int | None, *,
                        notice: str | None = None, error: str | None = None,
                        status_code: int = 200):
    body = _ha_config_body(values, stored_revision, notice, error)
    return render_template_string(page("HA-Konfiguration", body)), status_code


@app.get("/ha")
def ha_status():
    status, error, stamp = _ha_fetch_status()
    settings, settings_error = _ha_stored_settings()
    body = _ha_status_body(status, error, stamp, settings, settings_error)
    return render_template_string(page("Hochverfügbarkeit", body))


@app.get("/ha/config")
def ha_config():
    settings, settings_error = _ha_stored_settings()
    notice: str | None = None
    if settings is not None:
        values = ha_panel.form_values(settings)
        cached, _stamp = _ha_last_known_status()
        if cached is not None:
            cached_cluster = _ha_mapping(cached.get("cluster"))
            if cached_cluster.get("revision") != settings.cluster.revision:
                notice = (f"Der zuletzt bekannte Agent-Status meldet Revision "
                          f"{cached_cluster.get('revision')}; im Panel ist Revision "
                          f"{settings.cluster.revision} gespeichert. Der Agent liest die Dateien "
                          "im nächsten Tick neu; sonst „Konfiguration neu laden“.")
        clients = read_list()
        if list(settings.cluster.devices) != clients:
            extra = (f"Die Geräteliste des Panels ({len(clients)} Einträge) weicht von "
                     f"cluster.devices ({len(settings.cluster.devices)} Einträge) ab. Beim "
                     "Speichern wird die aktuelle Geräteliste übernommen; die Revision steigt dann.")
            notice = f"{notice} {extra}" if notice else extra
    else:
        values, notice = _ha_config_defaults()
    return _ha_config_response(
        values, settings.cluster.revision if settings is not None else None,
        notice=notice, error=settings_error,
    )


@app.post("/ha/config")
def ha_config_save():
    with STATE_LOCK:
        settings, settings_error = _ha_stored_settings()
        previous = settings.cluster if settings is not None else None
        if previous is None:
            pair, _file_error = _ha_file_pair()
            if pair is not None:
                previous = pair[1]
        submitted = _ha_values_from_form(request.form)
        expected_raw = (submitted.get("expected_revision") or "").strip()
        current_revision = previous.revision if previous is not None else 0
        if expected_raw:
            try:
                expected = int(expected_raw)
            except ValueError:
                expected = -1
            if expected != current_revision:
                message = (f"Die HA-Konfiguration wurde zwischenzeitlich geändert (erwartete "
                           f"Revision {expected_raw}, aktuell {current_revision}). Bitte die "
                           "Seite neu laden und erneut speichern.")
                return _ha_config_response(submitted, current_revision if previous else None,
                                           error=message, status_code=409)
        try:
            names = read_names()
            if settings is None and previous is not None:
                merged_names = dict(previous.device_names)
                merged_names.update(names)
                names = merged_names
            new_settings = ha_panel.form_to_settings(
                submitted, devices=read_list(), previous_cluster=previous,
                device_names=names,
            )
        except ValidationError as exc:
            return _ha_config_response(
                submitted, previous.revision if previous is not None else None,
                error=f"Konfiguration nicht gespeichert: {exc}", status_code=400,
            )
        try:
            snapshot = _ha_files_snapshot()
        except OSError as exc:
            log.exception("HA-Konfigurationsdateien konnten nicht gelesen werden")
            return _ha_config_response(
                submitted, previous.revision if previous is not None else None,
                error=f"Konfigurationsdateien konnten nicht gelesen werden: {exc}",
                status_code=500,
            )
        try:
            changed = ha_panel.write_config_files(HA_CONFIG_DIR, new_settings)
        except OSError as exc:
            _ha_files_restore(snapshot)
            log.exception("HA-Konfigurationsdateien konnten nicht geschrieben werden")
            return _ha_config_response(
                submitted, previous.revision if previous is not None else None,
                error=f"Konfigurationsdateien konnten nicht geschrieben werden: {exc}",
                status_code=500,
            )
        try:
            set_setting("ha_settings", new_settings.to_json())
        except sqlite3.Error as exc:
            log.exception("HA-Einstellungen konnten nicht gespeichert werden")
            if not _ha_files_restore(snapshot):
                log.error("HA-Dateien konnten nach Datenbankfehler nicht vollständig zurückgeschrieben werden")
            return _ha_config_response(
                submitted, previous.revision if previous is not None else None,
                error=f"HA-Einstellungen konnten nicht in der Datenbank gespeichert werden: {exc}",
                status_code=500,
            )
        if changed:
            _ha_push_sync(new_settings)
    if changed:
        flash(f"HA-Konfiguration gespeichert (Revision {new_settings.cluster.revision}).")
    else:
        flash("Keine Änderungen – Revision bleibt unverändert.")
    return redirect(url_for("ha_config"))


def _ha_run_action(command: str, args: dict | None, success: str):
    try:
        ha_ipc.call(HA_SOCKET, command, args or {}, timeout=HA_IPC_TIMEOUT)
    except ha_ipc.IpcClientError as exc:
        flash(_ha_ipc_message(exc), "error")
    except Exception as exc:
        log.exception("HA-Befehl %s fehlgeschlagen", command)
        flash(f"HA-Befehl fehlgeschlagen: {type(exc).__name__}: {exc}", "error")
    else:
        flash(success)
    return redirect(url_for("ha_status"))


@app.post("/ha/enable")
def ha_enable():
    return _ha_run_action("enable", None, "HA aktiviert.")


@app.post("/ha/disable")
def ha_disable():
    return _ha_run_action("disable", None, "HA deaktiviert.")


@app.post("/ha/maintenance")
def ha_maintenance():
    raw = (request.form.get("active") or "").strip().lower()
    if raw not in ("on", "off", "true", "false", "1", "0"):
        flash("Ungültiger Wartungswert.", "error")
        return redirect(url_for("ha_status"))
    active = raw in ("on", "true", "1")
    return _ha_run_action(
        "maintenance", {"active": active},
        "Wartung aktiviert." if active else "Wartung beendet.",
    )


@app.post("/ha/switch")
def ha_switch():
    return _ha_run_action("switch", None, "Manueller Wechsel ausgelöst.")


@app.post("/ha/reload")
def ha_reload():
    return _ha_run_action("reload", None, "Konfiguration neu geladen.")


@app.post("/ha/probe-now")
def ha_probe_now():
    return _ha_run_action("probe_now", None, "Probe ausgelöst.")


@app.get("/ha/peer-bundle")
def ha_peer_bundle():
    settings, settings_error = _ha_stored_settings()
    if settings is None:
        flash(settings_error or "Noch keine HA-Konfiguration gespeichert – Peer-Paket nicht verfügbar.",
              "error")
        return redirect(url_for("ha_config"))
    return Response(
        ha_panel.peer_bundle_json(settings), mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=\"awg-ha-peer-bundle.json\""},
    )


@app.post("/ha/import")
def ha_import():
    upload = request.files.get("bundle_file")
    text = ""
    upload_error: str | None = None
    if upload and upload.filename:
        try:
            text = upload.read().decode("utf-8")
        except UnicodeDecodeError:
            upload_error = "Die Peer-Paket-Datei ist kein gültiges UTF-8."
    if not text.strip():
        text = request.form.get("bundle", "")

    def render_error(message: str):
        current, _current_error = _ha_stored_settings()
        if current is not None:
            values = ha_panel.form_values(current)
            revision = current.cluster.revision
        else:
            values, _notice = _ha_config_defaults()
            revision = None
        return _ha_config_response(values, revision, error=message, status_code=400)

    if upload_error:
        return render_error(upload_error)
    if not text.strip():
        return render_error("Bitte ein Peer-Paket einfügen oder eine JSON-Datei auswählen.")
    with STATE_LOCK:
        try:
            imported = ha_panel.parse_peer_bundle(text)
        except ValidationError as exc:
            return render_error(f"Peer-Paket nicht übernommen: {exc}")
        try:
            snapshot = _ha_files_snapshot()
        except OSError as exc:
            log.exception("HA-Konfigurationsdateien konnten nicht gelesen werden")
            return render_error(f"Peer-Paket konnte nicht gespeichert werden: {exc}")
        old_names = _all_device_names()
        try:
            _replace_device_names(dict(imported.cluster.device_names))
            ha_panel.write_config_files(HA_CONFIG_DIR, imported)
            set_setting("ha_settings", imported.to_json())
        except (OSError, sqlite3.Error) as exc:
            with db() as conn:
                _restore_names_conn(conn, old_names)
            if not _ha_files_restore(snapshot):
                log.error("HA-Dateien konnten nach Fehler nicht vollständig zurückgeschrieben werden")
            log.exception("Peer-Paket konnte nicht gespeichert werden")
            return render_error(f"Peer-Paket konnte nicht gespeichert werden: {exc}")
        _ha_push_sync(imported)
    flash(f"Peer-Paket übernommen (Revision {imported.cluster.revision}).")
    if list(imported.cluster.devices) != read_list():
        flash("Achtung: Die Geräteliste dieses Panels weicht von cluster.devices ab. Beim "
              "nächsten Speichern oder Gerätewechsel wird die aktuelle Liste übernommen und "
              "die Revision erhöht.")
    return redirect(url_for("ha_config"))


def sampler_loop() -> None:
    global _last_reconnect_attempt
    while not STOP_EVENT.wait(SAMPLE_INTERVAL):
        try:
            with STATE_LOCK:
                sample_counters()
                if TUNNEL_CONF.exists() and not _interface_exists():
                    # Tunnel verloren (z. B. Router-Neustart): mit Abstand
                    # neu aufbauen. Unter dem Lock, weil awg-quick/ip sonst
                    # mit Geräte-Änderungen kollidieren könnten; der Versuch
                    # läuft höchstens alle TUNNEL_RECONNECT_INTERVAL s.
                    now = time.monotonic()
                    if now - _last_reconnect_attempt >= TUNNEL_RECONNECT_INTERVAL:
                        _last_reconnect_attempt = now
                        try:
                            log.warning("Tunnel %s fehlt – versuche Neuaufbau", DEV)
                            tunnel_up()
                            apply_rules()
                        except (OSError, PanelError) as exc:
                            log.warning("Tunnel neu verbinden fehlgeschlagen: %s", exc)
                    continue
                if _interface_exists():
                    ensure_forward()
                    ensure_nat()
                    ips = read_list()
                    if not rules_healthy(ips):
                        log.warning("Regelprüfung: Regeln fehlen oder sind unvollständig – werden neu angewendet")
                        apply_rules(ips)
        except Exception:
            log.exception("Hintergrundprüfung (Zähler/Regeln) fehlgeschlagen")


def main() -> int:
    logging.basicConfig(level=getattr(logging, os.environ.get("LOG_LEVEL", "INFO").upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        validate_config()
        init_db()
        with STATE_LOCK:
            load_tunnel_on_start()
        from waitress import serve
    except (ImportError, OSError, sqlite3.Error, PanelError, ValueError) as exc:
        log.error("Start abgebrochen: %s", exc)
        return 1
    threading.Thread(target=sampler_loop, daemon=True, name="traffic-sampler").start()
    log.info("AWG LAN Panel hört auf http://%s:%d (Tunnel %s, LAN %s)", BIND, PORT, DEV, LAN_DEV)
    serve(app, host=BIND, port=PORT, threads=THREADS, ident="awg-lan-panel")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
