#!/usr/bin/env python3
"""AWG LAN Panel: LAN-Geräte durch einen AmneziaWG-Client-Tunnel leiten."""

from __future__ import annotations

import base64
import binascii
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
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import (Flask, Response, flash, get_flashed_messages, redirect,
                   render_template_string, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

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
FORWARD_FILE = Path("/proc/sys/net/ipv4/ip_forward")
TUNNEL_CONF = Path(os.environ.get("PANEL_TUNNEL_CONF", str(DATA_DIR / f"{DEV}.conf")))
PORT = 8080
ACCT_CHAIN = "AWG_LAN_ACCT"
WEAK_PASSWORDS = {"changeme", "change-me", "change_me", "password"}
IFNAME_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,15}$")
KNOWN_NEIGH_STATES = {"INCOMPLETE", "REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT", "NOARP", "FAILED"}
DROP_IFACE_KEYS = {"preup", "postup", "predown", "postdown", "saveconfig", "dns", "table"}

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
        if not _get_setting_conn(conn, "legacy_import_done", ""):
            for ip in _read_legacy_list():
                conn.execute("INSERT OR IGNORE INTO clients(ip,created_at) VALUES(?,?)", (ip, _now_iso()))
            conn.execute("INSERT OR REPLACE INTO settings VALUES('legacy_import_done','1')")


def _get_setting_conn(conn, key: str, default: str) -> str:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def get_setting(key: str, default: str = "") -> str:
    with db() as conn:
        return _get_setting_conn(conn, key, default)


def set_setting(key: str, value: str) -> None:
    with db() as conn:
        conn.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (key, value))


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


def local_today(day_offset: int = 0) -> str:
    tz_name = get_setting("timezone", "Europe/Berlin")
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

def sh(*args: str) -> subprocess.CompletedProcess[str]:
    if not shutil.which(args[0]):
        return subprocess.CompletedProcess(args, 127, "", f"{args[0]} not found")
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")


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
    """Lese die Kernelzähler häufiger und berechne Mbit/s je Gerät."""
    if shutil.which("iptables-save") is None:
        return
    now = time.monotonic()
    current = read_accounting()
    with SPEED_LOCK:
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
    with db() as conn:
        if new_ips != old_ips:
            conn.execute("DELETE FROM clients")
            conn.executemany("INSERT INTO clients(ip,created_at) VALUES(?,?)",
                             [(ip, _now_iso()) for ip in new_ips])
    try:
        _write_legacy(new_ips)
        apply_rules(new_ips)
    except Exception:
        with db() as conn:
            conn.execute("DELETE FROM clients")
            conn.executemany("INSERT INTO clients(ip,created_at) VALUES(?,?)",
                             [(ip, _now_iso()) for ip in old_ips])
        try:
            _write_legacy(old_ips)
            apply_rules(old_ips)
        except Exception:
            log.exception("Rollback fehlgeschlagen")
        raise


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
        if not re.fullmatch(r"(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9_.:-]+):\d{1,5}", endpoint):
            raise ValueError(f"Peer {idx}: Endpoint fehlt oder ist ungültig.")
        if not pd.get("allowedips"):
            raise ValueError(f"Peer {idx}: AllowedIPs fehlt.")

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
    for tool in ("awg", "awg-quick", "ip", "iptables"):
        _require_tool(tool)
    if not TUNNEL_CONF.exists():
        raise PanelError("Keine Tunnel-Konfiguration gespeichert. Bitte .conf vom awg-router einfügen.")
    tunnel_down()
    _check("awg-quick", "up", str(TUNNEL_CONF))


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

def hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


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


@app.before_request
def guard():
    if request.endpoint in ("healthz", "login"):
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
"""


def page(title: str, body: str, active: str = "", extra_head: str = "") -> str:
    token = csrf_token()
    nav = ""
    if current_user():
        nav = (
            f"<a href='{url_for('index')}'>Geräte</a>"
            f"<a href='{url_for('settings')}'>Einstellungen</a>"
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
    return Response("ok\n", mimetype="text/plain")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("index"))
    error = ""
    if request.method == "POST":
        if not _csrf_ok():
            return _error("Ungültiges oder fehlendes CSRF-Token. Seite neu laden.", 400)
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        with db() as conn:
            row = conn.execute("SELECT username,password_hash FROM users WHERE username=?", (username,)).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            session.clear()
            session["user"] = row["username"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            nxt = request.args.get("next", "")
            if not nxt.startswith("/") or nxt.startswith("//"):
                nxt = url_for("index")
            return redirect(nxt)
        error = "Benutzername oder Passwort ist falsch."
        time.sleep(0.3)
    token = csrf_token()
    return render_template_string(page("Anmelden", f"""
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


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


def _fmt_volume(stats: dict[str, int]) -> str:
    return (f"<span class=stat>↓ {human(stats['down'])}<br>↑ {human(stats['up'])}</span>")


def _period_from_form() -> str:
    value = request.form.get("period", "7d")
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
    hosts: dict[str, str] = {}

    def host_for(ip: str) -> str:
        if ip not in hosts:
            hosts[ip] = hostname(ip)
        return hosts[ip]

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
        hidden = (f"<input type=hidden name=csrf_token value='{_esc(token)}'>"
                  f"<input type=hidden name=ip value='{_esc(ip)}'>"
                  f"<input type=hidden name=period value='{_esc(period)}'>")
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
        rows += (
            f"<tr><td><b>{_esc(ip)}</b>{actions}</td><td>{_esc(host_for(ip))}</td>"
            f"<td style='color:{colour}'>{_esc(seen)}</td>"
            f"<td>{_fmt_volume(tr['today'])}</td><td class=period-cell>{_fmt_volume(tr[period_key])}</td>"
            f"{_speed_cell(ip, speeds)}</tr>"
        )
    if not rows:
        rows = "<tr><td colspan=6 class=muted>Noch keine Geräte eingetragen.</td></tr>"
    opts = "".join(
        f"<option value='{_esc(ip)}'>{_esc(ip)} {_esc(host_for(ip))}</option>"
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
<p class=small>↓ Download (aus dem Tunnel zum Gerät) · ↑ Upload (vom Gerät in den Tunnel). Datenmengen werden etwa minütlich aktualisiert, die Geschwindigkeit alle {SPEED_INTERVAL} Sekunden.</p></div>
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
        extra_head=f"<meta http-equiv=refresh content=60><script src='{url_for('speed_js')}' defer></script>",
    ))


SPEED_JS = r"""
(function () {
  "use strict";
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
  setInterval(update, 1500);
})();
"""


@app.get("/speed.js")
def speed_js() -> Response:
    return Response(SPEED_JS, mimetype="application/javascript")


@app.get("/api/speed")
def api_speed() -> Response:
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
            except (OSError, PanelError) as exc:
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
            except (OSError, PanelError) as exc:
                log.exception("Entfernen von %s fehlgeschlagen", ip)
                flash(f"Gerät konnte nicht entfernt werden: {exc}", "error")
                return redirect(url_for("index", period=period))
            log.info("Gerät %s entfernt", ip)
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
    if sh("iptables", "-w", "5", "-C", "FORWARD", "-j", ACCT_CHAIN).returncode != 0:
        return False
    for ip in ips:
        if sh("iptables", "-w", "5", "-C", ACCT_CHAIN, "-s", ip, "-o", DEV,
              "-m", "comment", "--comment", f"awg-panel:up:{ip}", "-j", "RETURN").returncode != 0:
            return False
        if sh("iptables", "-w", "5", "-C", ACCT_CHAIN, "-d", ip, "-i", DEV,
              "-m", "comment", "--comment", f"awg-panel:down:{ip}", "-j", "RETURN").returncode != 0:
            return False
    return True


@app.get("/client/<ip>")
def client_config(ip: str):
    if ip not in read_list():
        return _error("Gerät ist nicht eingetragen.", 404)
    try:
        gateway, netmask = host_ip_info()
        lan = lan_network()
        net = ipaddress.IPv4Network(f"{gateway}/{netmask}", strict=False)
        prefix = str(net.prefixlen)
    except PanelError as exc:
        return _error(str(exc), 503)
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
<p class=small>Das Gateway muss der Ubuntu-Host sein, nicht der Router. DNS nicht auf den Router stellen, damit DNS durch den Tunnel läuft.</p></div>"""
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


def sampler_loop() -> None:
    while not STOP_EVENT.wait(SAMPLE_INTERVAL):
        try:
            with STATE_LOCK:
                sample_counters()
                if _interface_exists():
                    ensure_forward()
                    ensure_nat()
                    ips = read_list()
                    if not rules_healthy(ips):
                        log.warning("Regelprüfung: Regeln fehlen oder sind unvollständig – werden neu angewendet")
                        apply_rules(ips)
        except Exception:
            log.exception("Hintergrundprüfung (Zähler/Regeln) fehlgeschlagen")


def speed_loop() -> None:
    while not STOP_EVENT.wait(SPEED_INTERVAL):
        try:
            poll_speed()
        except Exception:
            log.exception("Geschwindigkeitsmessung fehlgeschlagen")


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
    threading.Thread(target=speed_loop, daemon=True, name="speed-sampler").start()
    log.info("AWG LAN Panel hört auf http://0.0.0.0:%d (Tunnel %s, LAN %s)", PORT, DEV, LAN_DEV)
    serve(app, host="0.0.0.0", port=PORT, threads=4, ident="awg-lan-panel")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
