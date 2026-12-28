"""Testumgebung: alle Datenbank-, Konfigurations- und Zustandsdateien liegen in tmp_path.

Die Tests rufen niemals echte ip-, iptables- oder awg-quick-Befehle auf.
"""

from __future__ import annotations

import base64
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def wg_key(seed: int = 1) -> str:
    return base64.b64encode(bytes([seed]) * 32).decode("ascii")


def sample_conf() -> str:
    k = wg_key(1)
    return f"""[Interface]
PrivateKey = {k}
Address = 10.8.1.2/32
MTU = 1376
Table = auto
DNS = 192.168.10.1
Jc = 4
Jmin = 10
Jmax = 50
S1 = 12
S2 = 12
S3 = 12
S4 = 12
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <r 2><b 0x00>
HeaderProtectionKey = {k}
ContentPaddingAddition = 10-100
PostUp = touch /tmp/must-not-run
SaveConfig = true

[Peer]
PublicKey = {wg_key(2)}
PresharedKey = {wg_key(3)}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 192.168.10.97:4310
PersistentKeepalive = 25
"""


@pytest.fixture(autouse=True)
def panel(tmp_path, monkeypatch):
    import app as module

    data = tmp_path / "config"
    monkeypatch.setattr(module, "DATA_DIR", data)
    monkeypatch.setattr(module, "DB_PATH", data / "panel.db")
    monkeypatch.setattr(module, "LIST_FILE", data / "clients.list")
    monkeypatch.setattr(module, "TUNNEL_CONF", data / "awglan.conf")
    monkeypatch.setattr(module, "FORWARD_FILE", tmp_path / "ip_forward")
    module.FORWARD_FILE.write_text("1\n", encoding="ascii")
    monkeypatch.setattr(module, "HA_CONFIG_DIR", data / "ha")
    monkeypatch.setattr(module, "HA_SOCKET", tmp_path / "run" / "awg-ha-panel" / "agent.sock")
    monkeypatch.setattr(module, "DEV", "awglan")
    monkeypatch.setattr(module, "LAN_DEV", "enp1s0")
    monkeypatch.setattr(module, "TABLE", "100")
    monkeypatch.setattr(module, "RULE_PRIO", "100")
    monkeypatch.setattr(module, "ALLOWED_NET", "")
    monkeypatch.setattr(module, "LAN_CIDR", "192.168.10.0/24")
    monkeypatch.setattr(module, "CLIENT_DNS", ["1.1.1.1", "9.9.9.9"])
    module.LOGIN_THROTTLE.clear()
    module._last_counts.clear()
    module._speed_prev.clear()
    module._speed_state.clear()
    module._HOSTNAME_CACHE.clear()
    module._SYNC_RATE.clear()
    monkeypatch.setattr(module, "_TUNNEL_SEEN_UP", False)
    monkeypatch.setattr(module, "_last_reconnect_attempt", 0.0)
    monkeypatch.setattr(module, "_speed_last_poll", 0.0)
    # Gemeinsames Sync-Secret der Tests (produktiv PANEL_SYNC_SECRET oder
    # Fallback PANEL_SECRET; beide Nodes brauchen denselben Wert).
    monkeypatch.setenv("PANEL_SYNC_SECRET", "test-sync-secret")
    module.app.config.update(TESTING=True)
    module.init_db()
    return module


@pytest.fixture
def client(panel):
    return panel.app.test_client()


def login(client, panel, username="admin", password="admin"):
    response = client.get("/login")
    assert response.status_code == 200
    with client.session_transaction() as sess:
        token = sess["csrf_token"]
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": token}, follow_redirects=False)


@pytest.fixture
def admin_client(client, panel):
    response = login(client, panel)
    assert response.status_code == 302
    return client


def csrf(client) -> str:
    with client.session_transaction() as sess:
        return sess["csrf_token"]
