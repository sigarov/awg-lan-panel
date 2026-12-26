"""Gemeinsame Helfer für die Docker-Probe des HA-Host-Agenten.

Läuft **im Container** (Debian 12, Python 3.11). Das Repo ist nach /repo
gemountet; die Modelle kommen aus ``ha.model``. Die hier erzeugten Adressen
sind frei gewählt und werden nur für die Probe verwendet.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from ha.keepalived import TrackFiles, TrackValues, render_keepalived_config
from ha.model import ClusterConfig, NodeConfig

DEFAULT_LAN_CIDR = "10.77.0.0/24"
DEFAULT_CLUSTER_ID = "c" * 32
NODE_A_ID = "a" * 32
NODE_B_ID = "b" * 32
DEFAULT_VIP = "10.77.0.100"
DEFAULT_VRID = 51


def build_node(
    *,
    node_id: str,
    physical_ip: str,
    peer_ip: str,
    peer_node_id: str,
    lan_interface: str,
    tunnel_interface: str,
    base_priority: int = 150,
    lan_cidr: str = DEFAULT_LAN_CIDR,
    tunnel_file: str = "/tmp/awg-ha-probe/awglan.conf",
) -> NodeConfig:
    return NodeConfig.from_dict(
        {
            "node_id": node_id,
            "physical_ip": physical_ip,
            "lan_interface": lan_interface,
            "tunnel_interface": tunnel_interface,
            "tunnel_file": tunnel_file,
            "base_priority": base_priority,
            "lan_cidr": lan_cidr,
            "peer_ip": peer_ip,
            "peer_node_id": peer_node_id,
        }
    )


def build_cluster(
    *,
    vip: str = DEFAULT_VIP,
    vrid: int = DEFAULT_VRID,
    cluster_id: str = DEFAULT_CLUSTER_ID,
    revision: int = 3,
    lan_cidr: str = DEFAULT_LAN_CIDR,
    probe_url: str = "https://www.google.com/generate_204",
    probe_contains: str | None = None,
    probe_rise: int = 2,
    probe_fall: int = 2,
    probe_interval: float = 1.0,
    probe_timeout: float = 1.5,
    advert_int: float = 1.0,
    switch_hold_seconds: float = 15.0,
    auto_return: bool = False,
) -> ClusterConfig:
    network = __import__("ipaddress").IPv4Network(lan_cidr)
    devices = [str(network.network_address + 50)]
    return ClusterConfig.from_dict(
        {
            "schema_version": 1,
            "cluster_id": cluster_id,
            "revision": revision,
            "vip": vip,
            "vrid": vrid,
            "devices": devices,
            "probe_targets": [{"url": probe_url, "expect_contains": probe_contains}],
            "probe_interval": probe_interval,
            "probe_timeout": probe_timeout,
            "probe_fall": probe_fall,
            "probe_rise": probe_rise,
            "advert_int": advert_int,
            "switch_hold_seconds": switch_hold_seconds,
            "auto_return": auto_return,
        }
    )


def write_configs(config_dir: Path, node: NodeConfig, cluster: ClusterConfig) -> None:
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "node.json").write_text(
        json.dumps(node.to_dict(), ensure_ascii=False), encoding="utf-8"
    )
    (config_dir / "cluster.json").write_text(
        json.dumps(cluster.to_dict(), ensure_ascii=False), encoding="utf-8"
    )


def initial_tracks(runtime_dir: Path, *, health: int = 1, hold: int = 0, inhibit: int = 1) -> None:
    TrackFiles(runtime_dir).write(TrackValues(health=health, hold=hold, inhibit=inhibit))


def render_for(
    node: NodeConfig,
    cluster: ClusterConfig,
    runtime_dir: Path,
    *,
    python: str = "/usr/bin/python3",
    package_root: str = "/repo",
) -> str:
    return render_keepalived_config(
        cluster, node, runtime_dir=runtime_dir, python=python, package_root=package_root
    )


def container_interface_names() -> list[str]:
    """Namen aller nicht-Loopback-Interfaces mit IPv4-Adresse im Container."""
    names: list[str] = []
    for entry in sorted(os.listdir("/sys/class/net")):
        if entry == "lo":
            continue
        try:
            address = Path(f"/sys/class/net/{entry}/address").read_text(encoding="ascii").strip()
        except OSError:
            continue
        if address:
            names.append(entry)
    return names


def main() -> int:
    """Kleines CLI zum Erzeugen der Dateien aus Umgebungsvariablen (für Compose)."""
    role = os.environ.get("NODE_ROLE", "a")
    base = Path(os.environ.get("AWG_HA_PROBE_BASE", "/tmp/awg-ha-probe")) / role
    node_ip = os.environ["NODE_IP"]
    peer_ip = os.environ["PEER_IP"]
    lan_interface = os.environ["LAN_INTERFACE"]
    tunnel_interface = os.environ["TUNNEL_INTERFACE"]
    lan_cidr = os.environ.get("LAN_CIDR", DEFAULT_LAN_CIDR)
    vip = os.environ.get("VIP", DEFAULT_VIP)
    if role == "a":
        node_id, peer_node_id = NODE_A_ID, NODE_B_ID
        base_priority = int(os.environ.get("BASE_PRIORITY_A", "150"))
    else:
        node_id, peer_node_id = NODE_B_ID, NODE_A_ID
        base_priority = int(os.environ.get("BASE_PRIORITY_B", "100"))

    node = build_node(
        node_id=node_id, physical_ip=node_ip, peer_ip=peer_ip, peer_node_id=peer_node_id,
        lan_interface=lan_interface, tunnel_interface=tunnel_interface,
        base_priority=base_priority, lan_cidr=lan_cidr,
        tunnel_file=str(base / "awglan.conf"),
    )
    cluster = build_cluster(
        vip=vip, lan_cidr=lan_cidr,
        probe_url=os.environ.get(
            "PROBE_URL", "https://www.google.com/generate_204"
        ),
        probe_contains=os.environ.get("PROBE_CONTAINS") or None,
        auto_return=os.environ.get("AUTO_RETURN", "0") == "1",
    )
    config_dir = base / "config"
    runtime_dir = base / "run"
    state_dir = base / "state"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    config_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    write_configs(config_dir, node, cluster)
    (base / "keepalived.conf").write_text(
        render_for(node, cluster, runtime_dir), encoding="utf-8"
    )
    # Anfangs: noch nicht gesund, kein Haltebonus, inhibit irrelevant bevor
    # der Agent schreibt; 0/0/0 lässt Keepalived im Trockentest hochkommen.
    initial_tracks(runtime_dir, health=0, hold=0, inhibit=0)
    print(f"[{role}] node={node_ip} peer={peer_ip} lan={lan_interface} tunnel={tunnel_interface}")
    print(f"[{role}] base={base}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
