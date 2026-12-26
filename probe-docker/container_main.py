"""Container-Start: Interfaces erkennen, Routing/Config vorbereiten, Agent starten."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from probe_common import (  # noqa: E402
    NODE_A_ID,
    NODE_B_ID,
    build_cluster,
    build_node,
    initial_tracks,
    render_for,
    write_configs,
)

BASE_ROOT = Path(os.environ.get("AWG_HA_PROBE_BASE", "/tmp/awg-ha-probe"))
REPO = "/repo"


def discover_interfaces(node_ip: str, tunnel_ip: str) -> tuple[str, str]:
    completed = subprocess.run(
        ["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, check=True
    )
    lan = tunnel = None
    for line in completed.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[2] != "inet":
            continue
        iface = parts[1].split("@", 1)[0]
        address = parts[3].split("/", 1)[0]
        if address == node_ip:
            lan = iface
        elif address == tunnel_ip:
            tunnel = iface
    if lan is None or tunnel is None:
        raise SystemExit(
            f"Interfaces nicht gefunden: node_ip={node_ip} tunnel_ip={tunnel_ip}\n"
            + completed.stdout
        )
    if lan == tunnel:
        raise SystemExit("LAN- und Tunnel-Interface dürfen nicht gleich sein.")
    return lan, tunnel


def main() -> int:
    role = os.environ.get("NODE_ROLE", "a")
    if role not in ("a", "b"):
        raise SystemExit(f"unbekannte NODE_ROLE: {role!r}")
    base = BASE_ROOT / role
    config_dir = base / "config"
    state_dir = base / "state"
    runtime_dir = base / "run"
    for directory in (config_dir, state_dir, runtime_dir):
        directory.mkdir(parents=True, exist_ok=True)

    node_ip = os.environ["NODE_IP"]
    peer_ip = os.environ["PEER_IP"]
    tunnel_ip = os.environ["TUNNEL_IP"]
    tunnel_gateway = os.environ.get("TUNNEL_GATEWAY", "10.88.0.1")
    lan_cidr = os.environ.get("LAN_CIDR", "10.77.0.0/24")
    vip = os.environ.get("VIP", "10.77.0.100")
    lan_interface, tunnel_interface = discover_interfaces(node_ip, tunnel_ip)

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
        probe_url=os.environ.get("PROBE_URL", "https://www.google.com/generate_204"),
        probe_contains=os.environ.get("PROBE_CONTAINS") or None,
        auto_return=os.environ.get("AUTO_RETURN", "0") == "1",
        probe_rise=int(os.environ.get("PROBE_RISE", "2")),
        probe_fall=int(os.environ.get("PROBE_FALL", "2")),
        switch_hold_seconds=float(os.environ.get("SWITCH_HOLD_SECONDS", "15")),
    )
    write_configs(config_dir, node, cluster)
    keepalived_config = base / "keepalived.conf"
    keepalived_config.write_text(render_for(node, cluster, runtime_dir), encoding="utf-8")
    initial_tracks(runtime_dir, health=1, hold=0, inhibit=1)

    # Die "Tunnel-Tabelle" 100: Default-Route über das zweite Interface (WAN).
    # Der Agent ergänzt später nur die fwmark-Regel; die Route gehört hierher.
    routed = subprocess.run(
        ["ip", "route", "replace", "default", "via", tunnel_gateway, "dev",
         tunnel_interface, "table", "100"],
        capture_output=True, text=True, check=False,
    )
    if routed.returncode != 0:
        raise SystemExit(f"Tunnel-Tabelle nicht setzbar: {routed.stderr}")

    os.environ["AWG_HA_PROBE_RUNTIME"] = str(base)
    os.environ["AWG_HA_PROBE_NODE_ROLE"] = role

    print(
        f"[{role}] lan={lan_interface}({node_ip}) tunnel={tunnel_interface}({tunnel_ip}) "
        f"vip={vip} base={base_priority}",
        flush=True,
    )

    from ha.agent import main as agent_main

    return agent_main(
        [
            "--config-dir", str(config_dir),
            "--state-dir", str(state_dir),
            "--runtime-dir", str(runtime_dir),
            "--socket", str(runtime_dir / "agent.sock"),
            "--keepalived-config", str(keepalived_config),
            "--probe-mark", "0x4841",
            "--tunnel-table", "100",
            "--rule-priority", "110",
            "--python", "/usr/bin/python3",
            "--keepalived-bin", "keepalived",
            "--allow-uid", "0",
            "--log-level", os.environ.get("LOG_LEVEL", "INFO"),
            "--reload-command", "sh", f"{REPO}/probe-docker/keepalived-service.sh",
        ]
    )


if __name__ == "__main__":
    sys.exit(main())
