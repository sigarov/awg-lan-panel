"""Keepalived-Konfiguration aus dem Generator mit echtem Keepalived prüfen."""

from __future__ import annotations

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
)


def main() -> int:
    runtime = Path("/tmp/awg-ha-probe/config-test")
    runtime.mkdir(parents=True, exist_ok=True)
    node = build_node(
        node_id=NODE_A_ID, physical_ip="10.77.0.11", peer_ip="10.77.0.12",
        peer_node_id=NODE_B_ID, lan_interface="eth0", tunnel_interface="tun0",
    )
    cluster = build_cluster()
    config = runtime / "keepalived.conf"
    config.write_text(render_for(node, cluster, runtime), encoding="utf-8")
    initial_tracks(runtime, health=0, hold=0, inhibit=0)
    completed = subprocess.run(
        ["keepalived", "--config-test", f"--use-file={config}"],
        capture_output=True, text=True, timeout=20, check=False,
    )
    print("config-test exit:", completed.returncode)
    print(completed.stdout)
    print(completed.stderr)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
