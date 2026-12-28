"""Ein-Node-Probe: echtes Keepalived 2.2.7 mit unseren Track-Dateien.

Prüft:
1. Keepalived startet mit generierter Konfiguration und wird MASTER.
2. Die Notify-Kette schreibt Rollen-Ereignisse (MASTER) in role-events.jsonl.
3. inhibit.track=1 versetzt Keepalived in FAULT und entfernt die VIP.
4. inhibit.track=0 führt zurück zu BACKUP → MASTER.
5. hold.track=1 hebt die gemeldete Priorität auf 254 (Basis 150).
6. health.track=1 senkt die gemeldete Priorität auf 90 (Basis 150 − 60).
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from probe_common import (  # noqa: E402
    NODE_A_ID,
    NODE_B_ID,
    build_cluster,
    build_node,
    render_for,
)
from ha.keepalived import read_role_events  # noqa: E402
from ha.state import VrrpRole  # noqa: E402

RUNTIME = Path("/tmp/awg-ha-probe/single")


def primary_interface() -> str:
    """Erstes Nicht-Loopback-Interface mit IPv4 (statt hartem eth0)."""
    completed = subprocess.run(
        ["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, check=False
    )
    for line in completed.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "inet" and not parts[1].startswith("lo"):
            return parts[1].split("@", 1)[0]
    return "eth0"


def track(name: str, value: int) -> None:
    (RUNTIME / f"{name}.track").write_text(f"{value}\n", encoding="ascii")


def vip_present(vip: str, lan_if: str) -> bool:
    completed = subprocess.run(
        ["ip", "-4", "-o", "addr", "show", "dev", lan_if],
        capture_output=True, text=True, check=False,
    )
    return f"{vip}/" in completed.stdout


def wait_role(offset: int, role: VrrpRole, timeout: float = 15.0):
    deadline = time.time() + timeout
    seen = []
    while time.time() < deadline:
        events, offset = read_role_events(RUNTIME, offset)
        for event in events:
            seen.append((event.role.value, event.priority))
            if event.role is role:
                return event, offset, seen
        time.sleep(0.1)
    return None, offset, seen


def main() -> int:
    import shutil

    shutil.rmtree(RUNTIME, ignore_errors=True)
    RUNTIME.mkdir(parents=True)
    lan_if = primary_interface()
    node = build_node(
        node_id=NODE_A_ID, physical_ip="10.77.0.11", peer_ip="10.77.0.12",
        peer_node_id=NODE_B_ID, lan_interface=lan_if, tunnel_interface="tun0",
    )
    cluster = build_cluster(auto_return=False)  # Generatorgewicht für Hold ist 104
    config = RUNTIME / "keepalived.conf"
    config.write_text(render_for(node, cluster, RUNTIME), encoding="utf-8")
    track("health", 0)
    track("hold", 0)
    track("inhibit", 0)

    vrrpid = f"--use-file={config}"
    tested = subprocess.run(
        ["keepalived", "--config-test", vrrpid], capture_output=True, text=True, check=False
    )
    print("config-test:", tested.returncode, tested.stderr.strip()[-200:])
    if tested.returncode != 0:
        return 1

    log_path = RUNTIME / "keepalived.log"
    with log_path.open("wb") as log_handle:
        process = subprocess.Popen(
            [
                "keepalived", "-n", "-l", "-D", "-G",
                "-f", str(config), "-p", str(RUNTIME / "keepalived.pid"),
            ],
            stdout=log_handle, stderr=subprocess.STDOUT,
        )
        failures: list[str] = []
        try:
            offset = 0
            event, offset, seen = wait_role(offset, VrrpRole.MASTER)
            print("1) MASTER-Ereignis:", None if event is None else (event.role.value, event.priority), seen)
            if event is None:
                failures.append("kein MASTER-Ereignis nach Start")
            if not vip_present(cluster.vip, lan_if):
                failures.append("VIP fehlt nach MASTER")
            first_priority = None if event is None else event.priority

            track("inhibit", 1)
            event, offset, seen = wait_role(offset, VrrpRole.FAULT)
            print("2) FAULT-Ereignis:", None if event is None else (event.role.value, event.priority), seen)
            if event is None:
                failures.append("kein FAULT-Ereignis nach inhibit=1")
            time.sleep(0.3)
            if vip_present(cluster.vip, lan_if):
                failures.append("VIP noch vorhanden nach FAULT")

            track("inhibit", 0)
            event, offset, seen = wait_role(offset, VrrpRole.MASTER)
            print("3) MASTER nach inhibit=0:", None if event is None else (event.role.value, event.priority), seen)
            if event is None:
                failures.append("kein MASTER nach inhibit=0")
            base_priority = None if event is None else event.priority

            track("hold", 1)
            time.sleep(0.5)
            track("inhibit", 1)
            event, offset, _ = wait_role(offset, VrrpRole.FAULT)
            track("inhibit", 0)
            event, offset, seen = wait_role(offset, VrrpRole.MASTER)
            print("4) MASTER mit hold=1:", None if event is None else (event.role.value, event.priority), seen)
            held_priority = None if event is None else event.priority
            if held_priority != 254:
                failures.append(f"Hold-Priorität ist {held_priority}, erwartet 254")

            track("hold", 0)
            track("health", 1)
            time.sleep(0.5)
            track("inhibit", 1)
            event, offset, _ = wait_role(offset, VrrpRole.FAULT)
            track("inhibit", 0)
            event, offset, seen = wait_role(offset, VrrpRole.MASTER)
            print("5) MASTER mit health=1:", None if event is None else (event.role.value, event.priority), seen)
            unhealthy_priority = None if event is None else event.priority
            if unhealthy_priority != 90:
                failures.append(f"Health-Priorität ist {unhealthy_priority}, erwartet 90")

            print("Vergleich Startpriorität:", first_priority, "Basis:", base_priority)
            if first_priority != 150:
                failures.append(f"Startpriorität ist {first_priority}, erwartet 150")

            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                failures.append("keepalived reagierte nicht auf SIGTERM")
            time.sleep(0.3)
            if vip_present(cluster.vip, lan_if):
                failures.append("VIP nach Beenden noch vorhanden")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    log_text = log_path.read_text(encoding="utf-8", errors="replace")
    if failures:
        print("FEHLGESCHLAGEN:", *failures, sep="\n  - ")
        print("--- keepalived.log (Auszug) ---")
        print("\n".join(log_text.splitlines()[-60:]))
        return 1
    print("EIN-NODE-PROBE OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
