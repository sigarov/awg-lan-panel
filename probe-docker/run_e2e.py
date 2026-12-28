#!/usr/bin/env python3
"""Host-seitige E2E-Probe gegen zwei Docker-Container (nur Testpfad).

Voraussetzung: Docker läuft, das Image ``awg-ha-probe:base`` existiert
(bauen: ``docker build -t awg-ha-probe:base -f probe-docker/Dockerfile probe-docker``).
Das Skript orchestriert die Container über die Docker-CLI und prüft die
Rollen über ``ha.ctl status --json``. Das Probe-Ziel ist standardmäßig der
lokale ``health``-Container (HTTP 204, kein Internet nötig).

Zwei Modi über ``AUTO_RETURN=0|1`` (Standard 0):
- ``0``: A hält als Master mit Haltebonus 254; nach Wechsel/Ausfall bleibt
  der Übernehmer Master, A kommt nur als Backup zurück.
- ``1``: Kein Haltebonus; ein wieder gesunder A (150) übernimmt per
  Preemption automatisch zurück.

Mit ``--keep`` bleiben die Container am Ende stehen.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
COMPOSE = ["docker", "compose", "-f", str(HERE / "compose.yaml")]
PROJECT = os.environ.get("COMPOSE_PROJECT_NAME", "awg-ha-probe")
CONTAINERS = {"a": f"{PROJECT}-a", "b": f"{PROJECT}-b", "health": f"{PROJECT}-health"}
VIP = "10.77.0.100"
TUNNEL_GATEWAY = "10.88.0.1"
TUNNEL_IPS = {"a": "10.88.0.11", "b": "10.88.0.12"}
HEALTH_IP = "10.88.0.9"
AUTO_RETURN = os.environ.get("AUTO_RETURN", "0") == "1"
# Engste Zeitfenster (VRRP-Wahl) sind auf langsamen CI-Runnern knapp; per Env
# skalierbar (Standard 15 s wie bisher).
VIP_TIMEOUT = float(os.environ.get("VIP_TIMEOUT", "15"))


class ProbeFailure(RuntimeError):
    pass


def docker(args: list[str], *, check: bool = True, timeout: float = 120.0) -> subprocess.CompletedProcess:
    completed = subprocess.run(
        ["docker", *args], capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=timeout, check=False,
    )
    if check and completed.returncode != 0:
        raise ProbeFailure(
            f"docker {' '.join(args)} -> {completed.returncode}\n"
            f"stdout: {completed.stdout[-2000:]}\nstderr: {completed.stderr[-2000:]}"
        )
    return completed


def exec_in(role: str, args: list[str], *, check: bool = True, timeout: float = 30.0) -> str:
    completed = docker(["exec", CONTAINERS[role], *args], check=check, timeout=timeout)
    return completed.stdout


def ctl(role: str, *args: str) -> str:
    socket = f"/tmp/awg-ha-probe/{role}/run/agent.sock"
    return exec_in(role, ["python3", "-m", "ha.ctl", "--socket", socket, *args])


def status(role: str) -> dict:
    return json.loads(ctl(role, "status", "--json"))


def master_held(node: dict) -> bool:
    """Master mit Haltebonus (nur auto_return=false)."""
    return (
        node["display_role"] == "MASTER"
        and node["health"]["state"] == "healthy"
        and node["priority"]["hold_active"] is True
        and node["priority"]["effective"] == 254
    )


def master_eff(node: dict, effective: int) -> bool:
    return (
        node["display_role"] == "MASTER"
        and node["health"]["state"] == "healthy"
        and node["priority"]["effective"] == effective
    )


def backup_healthy(node: dict) -> bool:
    return node["display_role"] == "BACKUP" and node["health"]["state"] == "healthy"


def wait_for(description: str, predicate, *, timeout: float = 30.0, interval: float = 0.5):
    deadline = time.monotonic() + timeout
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                print(f"    OK: {description}")
                return value
        except Exception as exc:  # Container/Agent noch nicht bereit
            last = exc
        time.sleep(interval)
    raise ProbeFailure(f"Zeitüberschreitung: {description} (letzter Fehler: {last})")


def interface_with_ip(role: str, wanted_ip: str) -> str:
    out = exec_in(role, ["sh", "-c", "ip -4 -o addr show"])
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "inet" and parts[3].split("/", 1)[0] == wanted_ip:
            return parts[1].split("@", 1)[0]
    raise ProbeFailure(f"Interface mit {wanted_ip} auf {role} nicht gefunden")


def vip_owner() -> str | None:
    owners = []
    for role in ("a", "b"):
        out = exec_in(role, ["sh", "-c", "ip -4 -o addr show"])
        if any(f"inet {VIP}/" in line for line in out.splitlines()):
            owners.append(role)
    if len(owners) == 1:
        return owners[0]
    return None


def expect_vip(role: str) -> None:
    wait_for(f"VIP {VIP} liegt nur auf Node {role.upper()}",
             lambda: vip_owner() == role, timeout=VIP_TIMEOUT)
    print(f"    VIP-Besitzer: {role.upper()}")


def print_pair(prefix: str = "") -> None:
    for role in ("a", "b"):
        node = status(role)
        print(
            f"{prefix}{role.upper()}: {node['display_role']}/{node['health']['state']} "
            f"eff={node['priority']['effective']} hold={node['priority']['hold_active']} "
            f"operating={node['operating']}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--keep", action="store_true", help="Container am Ende stehen lassen")
    parser.add_argument("--no-build", action="store_true", help="Image nicht automatisch bauen")
    args = parser.parse_args()

    inspect = docker(["image", "inspect", "awg-ha-probe:base"], check=False, timeout=30)
    if inspect.returncode != 0:
        if args.no_build:
            print("Image awg-ha-probe:base fehlt.", file=sys.stderr)
            return 2
        print("Baue Test-Image awg-ha-probe:base ...")
        docker(["build", "-t", "awg-ha-probe:base", "-f", str(HERE / "Dockerfile"), str(HERE)], timeout=600)

    try:
        print("Starte frische Test-Container ...")
        docker([*COMPOSE[1:], "down", "--remove-orphans"], check=False)
        docker([*COMPOSE[1:], "up", "-d"])
        wait_for(
            "health-Container antwortet auf dem Probe-Ziel",
            lambda: docker(["inspect", "--format", "{{.State.Health.Status}}",
                            CONTAINERS["health"]], check=False).stdout.strip() == "healthy",
            timeout=60,
        )
        wait_for(
            "beide Agenten antworten auf der Kommando-API",
            lambda: status("a") and status("b"), timeout=30,
        )
        print("Schritt 0: beide Nodes aktivieren")
        ctl("a", "enable")
        ctl("b", "enable")
        if AUTO_RETURN:
            wait_for("A ist gesunder Master (150, kein Haltebonus), B gesunder Backup",
                     lambda: master_eff(status("a"), 150) and backup_healthy(status("b")))
        else:
            wait_for("A ist gesunder Master mit Haltebonus 254, B gesunder Backup",
                     lambda: master_held(status("a")) and backup_healthy(status("b")))
        expect_vip("a")
        print_pair("    ")

        print("Schritt 1: manueller Wechsel auf A")
        ctl("a", "switch")
        wait_for("B wird Master, A ist YIELDING",
                 lambda: (master_eff(status("b"), 100) if AUTO_RETURN else master_held(status("b")))
                 and status("a")["display_role"] == "YIELDING")
        if AUTO_RETURN:
            wait_for("A kehrt nach Ablauf der Schonfrist als Master zurück (Preemption)",
                     lambda: master_eff(status("a"), 150)
                     and status("b")["display_role"] == "BACKUP", timeout=40)
            expect_vip("a")
        else:
            wait_for("A läuft nach Ablauf der Schonfrist als Backup weiter (auto_return=false)",
                     lambda: status("a")["display_role"] == "BACKUP"
                     and status("a")["operating"] == "RUNNING"
                     and status("a")["health"]["state"] == "healthy"
                     and master_held(status("b")), timeout=40)
            time.sleep(2)
            if status("a")["display_role"] != "BACKUP":
                raise ProbeFailure("A darf ohne auto_return nicht zurückkehren")
            expect_vip("b")
        print_pair("    ")

        if not AUTO_RETURN:
            print("Schritt 2: manueller Wechsel auf B zurück zu A")
            ctl("b", "switch")
            wait_for("A wird wieder Master mit Haltebonus, B wird Backup",
                     lambda: master_held(status("a")) and status("b")["display_role"] == "BACKUP")
            expect_vip("a")

        print("Schritt 3: Tunnel-Route auf A unterbrechen")
        exec_in("a", ["ip", "route", "replace", "unreachable", "default", "table", "100"])
        # Das offline Probe-Ziel liegt im WAN-Subnetz; damit der Ausfall
        # unabhängig vom fwmark-Pfad wirkt, wird das Ziel zusätzlich direkt
        # geblackholed (nur im Netz-Namespace von A).
        exec_in("a", ["ip", "route", "replace", "blackhole", f"{HEALTH_IP}/32"])
        wait_for("A erkennt den Tunnelausfall; B übernimmt",
                 lambda: status("a")["health"]["state"] == "unhealthy"
                 and (master_eff(status("b"), 100) if AUTO_RETURN else master_held(status("b"))),
                 timeout=30)
        print_pair("    ")
        expect_vip("b")
        print("    Route heilen ...")
        tunnel_a = interface_with_ip("a", TUNNEL_IPS["a"])
        exec_in("a", ["ip", "route", "del", "blackhole", f"{HEALTH_IP}/32"])
        exec_in("a", ["ip", "route", "replace", "default", "via", TUNNEL_GATEWAY,
                      "dev", tunnel_a, "table", "100"])
        if AUTO_RETURN:
            wait_for("A wird wieder gesund und kehrt als Master zurück (Preemption)",
                     lambda: status("a")["health"]["state"] == "healthy"
                     and master_eff(status("a"), 150)
                     and status("b")["display_role"] == "BACKUP", timeout=30)
            expect_vip("a")
        else:
            wait_for("A ist wieder gesund (150), bleibt aber Backup, weil B mit 254 hält",
                     lambda: status("a")["health"]["state"] == "healthy"
                     and status("a")["display_role"] == "BACKUP"
                     and status("a")["priority"]["effective"] == 150
                     and master_held(status("b")), timeout=30)
        print_pair("    ")

        if not AUTO_RETURN:
            print("Schritt 4: Wechsel auf B -> A Master")
            ctl("b", "switch")
            wait_for("A ist wieder Master mit Haltebonus",
                     lambda: master_held(status("a")) and status("b")["display_role"] == "BACKUP")
            expect_vip("a")

        print("Schritt 5: Container-Neustart von A (Persistenz + Keepalived-Start)")
        docker(["restart", CONTAINERS["a"]], timeout=90)
        if AUTO_RETURN:
            wait_for("A kehrt gesund als Master zurück (Preemption nach B-Übernahme)",
                     lambda: status("a")["display_role"] == "MASTER"
                     and status("a")["health"]["state"] == "healthy"
                     and status("a")["priority"]["effective"] == 150, timeout=60)
            expect_vip("a")
        else:
            wait_for("B übernimmt; A kommt gesund als Backup zurück (B hält mit Haltebonus)",
                     lambda: master_held(status("b"))
                     and status("a")["display_role"] == "BACKUP"
                     and status("a")["health"]["state"] == "healthy"
                     and status("a")["priority"]["effective"] == 150, timeout=60)
            expect_vip("b")
        print_pair("    ")

        if not AUTO_RETURN:
            print("Schritt 6: Wechsel auf B -> A Master (für den Endzustand)")
            ctl("b", "switch")
            wait_for("A ist Master mit Haltebonus, B Backup",
                     lambda: master_held(status("a")) and status("b")["display_role"] == "BACKUP")
            expect_vip("a")
        print("\nE2E-PROBE OK")
        return 0
    except ProbeFailure as exc:
        print(f"\nE2E-PROBE FEHLGESCHLAGEN: {exc}", file=sys.stderr)
        for role in ("a", "b"):
            log = docker(["logs", "--tail", "40", CONTAINERS[role]], check=False)
            print(f"--- logs {role} ---\n{log.stdout}{log.stderr}", file=sys.stderr)
        return 1
    finally:
        if not args.keep:
            print("Räume Test-Container ab ...")
            docker([*COMPOSE[1:], "down", "--remove-orphans"], check=False)
        else:
            print("Container bleiben auf Wunsch stehen (--keep).")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ProbeFailure as exc:
        print(f"Probe-Fehler: {exc}", file=sys.stderr)
        sys.exit(1)
