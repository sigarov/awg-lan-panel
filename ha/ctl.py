"""Kommandozeilen-Client für die lokale Agent-API (Unix-Socket).

Beispiele::

    python -m ha.ctl status
    python -m ha.ctl --socket /run/awg-ha-panel/agent.sock enable
    python -m ha.ctl disable
    python -m ha.ctl maintenance on
    python -m ha.ctl switch
    python -m ha.ctl reload
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from .ipc import IpcClientError, call

DEFAULT_SOCKET = "/run/awg-ha-panel/agent.sock"


def _fmt_number(value: Any, digits: int = 1) -> str:
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return "?"


def _fmt_time(value: Any) -> str:
    try:
        return datetime.fromtimestamp(float(value)).strftime("%d.%m.%Y %H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return "?"


def format_status(status: Mapping[str, Any]) -> str:
    cluster = status.get("cluster") or {}
    priority = status.get("priority") or {}
    health = status.get("health") or {}
    errors = status.get("errors") or {}
    lines = [
        f"Betrieb: {status.get('operating')} (aktiviert={status.get('enabled')}, "
        f"Wartung={status.get('maintenance')})",
        f"Rolle: {status.get('display_role')} (beobachtet: {status.get('observed_role')})",
        f"Gesundheit: {health.get('state')} "
        f"(Erfolge={health.get('consecutive_success')}, "
        f"Fehlschläge={health.get('consecutive_failure')})",
        f"Priorität: Basis {priority.get('base')}, Gesundheit "
        f"{priority.get('health_contribution')}, Haltebonus {priority.get('hold_contribution')}"
        f"{' (aktiv)' if priority.get('hold_active') else ''}, "
        f"effektiv {priority.get('effective')}",
        f"VIP {cluster.get('vip')} VRID {cluster.get('vrid')} – "
        f"Revision {cluster.get('revision')}, auto_return={cluster.get('auto_return')}",
    ]
    remaining = status.get("yield_remaining_seconds") or 0.0
    if remaining:
        lines.append(f"Manueller Wechsel läuft noch: {_fmt_number(remaining)} s")
    last_probe = status.get("last_probe")
    if isinstance(last_probe, Mapping):
        checks = last_probe.get("checks") or []
        ok_count = sum(1 for check in checks if isinstance(check, Mapping) and check.get("ok"))
        lines.append(
            f"Letzte Probe: {'ok' if last_probe.get('ok') else 'fehlgeschlagen'} "
            f"({ok_count}/{len(checks)} Ziele) um {_fmt_time(last_probe.get('finished_at'))}"
        )
        for check in checks:
            if isinstance(check, Mapping) and not check.get("ok"):
                lines.append(f"  - {check.get('url')}: {check.get('error')}")
    else:
        lines.append("Letzte Probe: noch keine")
    for name, message in errors.items():
        if message:
            lines.append(f"Fehler {name}: {message}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ha.ctl", description="AWG LAN Panel – HA-Steuerung")
    parser.add_argument(
        "--socket", default=os.environ.get("AWG_HA_SOCKET", DEFAULT_SOCKET),
        help="Pfad des Agent-Unix-Sockets",
    )
    parser.add_argument("--timeout", type=float, default=5.0)
    subparsers = parser.add_subparsers(dest="command", required=True)
    status_parser = subparsers.add_parser("status", help="Status als Text oder JSON")
    status_parser.add_argument("--json", action="store_true")
    for name in ("enable", "disable", "switch", "reload", "probe-now"):
        subparsers.add_parser(name)
    maintenance = subparsers.add_parser("maintenance")
    maintenance.add_argument("state", choices=("on", "off"))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    command = str(args.command).replace("-", "_")
    payload: dict[str, Any] = {}
    if command == "maintenance":
        payload = {"active": args.state == "on"}
    try:
        result = call(args.socket, command, payload, timeout=args.timeout)
    except IpcClientError as exc:
        print(f"Fehler: {exc}", file=sys.stderr)
        return 1
    if command == "status" and isinstance(result, Mapping) and not args.json:
        print(format_status(result))
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
