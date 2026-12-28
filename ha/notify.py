"""Notify-Helfer, den Keepalived bei jedem Rollenwechsel aufruft.

Aufruf durch Keepalived (``notify`` in der generierten Konfiguration)::

    /usr/bin/env PYTHONPATH=<repo> python3 -m ha.notify \
        --runtime-dir /run/awg-lan-panel-ha --instance AWG_HA \
        INSTANCE AWG_HA MASTER 150

Keepalived hängt an die konfigurierte Kommandozeile vier Argumente an:
``GROUP|INSTANCE``, Name, Zielzustand und Priorität. Der Helfer sucht den
Zustand in diesen Zusatzargumenten (oder nimmt ``--role``) und hängt ein
einzelnes JSON-Ereignis an ``role-events.jsonl``. Der Agent liest diese Datei
über einen persistierten Offset und übernimmt die Rolle samt Übergang.

Der Helfer ist absichtlich ein eigener Prozess: Ein Web-Ausfall oder ein
schreibender Agent darf Keepalived nie blockieren. Schlägt das Schreiben fehl,
endet er mit einem Fehlercode; Keepalived wertet das nicht als Zustandsfehler.
"""

from __future__ import annotations

import argparse
import re
import sys
import time
from collections.abc import Sequence

from .keepalived import INSTANCE_NAME, RoleEvent, append_role_event
from .state import VrrpRole

# Wie in der generierten Keepalived-Konfiguration erlaubt (siehe
# _INSTANCE_RE in ha.keepalived): sonst landet ein ungültiger Wert im Event
# und der Agent verwirft den Rollenwechsel still.
INSTANCE_RE = re.compile(r"[A-Za-z0-9_]{1,32}\Z")

ROLE_BY_STATE = {
    "MASTER": VrrpRole.MASTER,
    "BACKUP": VrrpRole.BACKUP,
    "FAULT": VrrpRole.FAULT,
    "STOP": VrrpRole.UNKNOWN,
    "DELETED": VrrpRole.UNKNOWN,
    "UNKNOWN": VrrpRole.UNKNOWN,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ha.notify", description="Keepalived-Notify-Helfer")
    parser.add_argument("--runtime-dir", required=True)
    parser.add_argument("--instance", default=INSTANCE_NAME)
    parser.add_argument("--role", choices=sorted(ROLE_BY_STATE), default=None)
    parser.add_argument("--priority", type=int, default=None)
    return parser


def parse_role_call(arguments: Sequence[str], extra: Sequence[str]) -> VrrpRole | None:
    """Bestimmt die Zielrolle aus ``--role`` oder den Keepalived-Zusatzargumenten."""
    if arguments:
        return ROLE_BY_STATE[arguments[0]]
    for token in reversed(list(extra)):
        if token in ROLE_BY_STATE:
            return ROLE_BY_STATE[token]
    return None


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args, extra = parser.parse_known_args(list(argv) if argv is not None else None)
    role = parse_role_call([args.role] if args.role else [], extra)
    if role is None:
        print("ha.notify: kein VRRP-Zustand in den Argumenten gefunden.", file=sys.stderr)
        return 2
    if not INSTANCE_RE.fullmatch(args.instance):
        print(f"ha.notify: ungültiger Instanzname {args.instance!r}.", file=sys.stderr)
        return 2
    priority = args.priority
    if priority is None:
        # Keepalived übergibt die Priorität als letztes Zusatzargument.
        for token in reversed(extra):
            try:
                priority = int(token, 10)
            except ValueError:
                continue
            break
    if priority is not None and not 0 <= priority <= 255:
        print("ha.notify: Priorität außerhalb von 0..255.", file=sys.stderr)
        return 2
    try:
        append_role_event(
            args.runtime_dir,
            RoleEvent(at=time.time(), role=role, instance=args.instance, priority=priority),
        )
    except (OSError, ValueError) as exc:
        print(f"ha.notify: Ereignis konnte nicht geschrieben werden: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - direkter Modulaufruf
    raise SystemExit(main())
