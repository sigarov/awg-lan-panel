"""Idempotente Policy-Routing-Regel für markierte Tunnel-Probes.

Die Probe-Engine bindet ihren Socket an das Tunnel-Interface und markiert ihn
zusätzlich mit ``SO_MARK``. Damit die markierten Pakete wirklich über die vom
Panel gepflegte Tunnel-Tabelle geroutet werden, braucht die Host-Node genau
eine Regel::

    fwmark <mark> lookup <Panel-Tunnel-Tabelle> priority <prio>

Dieses Modul liest ``ip -4 rule show`` und fügt die Regel nur hinzu, wenn sie
fehlt. Es entfernt oder verändert keine fremden Regeln.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .command import CommandResult, detail, run_command

MAX_SO_MARK = 0x7FFFFFFF


class RoutingError(RuntimeError):
    """Die Probe-Routing-Regel konnte nicht geprüft oder gesetzt werden."""


@dataclass(frozen=True)
class ProbeRoute:
    mark: int
    table: int
    priority: int

    def __post_init__(self) -> None:
        for name, value, minimum, maximum in (
            ("mark", self.mark, 1, MAX_SO_MARK),
            ("table", self.table, 1, 252),
            ("priority", self.priority, 1, 32765),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise ValueError(f"ProbeRoute.{name} muss zwischen {minimum} und {maximum} liegen.")

    def add_argv(self) -> list[str]:
        return [
            "ip", "-4", "rule", "add",
            "fwmark", f"0x{self.mark:x}",
            "lookup", str(self.table),
            "priority", str(self.priority),
        ]

    def show_argv(self) -> list[str]:
        return ["ip", "-4", "rule", "show"]


def _parse_int(token: str) -> int | None:
    try:
        return int(token, 0)
    except (ValueError, TypeError):
        return None


def line_matches_route(line: str, route: ProbeRoute) -> bool:
    """Prüft eine Zeile aus ``ip -4 rule show`` gegen Priorität, fwmark und Tabelle."""
    priority_text, separator, rest = line.partition(":")
    if not separator:
        return False
    if _parse_int(priority_text.strip()) != route.priority:
        return False
    tokens = rest.split()
    fwmark_value: int | None = None
    table_value: int | None = None
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "fwmark" and index + 1 < len(tokens):
            raw = tokens[index + 1].split("/", 1)[0]
            fwmark_value = _parse_int(raw)
            index += 2
            continue
        if token in ("lookup", "table") and index + 1 < len(tokens):
            table_value = _parse_int(tokens[index + 1])
            index += 2
            continue
        index += 1
    return fwmark_value == route.mark and table_value == route.table


def has_probe_rule(show_output: str, route: ProbeRoute) -> bool:
    return any(line_matches_route(line, route) for line in show_output.splitlines())


class RoutingSetup:
    """Sorgt dafür, dass die Probe-Regel genau einmal vorhanden ist."""

    def __init__(self, route: ProbeRoute, *, runner: Any = run_command) -> None:
        if not isinstance(route, ProbeRoute):
            raise ValueError("RoutingSetup benötigt eine ProbeRoute.")
        self.route = route
        self.runner = runner

    def ensure(self) -> bool:
        """Gibt ``True`` zurück, wenn die Regel neu angelegt wurde."""
        shown: CommandResult = self.runner(self.route.show_argv())
        if shown.returncode != 0:
            raise RoutingError("ip -4 rule show fehlgeschlagen: " + detail(shown))
        if has_probe_rule(shown.stdout, self.route):
            return False
        added: CommandResult = self.runner(self.route.add_argv())
        if added.returncode != 0:
            raise RoutingError("Probe-Routing-Regel konnte nicht gesetzt werden: " + detail(added))
        return True
