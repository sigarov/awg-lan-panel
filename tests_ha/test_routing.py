from __future__ import annotations

import pytest

from ha.command import CommandResult
from ha.routing import ProbeRoute, RoutingError, RoutingSetup, has_probe_rule, line_matches_route

ROUTE = ProbeRoute(mark=0x4841, table=100, priority=110)


def test_route_rejects_invalid_values():
    for kwargs in (
        {"mark": 0, "table": 100, "priority": 110},
        {"mark": -1, "table": 100, "priority": 110},
        {"mark": 0x80000000, "table": 100, "priority": 110},
        {"mark": True, "table": 100, "priority": 110},
        {"mark": 1, "table": 0, "priority": 110},
        {"mark": 1, "table": 253, "priority": 110},
        {"mark": 1, "table": 100, "priority": 0},
        {"mark": 1, "table": 100, "priority": True},
    ):
        with pytest.raises(ValueError):
            ProbeRoute(**kwargs)


def test_route_argv_uses_fwmark_lookup_and_priority():
    assert ROUTE.add_argv() == [
        "ip", "-4", "rule", "add", "fwmark", "0x4841", "lookup", "100", "priority", "110",
    ]
    assert ROUTE.show_argv() == ["ip", "-4", "rule", "show"]


def test_line_matching_handles_iproute2_formats():
    assert line_matches_route("0:\tfrom all lookup local", ROUTE) is False
    assert line_matches_route("110:\tfrom all fwmark 0x4841 lookup 100", ROUTE) is True
    assert line_matches_route("110:\tfrom all fwmark 0x4841/0xffffffff lookup 100", ROUTE) is True
    assert line_matches_route("110:\tfrom all fwmark 18497 lookup 100", ROUTE) is True
    assert line_matches_route("110:\tfrom all fwmark 0x4841 table 100", ROUTE) is True
    assert line_matches_route("110:\tfrom all fwmark 0x4841 lookup 101", ROUTE) is False
    assert line_matches_route("110:\tfrom all fwmark 0x1 lookup 100", ROUTE) is False
    # Falsche Priorität gilt nicht als erfüllt – die garantierte Priorität
    # muss tatsächlich gesetzt sein.
    assert line_matches_route("999:\tfrom all fwmark 0x4841 lookup 100", ROUTE) is False
    assert line_matches_route("from all fwmark 0x4841 lookup 100", ROUTE) is False
    assert line_matches_route("110:\tfrom all lookup 100", ROUTE) is False
    assert line_matches_route("", ROUTE) is False


def test_has_probe_rule_scans_all_lines():
    output = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n"
    assert has_probe_rule(output, ROUTE) is False
    assert has_probe_rule(output + "110:\tfrom all fwmark 0x4841 lookup 100\n", ROUTE) is True


def _route_runner(rules: list[str], calls: list[list[str]], *, show_rc: int = 0, add_rc: int = 0):
    def runner(args):
        call = list(args)
        calls.append(call)
        if call == ["ip", "-4", "rule", "show"]:
            return CommandResult(show_rc, "\n".join(rules) + ("\n" if rules else ""), "")
        if call[:4] == ["ip", "-4", "rule", "add"]:
            if add_rc != 0:
                return CommandResult(add_rc, "", "Operation not permitted")
            mark = call[call.index("fwmark") + 1]
            table = call[call.index("lookup") + 1]
            priority = call[call.index("priority") + 1]
            rules.append(f"{priority}:\tfrom all fwmark {mark} lookup {table}")
            return CommandResult(0, "", "")
        raise AssertionError(f"unerwarteter Aufruf: {call}")

    return runner


def test_ensure_adds_rule_once_and_is_idempotent():
    rules: list[str] = []
    calls: list[list[str]] = []
    setup = RoutingSetup(ROUTE, runner=_route_runner(rules, calls))
    assert setup.ensure() is True
    assert setup.ensure() is False
    adds = [call for call in calls if call[:4] == ["ip", "-4", "rule", "add"]]
    assert len(adds) == 1
    assert adds[0] == ROUTE.add_argv()
    assert rules == ["110:\tfrom all fwmark 0x4841 lookup 100"]
    assert calls.count(["ip", "-4", "rule", "show"]) == 2


def test_ensure_does_not_touch_existing_foreign_rules():
    rules = ["0:\tfrom all lookup local", "110:\tfrom all lookup main"]
    calls: list[list[str]] = []
    setup = RoutingSetup(ROUTE, runner=_route_runner(rules, calls))
    assert setup.ensure() is True
    assert rules[:2] == ["0:\tfrom all lookup local", "110:\tfrom all lookup main"]
    assert len([call for call in calls if call[:4] == ["ip", "-4", "rule", "add"]]) == 1


def test_ensure_surfaces_show_failure():
    calls: list[list[str]] = []
    setup = RoutingSetup(ROUTE, runner=_route_runner([], calls, show_rc=2))
    with pytest.raises(RoutingError) as excinfo:
        setup.ensure()
    assert "rule show" in str(excinfo.value)
    assert calls == [["ip", "-4", "rule", "show"]]


def test_ensure_surfaces_add_failure():
    calls: list[list[str]] = []
    setup = RoutingSetup(ROUTE, runner=_route_runner([], calls, add_rc=2))
    with pytest.raises(RoutingError) as excinfo:
        setup.ensure()
    assert "Operation not permitted" in str(excinfo.value)
    assert len(calls) == 2


def test_matching_rule_with_mask_and_other_priority_is_repaired():
    # Gleicher fwmark/Table, aber falsche Priorität: gilt als fehlend, die
    # Regel wird mit der garantierten Priorität ergänzt.
    rules = ["999:\tfrom all fwmark 0x4841/0xffffffff lookup 100"]
    calls: list[list[str]] = []
    setup = RoutingSetup(ROUTE, runner=_route_runner(rules, calls))
    assert setup.ensure() is True
    assert len(calls) == 2
    assert rules[-1] == "110:\tfrom all fwmark 0x4841 lookup 100"
