from __future__ import annotations

import pytest

from ha.common import (
    bounded_int,
    bounded_number,
    epoch,
    optional_epoch,
    single_line,
    strict_object,
)
from ha.probe import PROBE_ERROR_MAX_LENGTH, ProbeFailure, ProbeResult, _clean_error
from ha.probe_exec import failure_result


def test_strict_object_accepts_unique_keys_and_rejects_duplicates():
    assert strict_object([("a", 1), ("b", 2)]) == {"a": 1, "b": 2}
    with pytest.raises(ValueError, match="doppelter Schlüssel"):
        strict_object([("a", 1), ("a", 2)])


@pytest.mark.parametrize("value", [True, "1", None, -1, float("nan"), float("inf"), 10**400])
def test_epoch_rejects_invalid_values(value):
    with pytest.raises(ValueError):
        epoch(value, "zeit")


def test_epoch_and_optional_epoch_accept_valid_values():
    assert epoch(3, "zeit") == 3.0
    assert epoch(1.5, "zeit") == 1.5
    assert optional_epoch(None, "zeit") is None
    assert optional_epoch(2, "zeit") == 2.0


def test_bounded_int_and_number_validate_type_and_range():
    assert bounded_int(1, "feld", minimum=1, maximum=20) == 1
    assert bounded_number(0.5, "feld", minimum=0.1, maximum=60) == 0.5
    for value in (True, 0, 21, "1"):
        with pytest.raises(ValueError):
            bounded_int(value, "feld", minimum=1, maximum=20)
    for value in (True, 0.1, float("nan"), 10**400, "1"):
        with pytest.raises(ValueError):
            bounded_number(value, "feld", minimum=0.5, maximum=60)


def test_single_line_collapses_and_truncates_with_ellipsis():
    assert single_line("  a\n\tb  ", limit=10) == "a b"
    assert single_line("abcdef", limit=4) == "abc…"
    assert single_line("abcdef", limit=6) == "abcdef"
    assert len(single_line("x" * 500, limit=240)) == 240
    with pytest.raises(ValueError):
        single_line("x", limit=0)


def test_probe_errors_use_the_same_truncation_limit():
    result = failure_result("x" * 500)
    assert len(result.error) == PROBE_ERROR_MAX_LENGTH
    assert result.error.endswith("…")
    assert ProbeResult.from_dict(result.to_dict()) == result

    cleaned = _clean_error(ProbeFailure("y" * 500))
    assert len(cleaned) == PROBE_ERROR_MAX_LENGTH
    assert cleaned.endswith("…")

    raw = result.to_dict()
    raw["error"] = "x" * (PROBE_ERROR_MAX_LENGTH + 1)
    with pytest.raises(ValueError):
        ProbeResult.from_dict(raw)
