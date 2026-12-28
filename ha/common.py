"""Gemeinsame Validierungs- und Texthelfer der HA-Module.

Die Helfer sind bewusst unabhängig von Flask, SQLite und Betriebssystem,
damit Panel, Agent und Zustandsdateien dieselben Verträge verwenden.
"""

from __future__ import annotations

import math
from typing import Any

ELLIPSIS = "…"


def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """JSON-Objekt ohne doppelte Schlüssel (für ``object_pairs_hook``)."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"doppelter Schlüssel {key!r}")
        result[key] = value
    return result


def epoch(value: Any, where: str) -> float:
    """Endlicher, nicht negativer Zeitstempel als ``float``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{where} muss eine Zahl sein.")
    try:
        result = float(value)
    except OverflowError as exc:
        raise ValueError(f"{where} muss endlich und nicht negativ sein.") from exc
    if not math.isfinite(result) or result < 0:
        raise ValueError(f"{where} muss endlich und nicht negativ sein.")
    return result


def optional_epoch(value: Any, where: str) -> float | None:
    """Wie :func:`epoch`, erlaubt aber ``None``."""
    return None if value is None else epoch(value, where)


def bounded_int(value: Any, where: str, *, minimum: int, maximum: int) -> int:
    """Ganze Zahl (ohne ``bool``) im inklusiven Bereich."""
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{where} muss eine ganze Zahl zwischen {minimum} und {maximum} sein.")
    return value


def bounded_number(value: Any, where: str, *, minimum: float, maximum: float) -> float:
    """Endliche Zahl (ohne ``bool``) im inklusiven Bereich."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{where} muss eine Zahl sein.")
    try:
        result = float(value)
    except OverflowError as exc:
        raise ValueError(f"{where} muss zwischen {minimum:g} und {maximum:g} liegen.") from exc
    if not math.isfinite(result) or not minimum <= result <= maximum:
        raise ValueError(f"{where} muss zwischen {minimum:g} und {maximum:g} liegen.")
    return result


def single_line(value: object, *, limit: int) -> str:
    """Einzeiliger Text (Whitespace zusammengefasst), auf ``limit`` Zeichen gekürzt."""
    if limit < 1:
        raise ValueError("limit muss mindestens 1 sein.")
    text = " ".join(str(value).split())
    if len(text) <= limit:
        return text
    return text[: limit - 1] + ELLIPSIS
