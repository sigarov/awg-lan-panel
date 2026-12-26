"""Kleine Dateihelfer für den Host-Agenten.

Persistenter Zustand, Track-Dateien und die Keepalived-Konfiguration werden
atomar ersetzt (Temp-Datei im selben Verzeichnis, fsync, ``os.replace``). Ein
Stromausfall oder ein Abbruch mittendrin darf nie eine halb geschriebene Datei
hinterlassen, die Keepalived oder der Agent als gültig liest.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


def ensure_directory(path: Path, mode: int = 0o700) -> None:
    """Legt ein Verzeichnis an und setzt (soweit möglich) restriktive Rechte."""
    directory = Path(path)
    directory.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(directory, mode)
    except OSError:
        # Windows kennt keine POSIX-Modi; die Zugriffsrechte setzt dort der
        # Aufrufer über die reguläre Windows-Rechteverwaltung.
        pass


def _fsync_directory(directory: Path) -> None:
    if os.name != "posix":
        return
    try:
        descriptor = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Schreibt ``data`` vollständig und ersetzt ``path`` erst dann atomar."""
    target = Path(path)
    if not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temporary, mode)
        except OSError:
            pass
        os.replace(temporary, target)
        _fsync_directory(target.parent)
    except BaseException:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    atomic_write_bytes(path, text.encode("utf-8"), mode=mode)
