"""Direkte Tests für die Dateihelfer ``ha.fileutil``."""

from __future__ import annotations

import os
import stat as stat_module

import pytest

import ha.fileutil as fileutil
from ha.fileutil import atomic_write_bytes, atomic_write_text, ensure_directory


def test_ensure_directory_creates_nested_and_restricts_mode(tmp_path):
    nested = tmp_path / "a" / "b"
    ensure_directory(nested, 0o700)
    assert nested.is_dir()
    if os.name == "posix":
        assert stat_module.S_IMODE(nested.stat().st_mode) == 0o700


def test_atomic_write_text_replaces_and_sets_mode(tmp_path):
    target = tmp_path / "sub" / "datei.txt"
    atomic_write_text(target, "hallo\n", mode=0o644)
    assert target.read_text(encoding="utf-8") == "hallo\n"
    if os.name == "posix":
        assert stat_module.S_IMODE(target.stat().st_mode) == 0o644
    atomic_write_text(target, "neu\n", mode=0o600)
    assert target.read_text(encoding="utf-8") == "neu\n"


def test_atomic_write_bytes_replaces_content(tmp_path):
    target = tmp_path / "roh.bin"
    atomic_write_bytes(target, b"abc")
    assert target.read_bytes() == b"abc"
    atomic_write_bytes(target, b"x" * 100)
    assert target.read_bytes() == b"x" * 100


def test_atomic_write_cleans_temp_and_keeps_target_on_failure(tmp_path, monkeypatch):
    target = tmp_path / "wichtig.txt"
    target.write_text("alt", encoding="utf-8")

    def broken_replace(source, destination):
        raise OSError("replace kaputt")

    monkeypatch.setattr(fileutil.os, "replace", broken_replace)
    with pytest.raises(OSError, match="replace kaputt"):
        atomic_write_text(target, "neu")
    assert target.read_text(encoding="utf-8") == "alt"
    leftovers = [path for path in tmp_path.iterdir() if path.name.startswith(".wichtig.txt.")]
    assert leftovers == []
