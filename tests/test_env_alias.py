"""Tests for the SPYSHOOT_* → TCP_* env-var alias (T17a)."""

from __future__ import annotations

import warnings
from pathlib import Path

import pytest

from tcp import _env
from tcp.storage import data_dir


@pytest.fixture(autouse=True)
def _reset(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear the once-per-process warning cache + legacy/new env vars."""
    _env.reset_warnings()
    for k in (
        "TCP_HOME", "SPYSHOOT_HOME",
        "TCP_KEYCHAIN_DISABLE", "SPYSHOOT_KEYCHAIN_DISABLE",
        "TCP_ALLOW_REHASH", "SPYSHOOT_ALLOW_REHASH",
    ):
        monkeypatch.delenv(k, raising=False)


def test_new_name_wins_when_both_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TCP_HOME", "/tmp/new")
    monkeypatch.setenv("SPYSHOOT_HOME", "/tmp/legacy")
    assert _env.getenv("TCP_HOME") == "/tmp/new"


def test_legacy_name_used_as_fallback_with_deprecation_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SPYSHOOT_HOME", "/tmp/legacy-only")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        value = _env.getenv("TCP_HOME")
    assert value == "/tmp/legacy-only"
    matches = [w for w in caught if issubclass(w.category, DeprecationWarning)]
    assert matches, "expected a DeprecationWarning for SPYSHOOT_HOME"
    assert "SPYSHOOT_HOME" in str(matches[0].message)
    assert "TCP_HOME" in str(matches[0].message)


def test_warning_fires_only_once_per_legacy_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SPYSHOOT_HOME", "/tmp/legacy")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        _env.getenv("TCP_HOME")
        _env.getenv("TCP_HOME")
        _env.getenv("TCP_HOME")
    matches = [w for w in caught if issubclass(w.category, DeprecationWarning)]
    assert len(matches) == 1


def test_storage_data_dir_honors_legacy_env_var(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end: legacy SPYSHOOT_HOME still steers storage.data_dir()."""
    target = tmp_path / "legacy-tcp"
    monkeypatch.setenv("SPYSHOOT_HOME", str(target))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        resolved = data_dir()
    assert resolved == target


def test_default_used_when_neither_set() -> None:
    assert _env.getenv("TCP_HOME", default="fallback") == "fallback"

