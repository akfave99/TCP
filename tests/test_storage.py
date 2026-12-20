"""Tests for the secure storage layout."""

from __future__ import annotations

import os
import sqlite3
import stat
from pathlib import Path

import pytest
from click.testing import CliRunner

from tcp import cli, config, storage


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_ensure_layout_creates_dirs_with_0700(home: Path) -> None:
    storage.ensure_layout()
    assert home.is_dir()
    assert _mode(home) == 0o700
    for sub in ("snapshots", "db", "logs"):
        p = home / sub
        assert p.is_dir(), p
        assert _mode(p) == 0o700, (p, oct(_mode(p)))


def test_ensure_layout_is_idempotent_and_repairs_mode(home: Path) -> None:
    storage.ensure_layout()
    os.chmod(home, 0o755)
    storage.ensure_layout()
    assert _mode(home) == 0o700


def test_ensure_config_writes_default_with_0600(home: Path) -> None:
    path = config.ensure_config()
    assert path.exists()
    assert _mode(path) == 0o600
    text = path.read_text(encoding="utf-8")
    assert "[sampling]" in text
    assert "[llm]" in text


def test_load_config_returns_expected_shape(home: Path) -> None:
    cfg = config.load_config()
    assert cfg["sampling"]["interval_minutes"] == 10
    assert cfg["llm"]["host"] == "127.0.0.1"
    assert cfg["llm"]["port"] == 11434


def test_init_db_creates_migrations_table_with_0600(home: Path) -> None:
    path = storage.init_db()
    assert path.exists()
    assert _mode(path) == 0o600
    conn = sqlite3.connect(path)
    try:
        rows = conn.execute("SELECT version FROM migrations").fetchall()
    finally:
        conn.close()
    assert ("0001_init",) in rows


def test_connect_returns_initialized_connection(home: Path) -> None:
    conn = storage.connect()
    try:
        rows = conn.execute("SELECT version FROM migrations").fetchall()
        fk = conn.execute("PRAGMA foreign_keys").fetchone()
    finally:
        conn.close()
    assert ("0001_init",) in rows
    assert fk[0] == 1
    assert _mode(storage.db_path()) == 0o600


def test_status_command_bootstraps_layout(home: Path) -> None:
    assert not home.exists()
    runner = CliRunner()
    result = runner.invoke(cli.main, ["status"])
    assert result.exit_code == 0, result.output
    assert home.exists()
    assert _mode(home) == 0o700
    assert _mode(home / "snapshots") == 0o700
    assert _mode(home / "db") == 0o700
    assert _mode(home / "logs") == 0o700
    assert _mode(home / "config.toml") == 0o600
    assert _mode(home / "db" / "tcp.db") == 0o600
    assert "tcp" in result.output
    assert "data root:" in result.output


def test_help_lists_all_subcommands() -> None:
    runner = CliRunner()
    result = runner.invoke(cli.main, ["--help"])
    assert result.exit_code == 0, result.output
    for name in ("sample", "ingest", "baseline", "analyze", "watch", "ask", "status"):
        assert name in result.output, (name, result.output)

