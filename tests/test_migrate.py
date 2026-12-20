"""Tests for the ``tcp migrate`` data-dir rename (T17a)."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from tcp import cli
from tcp.migrate.runner import (
    LEGACY_DB_FILENAME,
    NEW_DB_FILENAME,
    run_migration,
)


def _seed_legacy(home: Path) -> Path:
    legacy = home / ".spyshoot"
    (legacy / "db").mkdir(parents=True)
    (legacy / "db" / LEGACY_DB_FILENAME).write_bytes(b"fake-sqlite")
    (legacy / "logs").mkdir()
    (legacy / "logs" / "alerts.jsonl").write_text("{\"sev\":\"warn\"}\n")
    (legacy / "config.toml").write_text("# config\n")
    return legacy


def test_migrate_copies_and_renames_db(tmp_path: Path) -> None:
    legacy = _seed_legacy(tmp_path)
    result = run_migration(home=tmp_path)
    new_root = tmp_path / ".tcp"
    assert result.ok
    assert result.db_renamed is True
    assert result.files_copied >= 3
    assert (new_root / "db" / NEW_DB_FILENAME).read_bytes() == b"fake-sqlite"
    assert (new_root / "logs" / "alerts.jsonl").exists()
    assert (new_root / "config.toml").exists()
    # Non-destructive: legacy tree must still be present.
    assert (legacy / "db" / LEGACY_DB_FILENAME).exists()


def test_migrate_is_idempotent(tmp_path: Path) -> None:
    _seed_legacy(tmp_path)
    first = run_migration(home=tmp_path)
    second = run_migration(home=tmp_path)
    assert first.files_copied >= 3
    # Second run skips every file already at the destination.
    assert second.files_copied == 0
    assert second.files_skipped >= 3
    assert second.legacy_present is True


def test_migrate_noop_when_legacy_absent(tmp_path: Path) -> None:
    result = run_migration(home=tmp_path)
    assert not result.legacy_present
    assert "nothing to migrate" in result.describe()


def test_migrate_cli_dry_run_does_not_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_legacy(tmp_path)
    monkeypatch.setattr("pathlib.Path.home", staticmethod(lambda: tmp_path))
    # Point TCP_HOME at a throwaway so the CLI's preflight integrity
    # check (which calls data_dir()) doesn't touch the real home.
    monkeypatch.setenv("TCP_HOME", str(tmp_path / "scratch"))
    result = CliRunner().invoke(cli.main, ["migrate", "--dry-run"])
    assert result.exit_code == 0, result.output
    assert "would copy" in result.output
    assert not (tmp_path / ".tcp").exists()


def test_migrate_cleanup_removes_legacy_only_when_opted_in(tmp_path: Path) -> None:
    legacy = _seed_legacy(tmp_path)
    # Default run preserves the legacy tree.
    run_migration(home=tmp_path)
    assert legacy.exists()
    # Opt-in cleanup removes it.
    result = run_migration(home=tmp_path, cleanup=True)
    assert result.cleanup_performed is True
    assert not legacy.exists()

