"""Idempotent data-dir migration from ``~/.spyshoot`` to ``~/.tcp``.

The migration is non-destructive: the legacy tree under ``~/.spyshoot``
is preserved verbatim. Re-running the migrate command after a successful
pass is a no-op (every copy step skips existing destination files).

The DB file is renamed from ``spyshoot.db`` to ``tcp.db`` as part
of the copy. Schema is unchanged — 17a is a pure rename; SQLCipher
arrives in 17b.

Cleanup (deleting the legacy tree) is opt-in via the CLI ``--cleanup``
flag and is intentionally NOT executed during 17a so users can roll
back by pointing ``TCP_HOME`` back at ``~/.spyshoot``.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from ..storage import DIR_MODE, FILE_MODE

LEGACY_DIR_NAME = ".spyshoot"
NEW_DIR_NAME = ".tcp"
LEGACY_DB_FILENAME = "spyshoot.db"
NEW_DB_FILENAME = "tcp.db"


@dataclass
class MigrationResult:
    legacy_root: Path
    new_root: Path
    legacy_present: bool
    new_root_existed: bool
    files_copied: int = 0
    files_skipped: int = 0
    db_renamed: bool = False
    cleanup_performed: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.legacy_present and (
            self.files_copied > 0 or self.files_skipped > 0
        )

    def describe(self) -> str:
        if not self.legacy_present:
            return f"no legacy data at {self.legacy_root} — nothing to migrate"
        parts = [
            f"copied {self.files_copied}, skipped {self.files_skipped}",
            f"db_renamed={self.db_renamed}",
        ]
        if self.cleanup_performed:
            parts.append("cleanup=performed")
        return "; ".join(parts)


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, DIR_MODE)
    except OSError:
        pass


def _copy_file(src: Path, dst: Path) -> bool:
    """Copy ``src`` to ``dst`` if ``dst`` is missing. Returns True if copied."""
    if dst.exists():
        return False
    _ensure_dir(dst.parent)
    shutil.copy2(src, dst)
    try:
        os.chmod(dst, FILE_MODE)
    except OSError:
        pass
    return True


def _rename_db(name: str) -> str:
    if name == LEGACY_DB_FILENAME:
        return NEW_DB_FILENAME
    return name


def run_migration(
    *,
    home: Path | None = None,
    cleanup: bool = False,
) -> MigrationResult:
    """Copy ``~/.spyshoot`` → ``~/.tcp`` if the legacy dir exists.

    Idempotent: skips files that already exist at the destination.
    Non-destructive unless ``cleanup=True`` is passed.
    """
    home = home if home is not None else Path.home()
    legacy_root = home / LEGACY_DIR_NAME
    new_root = home / NEW_DIR_NAME
    result = MigrationResult(
        legacy_root=legacy_root,
        new_root=new_root,
        legacy_present=legacy_root.exists(),
        new_root_existed=new_root.exists(),
    )
    if not result.legacy_present:
        return result

    _ensure_dir(new_root)
    for src in legacy_root.rglob("*"):
        rel = src.relative_to(legacy_root)
        # Rename the SQLite DB file as part of the copy.
        parts = list(rel.parts)
        if parts and parts[-1] == LEGACY_DB_FILENAME:
            parts[-1] = NEW_DB_FILENAME
            result.db_renamed = True
        dst = new_root.joinpath(*parts)
        if src.is_dir():
            _ensure_dir(dst)
            continue
        if src.is_symlink():
            result.notes.append(f"skipped symlink {rel}")
            continue
        if _copy_file(src, dst):
            result.files_copied += 1
        else:
            result.files_skipped += 1

    if cleanup and result.ok:
        shutil.rmtree(legacy_root, ignore_errors=True)
        result.cleanup_performed = True
        result.notes.append(f"removed {legacy_root}")

    return result

