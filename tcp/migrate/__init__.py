"""Non-destructive migration from pre-T17a ``~/.spyshoot`` to ``~/.tcp``.

Copies the legacy data tree to the new location, renaming the SQLite DB
file from ``spyshoot.db`` to ``tcp.db``. The legacy tree is left
intact until the user explicitly opts in via ``tcp migrate --cleanup``
(opt-in deletion is deferred to a follow-up turn — 17a never deletes).
"""

from __future__ import annotations

from .runner import MigrationResult, run_migration

__all__ = ["MigrationResult", "run_migration"]

