"""Filesystem layout and SQLite initialization for TCP.

All artifacts live under a single root directory (default ``~/.tcp``).
Directories are created with mode 0700, files with mode 0600. The root may
be overridden via the ``TCP_HOME`` environment variable, primarily for
tests.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from ._env import getenv as _getenv
from .secure_db import open_database, row_factory, resolve_db_path

DIR_MODE = 0o700
FILE_MODE = 0o600

_SUBDIRS = ("snapshots", "db", "logs")


def data_dir() -> Path:
    """Return the TCP data root, honoring ``TCP_HOME``."""
    override = _getenv("TCP_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".tcp"


def snapshots_dir() -> Path:
    return data_dir() / "snapshots"


def db_dir() -> Path:
    return data_dir() / "db"


def logs_dir() -> Path:
    return data_dir() / "logs"


def db_path() -> Path:
    return resolve_db_path(data_dir())


def config_path() -> Path:
    return data_dir() / "config.toml"


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, DIR_MODE)


def ensure_layout() -> Path:
    """Create the data directory tree with secure permissions.

    Returns the data root path. Idempotent — re-applies 0700 on each call.
    """
    root = data_dir()
    _ensure_dir(root)
    for name in _SUBDIRS:
        _ensure_dir(root / name)
    return root


def secure_file(path: Path) -> None:
    """Apply 0600 to ``path`` if it exists."""
    if path.exists():
        os.chmod(path, FILE_MODE)


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create all TCP tables if missing. Idempotent.

    Owns the schema for the shared ``snapshots`` / ``processes`` tables
    (originally introduced by the RTF ingester in T2) and the
    ``baselines`` table (T4). Callers in ``tcp.ingest`` and
    ``tcp.sample`` re-export / import this function so there is a
    single source of truth for DDL.
    """
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS snapshots (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            source      TEXT    NOT NULL,
            captured_at TEXT    NOT NULL,
            host        TEXT    NOT NULL,
            row_count   INTEGER NOT NULL,
            sha256      TEXT    NOT NULL UNIQUE
        );
        CREATE TABLE IF NOT EXISTS processes (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            snapshot_id   INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
            pid           INTEGER,
            name          TEXT,
            user          TEXT,
            mem_bytes     INTEGER,
            cpu_pct       REAL,
            threads       INTEGER,
            ports         INTEGER,
            energy_impact REAL,
            parent_pid    INTEGER,
            raw_json      TEXT    NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_processes_snapshot
            ON processes(snapshot_id);
        CREATE INDEX IF NOT EXISTS idx_processes_pid
            ON processes(pid);
        CREATE TABLE IF NOT EXISTS baselines (
            process_name  TEXT    NOT NULL,
            source        TEXT    NOT NULL,
            metric        TEXT    NOT NULL,
            mean          REAL,
            stddev        REAL,
            p50           REAL,
            p95           REAL,
            sample_count  INTEGER NOT NULL,
            first_seen    TEXT,
            last_seen     TEXT,
            computed_at   TEXT    NOT NULL,
            PRIMARY KEY (process_name, source, metric)
        );
        CREATE INDEX IF NOT EXISTS idx_baselines_process
            ON baselines(process_name);
        CREATE TABLE IF NOT EXISTS anomalies (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            snapshot_id   INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
            process_name  TEXT,
            pid           INTEGER,
            rule          TEXT    NOT NULL,
            severity      TEXT    NOT NULL,
            score         REAL,
            message       TEXT    NOT NULL,
            detected_at   TEXT    NOT NULL,
            UNIQUE (snapshot_id, process_name, pid, rule)
        );
        CREATE INDEX IF NOT EXISTS idx_anomalies_snapshot
            ON anomalies(snapshot_id);
        CREATE INDEX IF NOT EXISTS idx_anomalies_rule
            ON anomalies(rule);
        """
    )
    conn.commit()


def init_db() -> Path:
    """Initialize the SQLite database with a hand-rolled migrations table.

    Creates ``db/tcp.db`` if missing and records an initial migration
    so future tasks can layer schemas on top.
    """
    ensure_layout()
    path = db_path()
    new_file = not path.exists()
    conn = open_database(path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS migrations ("
            "  version TEXT PRIMARY KEY,"
            "  applied_at TEXT NOT NULL DEFAULT (datetime('now'))"
            ")"
        )
        conn.execute(
            "INSERT OR IGNORE INTO migrations (version) VALUES (?)",
            ("0001_init",),
        )
        conn.commit()
    finally:
        conn.close()
    secure_file(path)
    _ = new_file
    return path


def connect() -> sqlite3.Connection:
    """Return a sqlite3 connection to the TCP DB.

    Ensures the data layout exists and the database has been initialized
    (migrations table present) before returning. Re-applies 0600 to the
    DB file on each call. Callers own closing the connection.
    """
    init_db()
    conn = open_database(db_path())
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

