"""Storage primitives for the self-sampler.

Kept private to the sample subpackage. Schema is owned by
``tcp.storage.ensure_schema``; we call that to guarantee a single
source of truth for the shared ``snapshots`` / ``processes`` tables.
File and directory modes are enforced to satisfy the privacy invariant
(0700 on dirs, 0600 on files) on every write.
"""

from __future__ import annotations

import gzip
import json
import os
import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path

from tcp.storage import ensure_schema as _ensure_shared_schema
from tcp.secure_db import open_database

DIR_MODE = 0o700
FILE_MODE = 0o600

PROCESS_COLUMNS = (
    "snapshot_id",
    "pid",
    "name",
    "user",
    "mem_bytes",
    "cpu_pct",
    "threads",
    "ports",
    "energy_impact",
    "parent_pid",
    "raw_json",
)


def ensure_secure_dir(path: Path) -> Path:
    """Create ``path`` (and parents) with mode 0700, enforcing the mode if it already exists."""
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, DIR_MODE)
    return path


def write_secure_file(path: Path, payload: bytes) -> Path:
    """Write ``payload`` to ``path`` atomically with mode 0600."""
    ensure_secure_dir(path.parent)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, FILE_MODE)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
    except Exception:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        raise
    os.chmod(tmp, FILE_MODE)
    os.replace(tmp, path)
    os.chmod(path, FILE_MODE)
    return path


def write_jsonl_gz(
    path: Path,
    meta: Mapping[str, object],
    rows: Iterable[Mapping[str, object]],
) -> Path:
    """Write a compressed JSONL file with a metadata header line followed by row lines."""
    buf = bytearray()
    buf.extend(json.dumps({"_type": "snapshot_meta", **meta}, sort_keys=True).encode("utf-8"))
    buf.append(0x0A)
    for row in rows:
        buf.extend(json.dumps({"_type": "process", **dict(row)}, sort_keys=True).encode("utf-8"))
        buf.append(0x0A)
    compressed = gzip.compress(bytes(buf), mtime=0)
    return write_secure_file(path, compressed)


def open_db(db_path: Path) -> sqlite3.Connection:
    """Open the SQLite DB and ensure shared tables exist. Enforces 0600 on the DB file."""
    ensure_secure_dir(db_path.parent)
    existed = db_path.exists()
    conn = open_database(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    _ensure_shared_schema(conn)
    if not existed:
        try:
            os.chmod(db_path, FILE_MODE)
        except FileNotFoundError:
            pass
    return conn


def insert_snapshot(
    conn: sqlite3.Connection,
    *,
    source: str,
    captured_at: str,
    host: str,
    row_count: int,
    sha256: str,
) -> int:
    cur = conn.execute(
        "INSERT INTO snapshots (source, captured_at, host, row_count, sha256)"
        " VALUES (?, ?, ?, ?, ?)",
        (source, captured_at, host, row_count, sha256),
    )
    return int(cur.lastrowid)


def insert_processes(
    conn: sqlite3.Connection,
    snapshot_id: int,
    rows: Iterable[Mapping[str, object]],
) -> int:
    placeholders = ", ".join(["?"] * len(PROCESS_COLUMNS))
    sql = f"INSERT INTO processes ({', '.join(PROCESS_COLUMNS)}) VALUES ({placeholders})"
    payload = [
        (
            snapshot_id,
            r.get("pid"),
            r.get("name"),
            r.get("user"),
            r.get("mem_bytes"),
            r.get("cpu_pct"),
            r.get("threads"),
            r.get("ports"),
            r.get("energy_impact"),
            r.get("parent_pid"),
            r.get("raw_json"),
        )
        for r in rows
    ]
    conn.executemany(sql, payload)
    return len(payload)

