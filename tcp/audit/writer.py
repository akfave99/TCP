"""Append-only writer for the hash-chained ``audit.jsonl``."""

from __future__ import annotations

import datetime as _dt
import fcntl
import hashlib
import json
import os
import sys
from pathlib import Path

from ..storage import FILE_MODE, ensure_layout, logs_dir, secure_file

AUDIT_FILENAME = "audit.jsonl"
AUDIT_LOCK_FILENAME = "audit.jsonl.lock"
ZERO_HASH = "0" * 64

# Whitelisted keys (in stable order) that participate in the canonical
# hash input alongside the previous entry's hash. ``prev_hash`` and
# ``self_hash`` are explicitly excluded.
_HASHED_KEYS = (
    "ts_utc", "seq", "cmd", "argv_sha256", "pid", "user_sha256",
    "integrity_ok", "integrity_mode", "note",
)


def audit_path() -> Path:
    return logs_dir() / AUDIT_FILENAME


def _lock_path() -> Path:
    return logs_dir() / AUDIT_LOCK_FILENAME


def canonical_json(obj: dict) -> bytes:
    """Stable bytes for a dict: sorted keys, no extra whitespace."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _argv_sha256(argv: list[str] | None = None) -> str:
    args = argv if argv is not None else sys.argv[1:]
    return _sha256_hex(" ".join(args).encode("utf-8"))


def _user_sha256() -> str:
    user = os.environ.get("USER") or os.environ.get("LOGNAME") or ""
    return _sha256_hex(user.encode("utf-8"))


def _read_last_entry(path: Path) -> tuple[int, str]:
    """Return ``(last_seq, last_self_hash)`` or ``(0, ZERO_HASH)`` if new."""
    if not path.exists() or path.stat().st_size == 0:
        return 0, ZERO_HASH
    last_line = ""
    with open(path, "rb") as f:
        for raw in f:
            line = raw.decode("utf-8", errors="replace").strip()
            if line:
                last_line = line
    if not last_line:
        return 0, ZERO_HASH
    try:
        obj = json.loads(last_line)
        return int(obj.get("seq") or 0), str(obj.get("self_hash") or ZERO_HASH)
    except (json.JSONDecodeError, ValueError):
        return 0, ZERO_HASH


def append_entry(
    cmd: str,
    *,
    integrity_ok: bool,
    integrity_mode: str = "enforce",
    note: str | None = None,
    argv: list[str] | None = None,
    now: _dt.datetime | None = None,
) -> dict:
    """Append a single chained entry and return the written record."""
    ensure_layout()
    path = audit_path()
    lock = _lock_path()
    lock.parent.mkdir(parents=True, exist_ok=True)
    if not lock.exists():
        lock.touch()
    os.chmod(lock, FILE_MODE)

    ts = (now or _dt.datetime.now(_dt.UTC)).isoformat(timespec="seconds")
    record: dict[str, object] = {
        "ts_utc": ts,
        "seq": 0,
        "cmd": cmd,
        "argv_sha256": _argv_sha256(argv),
        "pid": int(os.getpid()),
        "user_sha256": _user_sha256(),
        "integrity_ok": bool(integrity_ok),
        "integrity_mode": integrity_mode,
        "note": note or "",
    }

    with open(lock, "r+b") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            last_seq, prev_hash = _read_last_entry(path)
            record["seq"] = last_seq + 1
            hashed = {k: record[k] for k in _HASHED_KEYS}
            self_hash = _sha256_hex(prev_hash.encode("ascii") + canonical_json(hashed))
            record["prev_hash"] = prev_hash
            record["self_hash"] = self_hash
            line = json.dumps(record, sort_keys=True, separators=(",", ":"))
            with open(path, "a", encoding="utf-8") as out:
                out.write(line + "\n")
            secure_file(path)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    return record


def log_invocation(
    cmd: str,
    *,
    integrity_ok: bool,
    integrity_mode: str,
    enabled: bool = True,
    note: str | None = None,
) -> dict | None:
    """High-level helper used by the CLI group callback."""
    if not enabled:
        return None
    try:
        return append_entry(
            cmd, integrity_ok=integrity_ok,
            integrity_mode=integrity_mode, note=note,
        )
    except OSError:
        return None

