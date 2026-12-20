"""Read-only access to existing TCP records for the desktop viewer."""
from __future__ import annotations

import json
from contextlib import closing
from pathlib import Path
from tcp.secure_db import open_database, row_factory


def read_findings(path: Path, limit: int = 500) -> list[dict]:
    if not path.is_file():
        raise FileNotFoundError(f"TCP database not found: {path}")
    with closing(open_database(path, readonly=True)) as conn:
        conn.row_factory = row_factory(conn)
        rows = conn.execute(
            "SELECT id, detected_at, process_name, pid, rule, severity, message "
            "FROM anomalies ORDER BY id DESC LIMIT ?", (min(max(limit, 1), 1000),)
        )
        return [dict(row) for row in rows]


def read_json_lines(path: Path, limit: int = 100) -> tuple[list[dict], int]:
    if not path.is_file():
        return [], 0
    from collections import deque
    lines = deque(maxlen=min(max(limit, 1), 1000))
    with path.open(encoding="utf-8") as f:
        lines.extend(f)
    records, invalid = [], 0
    for line in reversed(lines):
        try:
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError("not a JSON object")
            records.append(value)
        except (ValueError, json.JSONDecodeError):
            invalid += 1
    return records, invalid
