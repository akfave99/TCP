"""Replay stored anomalies through the alert sinks.

Used by ``tcp alerts replay`` to re-emit findings from the
``anomalies`` table (owned by T5) without re-running detection. The
table may not exist yet if T5 has not landed; this module degrades
gracefully in that case.
"""

from __future__ import annotations

import sqlite3
from tcp.secure_db import row_factory

from collections.abc import Iterable, Sequence
from typing import Any

from ..storage import connect
from .sinks import LogSink, MacNotificationSink, TerminalSink
from .types import Anomaly

_EXPECTED_COLUMNS = (
    "snapshot_id",
    "process_name",
    "pid",
    "rule",
    "severity",
    "score",
    "message",
)


def _row_to_anomaly(row: sqlite3.Row) -> Anomaly:
    keys = set(row.keys())
    def get(name: str, default: Any = None) -> Any:
        return row[name] if name in keys else default
    score = get("score")
    return Anomaly(
        snapshot_id=int(get("snapshot_id", 0) or 0),
        process_name=get("process_name"),
        pid=get("pid"),
        rule=str(get("rule", "") or ""),
        severity=str(get("severity", "info") or "info"),
        score=None if score is None else float(score),
        message=str(get("message", "") or ""),
    )


def fetch_anomalies(since: str | None = None) -> list[Anomaly]:
    """Return all anomalies, optionally filtered by ISO date/time string.

    Returns an empty list when the ``anomalies`` table is absent.
    """
    conn = connect()
    conn.row_factory = row_factory(conn)
    try:
        cur = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='anomalies'"
        )
        if cur.fetchone() is None:
            return []
        cols = [r[1] for r in conn.execute("PRAGMA table_info(anomalies)").fetchall()]
        sql = "SELECT * FROM anomalies"
        params: tuple[Any, ...] = ()
        if since and "created_at" in cols:
            sql += " WHERE created_at >= ?"
            params = (since,)
        elif since and "detected_at" in cols:
            sql += " WHERE detected_at >= ?"
            params = (since,)
        rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()
    return [_row_to_anomaly(r) for r in rows]


def emit_all(anomalies: Iterable[Anomaly], sinks: Sequence[Any]) -> int:
    """Route each anomaly through every sink. Returns the count emitted."""
    count = 0
    for a in anomalies:
        for s in sinks:
            s.emit(a)
        count += 1
    return count


def _resolve_notify_min() -> str:
    """Return the configured notification severity floor.

    Defaults to ``"alert"`` (emergencies only) if config cannot be read
    or the key is missing. Invalid values fall back to ``"alert"`` so a
    typo can never silently widen notifications.
    """
    try:
        from ..config import load_config

        cfg = load_config()
    except Exception:
        return "alert"
    raw = (cfg.get("alert") or {}).get("notify_min_severity", "alert")
    if not isinstance(raw, str):
        return "alert"
    return raw if raw in {"info", "warn", "alert"} else "alert"


def build_sinks(notify: bool, log: bool) -> list[Any]:
    """Standard sink list — terminal is always on; notify/log are opt-in.

    When ``notify`` is enabled the ``MacNotificationSink`` is constructed
    with the configured ``[alert].notify_min_severity`` floor.
    """
    sinks: list[Any] = [TerminalSink()]
    if notify:
        sinks.append(MacNotificationSink(min_severity=_resolve_notify_min()))
    if log:
        sinks.append(LogSink())
    return sinks


def replay_since(since: str | None, notify: bool, log: bool) -> int:
    """Public entry point for the ``alerts replay`` CLI."""
    anomalies = fetch_anomalies(since)
    return emit_all(anomalies, build_sinks(notify=notify, log=log))

