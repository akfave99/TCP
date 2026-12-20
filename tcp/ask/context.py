"""Gather a small, redacted context block for the local LLM.

Reads exclusively from the local SQLite database. Every string that
will end up in the prompt is passed through :func:`_redact_prompt` so
no usernames or hostnames leak out of the process.
"""

from __future__ import annotations

import sqlite3

from tcp.secure_db import row_factory

from ..storage import connect, ensure_schema
from .prompt import _redact_prompt


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    cur = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
        (name,),
    )
    return cur.fetchone() is not None


def _latest_snapshot(conn: sqlite3.Connection) -> sqlite3.Row | None:
    row = conn.execute(
        "SELECT id, source, captured_at, row_count FROM snapshots"
        " ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return row


def _snapshot_summary(conn: sqlite3.Connection) -> list[str]:
    lines: list[str] = ["## latest snapshot"]
    latest = _latest_snapshot(conn)
    if latest is None:
        lines.append("(no snapshots ingested yet)")
        return lines
    lines.append(
        f"id={latest['id']} source={latest['source']} "
        f"captured_at={latest['captured_at']} rows={latest['row_count']}"
    )
    counts = conn.execute(
        "SELECT source, COUNT(*) AS n FROM snapshots GROUP BY source"
    ).fetchall()
    if counts:
        parts = [f"{r['source']}={r['n']}" for r in counts]
        lines.append("snapshots by source: " + ", ".join(parts))
    return lines


def _top_processes(conn: sqlite3.Connection, snapshot_id: int) -> list[str]:
    rows = conn.execute(
        "SELECT name, pid, user, mem_bytes, cpu_pct, threads"
        "  FROM processes WHERE snapshot_id = ?"
        "  ORDER BY COALESCE(mem_bytes, 0) DESC LIMIT 10",
        (snapshot_id,),
    ).fetchall()
    lines = ["## top 10 processes by memory (latest snapshot)"]
    if not rows:
        lines.append("(no process rows)")
        return lines
    lines.append("name | pid | user | mem_mb | cpu_pct | threads")
    for r in rows:
        mem_mb = (r["mem_bytes"] or 0) / (1024 * 1024)
        name = _redact_prompt(r["name"] or "?")
        user = _redact_prompt(r["user"] or "?")
        cpu = "n/a" if r["cpu_pct"] is None else f"{float(r['cpu_pct']):.1f}"
        threads = "n/a" if r["threads"] is None else str(int(r["threads"]))
        lines.append(f"{name} | {r['pid']} | {user} | {mem_mb:.1f} | {cpu} | {threads}")
    return lines


def _recent_anomalies(conn: sqlite3.Connection) -> list[str]:
    lines = ["## latest 20 anomalies"]
    if not _table_exists(conn, "anomalies"):
        lines.append("(anomalies table missing)")
        return lines
    rows = conn.execute(
        "SELECT process_name, pid, rule, severity, score, message, detected_at"
        "  FROM anomalies ORDER BY id DESC LIMIT 20"
    ).fetchall()
    if not rows:
        lines.append("(no anomalies recorded)")
        return lines
    lines.append("severity | rule | process | pid | message")
    for r in rows:
        name = _redact_prompt(r["process_name"] or "?")
        msg = _redact_prompt(r["message"] or "")
        lines.append(
            f"{r['severity']} | {r['rule']} | {name} | {r['pid']} | {msg}"
        )
    return lines


def _baselines_for(conn: sqlite3.Connection, names: list[str]) -> list[str]:
    if not names:
        return []
    placeholders = ",".join("?" for _ in names)
    rows = conn.execute(
        f"SELECT process_name, source, metric, mean, stddev, p50, p95, sample_count"
        f"  FROM baselines WHERE process_name IN ({placeholders})",
        names,
    ).fetchall()
    if not rows:
        return []
    lines = ["## matching baselines"]
    lines.append("process | source | metric | mean | stddev | p95 | n")
    for r in rows:
        name = _redact_prompt(r["process_name"] or "?")
        mean = "n/a" if r["mean"] is None else f"{float(r['mean']):.2f}"
        sd = "n/a" if r["stddev"] is None else f"{float(r['stddev']):.2f}"
        p95 = "n/a" if r["p95"] is None else f"{float(r['p95']):.2f}"
        lines.append(
            f"{name} | {r['source']} | {r['metric']} | {mean} | {sd} | {p95} "
            f"| {int(r['sample_count'])}"
        )
    return lines


def _candidate_process_names(conn: sqlite3.Connection, question: str) -> list[str]:
    if not question:
        return []
    rows = conn.execute(
        "SELECT DISTINCT process_name FROM baselines WHERE process_name IS NOT NULL"
    ).fetchall()
    q = question.lower()
    matches: list[str] = []
    for r in rows:
        name = r[0]
        if isinstance(name, str) and name.lower() in q:
            matches.append(name)
    return matches[:10]


def build_context(question: str) -> str:
    """Assemble the redacted context block to feed the LLM."""
    conn = connect()
    conn.row_factory = row_factory(conn)
    try:
        ensure_schema(conn)
        sections: list[list[str]] = []
        sections.append(_snapshot_summary(conn))
        latest = _latest_snapshot(conn)
        if latest is not None:
            sections.append(_top_processes(conn, int(latest["id"])))
        sections.append(_recent_anomalies(conn))
        names = _candidate_process_names(conn, question)
        bl = _baselines_for(conn, names)
        if bl:
            sections.append(bl)
    finally:
        conn.close()
    return _redact_prompt("\n".join("\n".join(s) for s in sections))

