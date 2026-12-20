"""Build per-(process_name, source, metric) baselines from snapshots.

Reads all rows from ``processes`` joined to ``snapshots`` and produces a
single upserted row per (process_name, source, metric) into the
``baselines`` table. NULL columns are tolerated by filtering them out of
the per-metric value list; sources are kept separate because the RTF
ingester and psutil sampler report different columns.

Privacy: ``build`` logs aggregate counts only; full process names are
emitted exclusively by ``baseline show <name>``.
"""

from __future__ import annotations

import sqlite3
import statistics
from tcp.secure_db import row_factory

from collections import defaultdict
from datetime import UTC, datetime

import click

from ..config import load_config
from ..storage import connect, ensure_schema

METRICS = ("mem_mb", "cpu_pct", "threads")
DEFAULT_MIN_SAMPLES = 3


def _metric_value(row: sqlite3.Row, metric: str):
    if metric == "mem_mb":
        b = row["mem_bytes"]
        return None if b is None else b / (1024 * 1024)
    return row[metric]


def _load_min_samples() -> int:
    try:
        cfg = load_config()
    except Exception:
        return DEFAULT_MIN_SAMPLES
    section = cfg.get("baseline") or {}
    try:
        return max(1, int(section.get("min_samples", DEFAULT_MIN_SAMPLES)))
    except (TypeError, ValueError):
        return DEFAULT_MIN_SAMPLES


def _percentile(sorted_vals: list[float], q: float) -> float | None:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (q / 100.0) * (len(sorted_vals) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = pos - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def build(
    conn: sqlite3.Connection | None = None,
    *,
    min_samples: int | None = None,
) -> dict:
    """Recompute baselines for every (process_name, source, metric) group.

    Idempotent: existing rows are upserted on the (process_name, source,
    metric) primary key. Returns a dict with aggregate counters; never
    includes process names so the result is safe to log.
    """
    if min_samples is None:
        min_samples = _load_min_samples()

    owns = conn is None
    if owns:
        conn = connect()
    try:
        ensure_schema(conn)
        conn.row_factory = row_factory(conn)
        cur = conn.execute(
            "SELECT p.name        AS name,"
            "       s.source      AS source,"
            "       s.captured_at AS captured_at,"
            "       p.mem_bytes   AS mem_bytes,"
            "       p.cpu_pct     AS cpu_pct,"
            "       p.threads     AS threads"
            "  FROM processes p"
            "  JOIN snapshots s ON s.id = p.snapshot_id"
            " WHERE p.name IS NOT NULL"
        )

        groups: dict[tuple[str, str, str], dict] = defaultdict(
            lambda: {"values": [], "first_seen": None, "last_seen": None}
        )
        for r in cur:
            captured_at = r["captured_at"]
            for metric in METRICS:
                v = _metric_value(r, metric)
                g = groups[(r["name"], r["source"], metric)]
                if v is not None:
                    g["values"].append(float(v))
                if captured_at is not None:
                    if g["first_seen"] is None or captured_at < g["first_seen"]:
                        g["first_seen"] = captured_at
                    if g["last_seen"] is None or captured_at > g["last_seen"]:
                        g["last_seen"] = captured_at

        now = (
            datetime.now(UTC)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
        upserts: list[tuple] = []
        skipped = 0
        for (name, source, metric), g in groups.items():
            vals: list[float] = g["values"]
            n = len(vals)
            if n < min_samples:
                skipped += 1
                continue
            mean = statistics.fmean(vals)
            stddev = statistics.pstdev(vals) if n >= 2 else None
            ordered = sorted(vals)
            p50 = _percentile(ordered, 50)
            p95 = _percentile(ordered, 95)
            upserts.append(
                (name, source, metric, mean, stddev, p50, p95, n,
                 g["first_seen"], g["last_seen"], now)
            )

        conn.executemany(
            "INSERT INTO baselines"
            " (process_name, source, metric, mean, stddev, p50, p95,"
            "  sample_count, first_seen, last_seen, computed_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(process_name, source, metric) DO UPDATE SET"
            "   mean         = excluded.mean,"
            "   stddev       = excluded.stddev,"
            "   p50          = excluded.p50,"
            "   p95          = excluded.p95,"
            "   sample_count = excluded.sample_count,"
            "   first_seen   = excluded.first_seen,"
            "   last_seen    = excluded.last_seen,"
            "   computed_at  = excluded.computed_at",
            upserts,
        )
        conn.commit()
        total = conn.execute("SELECT COUNT(*) FROM baselines").fetchone()[0]
        return {
            "groups_seen": len(groups),
            "rows_upserted": len(upserts),
            "rows_skipped_min_samples": skipped,
            "min_samples": min_samples,
            "total_baseline_rows": int(total),
        }
    finally:
        if owns:
            conn.close()


def _fmt(v) -> str:
    if v is None:
        return "n/a"
    if abs(v) >= 1000:
        return f"{v:.0f}"
    return f"{v:.3f}"


@click.group("baseline")
@click.pass_context
def baseline(ctx: click.Context) -> None:
    """Build and inspect per-process baselines."""
    from ..cli import refine_cmd_path

    refine_cmd_path(ctx, ctx.invoked_subcommand or "")


@baseline.command("build")
@click.option(
    "--min-samples",
    type=int,
    default=None,
    help="Override baseline.min_samples from config.",
)
def baseline_build(min_samples: int | None) -> None:
    """Recompute baselines from all ingested snapshots."""
    result = build(min_samples=min_samples)
    click.echo(
        f"baseline build: upserted {result['rows_upserted']} rows, "
        f"skipped {result['rows_skipped_min_samples']} groups below "
        f"min_samples={result['min_samples']}; "
        f"total rows now {result['total_baseline_rows']}."
    )


@baseline.command("show")
@click.argument("process_name")
def baseline_show(process_name: str) -> None:
    """Print baseline rows for a single process name."""
    conn = connect()
    try:
        ensure_schema(conn)
        rows = conn.execute(
            "SELECT source, metric, mean, stddev, p50, p95, sample_count,"
            "       first_seen, last_seen, computed_at"
            "  FROM baselines"
            " WHERE process_name = ?"
            " ORDER BY source, metric",
            (process_name,),
        ).fetchall()
    finally:
        conn.close()

    if not rows:
        click.echo(f"no baseline rows for {process_name!r}")
        return

    click.echo(f"baselines for {process_name}:")
    header = (
        f"  {'source':<22} {'metric':<8} {'n':>4}  "
        f"{'mean':>12} {'stddev':>12} {'p50':>12} {'p95':>12}  "
        f"{'first_seen':<20} {'last_seen':<20}"
    )
    click.echo(header)
    for source, metric, mean, stddev, p50, p95, n, first, last, _computed in rows:
        click.echo(
            f"  {source:<22} {metric:<8} {n:>4}  "
            f"{_fmt(mean):>12} {_fmt(stddev):>12} "
            f"{_fmt(p50):>12} {_fmt(p95):>12}  "
            f"{(first or '-'):<20} {(last or '-'):<20}"
        )

