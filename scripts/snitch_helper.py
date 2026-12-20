#!/usr/bin/env python3
"""SnitchHelper — correlate TCP flagged entries with Little Snitch logs.

Read-only. Reads ``~/.tcp/logs/alerts.jsonl``, resolves each
entry's ``captured_at`` from the TCP SQLite DB, queries
``log show --predicate 'subsystem CONTAINS "at.obdev.LittleSnitch"'``,
and appends one ``{matched, evidence_count, source}`` record per
flagged entry to ``~/.tcp/logs/correlations.jsonl``.
"""

from __future__ import annotations

import csv
from contextlib import nullcontext
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _correlate_common import (  # noqa: E402
    build_argparser,
    LogEvent,
    correlate_by_name_and_time,
    filter_by_since,
    iso_now,
    load_flagged,
    parse_log_show_ndjson,
    query_log_show,
    resolve_snapshot_times,
    write_correlation,
)

SOURCE = "little_snitch"
SUBSYSTEM = "at.obdev.LittleSnitch"


def traffic_events(path: Path) -> list[LogEvent]:
    """Use Little Snitch traffic CSV interval starts and executable basenames.

    This is a time/name association, not proof that a specific finding was
    caused by a connection. Missing dates or executable names are omitted.
    Naive timestamps use the Mac's local timezone.
    """
    events = []
    skipped = 0
    stream = nullcontext(sys.stdin) if str(path) == "-" else path.open(newline="", encoding="utf-8-sig")
    with stream as f:
        reader = csv.DictReader(f)
        fields = set(reader.fieldnames or ())
        if not {"date", "connectingExecutable"}.issubset(fields):
            raise ValueError("not a Little Snitch traffic CSV: missing required columns")
        for row in reader:
            try:
                when = datetime.fromisoformat((row.get("date") or "").replace("Z", "+00:00"))
                when = when.astimezone(timezone.utc)
            except ValueError:
                skipped += 1
                continue
            names = set()
            for key in ("connectingExecutable", "parentAppExecutable"):
                name = (row.get(key) or "").strip().rstrip("/").rsplit("/", 1)[-1]
                if name:
                    names.add(name)
            if not names:
                skipped += 1
            events.extend(LogEvent(time=when, process_name=name) for name in names)
    if skipped:
        print(f"little_snitch: skipped {skipped} CSV rows with invalid dates or missing executable names", file=sys.stderr)
    return events


def main(argv: list[str] | None = None) -> int:
    parser = build_argparser("snitch_helper", require_pcap_dir=False)
    parser.add_argument("--traffic-csv", type=Path,
                        help="Little Snitch log-traffic CSV, or - for stdin; match interval starts and executable names")
    args = parser.parse_args(argv)
    flagged = resolve_snapshot_times(
        load_flagged(args.alerts_path, include_info=args.all),
        args.db_path,
    )
    flagged = filter_by_since(flagged, args.since)
    if not flagged:
        print(f"{SOURCE}: no flagged entries in window", file=sys.stderr)
        return 0
    try:
        events = (traffic_events(args.traffic_csv) if args.traffic_csv
                  else parse_log_show_ndjson(query_log_show(SUBSYSTEM, args.since)))
    except (OSError, RuntimeError, ValueError, csv.Error) as exc:
        print(f"{SOURCE}: log query failed: {exc}", file=sys.stderr)
        return 2
    counts = correlate_by_name_and_time(
        flagged, events, window_seconds=args.window_seconds,
    )
    decided_at = iso_now()
    for fe in flagged:
        n = counts.get(fe.line_no, 0)
        record = {
            "decided_at": decided_at,
            "source": SOURCE,
            "evidence_type": "traffic_csv_interval_start" if args.traffic_csv else "unified_log_diagnostic",
            "alerts_line_no": fe.line_no,
            "snapshot_id": fe.snapshot_id,
            "process_name": fe.process_name,
            "severity": fe.severity,
            "window_seconds": args.window_seconds,
            "matched": n > 0,
            "evidence_count": n,
        }
        print(
            f"[{SOURCE}] line={fe.line_no} proc={fe.process_name or '?'} "
            f"matched={n > 0} count={n}"
        )
        if not args.dry_run:
            write_correlation(args.output, record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

