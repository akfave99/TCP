#!/usr/bin/env python3
"""MicHelper — correlate TCP flagged entries with Micro Snitch logs.

Read-only. Same shape as ``snitch_helper.py`` but targets the Micro
Snitch subsystem (``at.obdev.MicroSnitch``), which records microphone
and camera access events. Appends one record per flagged entry to
``~/.tcp/logs/correlations.jsonl``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _correlate_common import (  # noqa: E402
    build_argparser,
    correlate_by_name_and_time,
    filter_by_since,
    iso_now,
    load_flagged,
    parse_log_show_ndjson,
    query_log_show,
    resolve_snapshot_times,
    write_correlation,
)

SOURCE = "micro_snitch"
SUBSYSTEM = "at.obdev.MicroSnitch"


def main(argv: list[str] | None = None) -> int:
    args = build_argparser("mic_helper", require_pcap_dir=False).parse_args(argv)
    flagged = resolve_snapshot_times(
        load_flagged(args.alerts_path, include_info=args.all),
        args.db_path,
    )
    flagged = filter_by_since(flagged, args.since)
    if not flagged:
        print(f"{SOURCE}: no flagged entries in window", file=sys.stderr)
        return 0
    try:
        events = parse_log_show_ndjson(query_log_show(SUBSYSTEM, args.since))
    except (RuntimeError, FileNotFoundError) as exc:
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

