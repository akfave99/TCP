#!/usr/bin/env python3
"""SharkHelper — correlate TCP flagged entries with Wireshark pcaps.

Read-only. Walks ``--pcap-dir`` for ``*.pcap`` / ``*.pcapng`` files,
runs ``tshark -r FILE -T fields -e frame.time_epoch`` against each,
and counts how many frames fall within ``±--window-seconds`` of each
flagged entry's resolved ``captured_at``.

This helper does not read process metadata, so its match is time-window only. A
non-zero ``evidence_count`` means "packets were captured during the
same window," not "this process made those packets." That distinction
is preserved in the persisted record so downstream readers do not
overstate the evidence.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _correlate_common import (  # noqa: E402
    build_argparser,
    correlate_by_time,
    filter_by_since,
    iso_now,
    load_flagged,
    resolve_snapshot_times,
    tshark_frame_epochs,
    write_correlation,
)

SOURCE = "wireshark"
PCAP_GLOBS = ("*.pcap", "*.pcapng")


def _gather_epochs(pcap_dir: Path) -> tuple[list[float], list[str]]:
    """Run tshark across every pcap under ``pcap_dir`` (non-recursive)."""
    if not pcap_dir.exists() or not pcap_dir.is_dir():
        raise FileNotFoundError(f"--pcap-dir not a directory: {pcap_dir}")
    files: list[Path] = []
    for pattern in PCAP_GLOBS:
        files.extend(sorted(pcap_dir.glob(pattern)))
    if not files:
        raise FileNotFoundError(f"no .pcap or .pcapng files in {pcap_dir}")
    epochs: list[float] = []
    errors: list[str] = []
    for f in files:
        try:
            epochs.extend(tshark_frame_epochs(f))
        except (RuntimeError, FileNotFoundError) as exc:
            errors.append(f"{f.name}: {exc}")
    return epochs, errors


def main(argv: list[str] | None = None) -> int:
    args = build_argparser("shark_helper", require_pcap_dir=True).parse_args(argv)
    flagged = resolve_snapshot_times(
        load_flagged(args.alerts_path, include_info=args.all),
        args.db_path,
    )
    flagged = filter_by_since(flagged, args.since)
    if not flagged:
        print(f"{SOURCE}: no flagged entries in window", file=sys.stderr)
        return 0
    try:
        epochs, errors = _gather_epochs(args.pcap_dir)
    except FileNotFoundError as exc:
        print(f"{SOURCE}: {exc}", file=sys.stderr)
        return 2
    for err in errors:
        print(f"{SOURCE}: tshark error: {err}", file=sys.stderr)
    if errors:
        print(f"{SOURCE}: incomplete capture analysis; no correlations written", file=sys.stderr)
        return 2
    counts = correlate_by_time(flagged, epochs, window_seconds=args.window_seconds)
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
            "note": "time-window only; this helper does not read process metadata",
        }
        print(
            f"[{SOURCE}] line={fe.line_no} proc={fe.process_name or '?'} "
            f"matched={n > 0} frames={n}"
        )
        if not args.dry_run:
            write_correlation(args.output, record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

