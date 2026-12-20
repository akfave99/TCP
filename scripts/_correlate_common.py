"""Shared helpers for the snitch / shark / mic correlation scripts.

These scripts live under ``scripts/`` on purpose: they read TCP's
flagged anomalies plus third-party local logs (Little Snitch,
Wireshark, Micro Snitch) and record which third-party tool, if any,
captured activity in the same time window. They are READ-ONLY, never
imported by the ``tcp`` package, never registered in the
integrity manifest, and never wired into ``tcp watch``.

Privacy: the persisted output records source labels, match booleans,
and evidence counts only — no IPs, ports, paths, cmdlines, or user
IDs. Anyone needing raw evidence re-runs ``log show`` / ``tshark``
themselves.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sqlite3
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

DIR_MODE = 0o700
FILE_MODE = 0o600
DEFAULT_WINDOW_SECONDS = 300


def default_home() -> Path:
    """Resolve the TCP data root for these stand-alone helpers.

    Reads ``TCP_HOME`` first, falling back to the legacy
    ``SPYSHOOT_HOME`` (the pre-T17a name) for one minor version. If
    neither env var is set and ``~/.tcp`` does not exist but
    the legacy ``~/.spyshoot`` does, the legacy directory is used so
    users mid-migration can still correlate against their existing
    alerts. The helpers stay under ``scripts/`` by design; they do
    not import from the ``tcp`` package.
    """
    override = os.environ.get("TCP_HOME") or os.environ.get("SPYSHOOT_HOME")
    if override:
        return Path(override).expanduser()
    new_root = Path.home() / ".tcp"
    if new_root.exists():
        return new_root
    legacy_root = Path.home() / ".spyshoot"
    if legacy_root.exists():
        return legacy_root
    return new_root


def default_alerts_path() -> Path:
    return default_home() / "logs" / "alerts.jsonl"


def default_db_path() -> Path:
    home = default_home()
    from tcp.secure_db import resolve_db_path
    new_db = resolve_db_path(home)
    if new_db.exists():
        return new_db
    legacy_db = home / "db" / "spyshoot.db"
    if legacy_db.exists():
        return legacy_db
    return new_db


def default_correlations_path() -> Path:
    return default_home() / "logs" / "correlations.jsonl"


@dataclass(frozen=True)
class FlaggedEntry:
    """One row from ``alerts.jsonl`` augmented with a resolved time."""

    line_no: int
    snapshot_id: int | None
    process_name: str | None
    pid: int | None
    rule: str | None
    severity: str
    captured_at: datetime | None


def parse_since(spec: str) -> int:
    """Parse ``24h`` / ``30m`` / ``3600s`` / ``2d`` into seconds."""
    m = re.fullmatch(r"\s*(\d+)\s*([smhd])\s*", spec.lower())
    if not m:
        raise argparse.ArgumentTypeError(
            f"invalid --since {spec!r}: expected forms like 24h, 30m, 3600s, 2d"
        )
    n, unit = int(m.group(1)), m.group(2)
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def parse_iso(s: str) -> datetime | None:
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def iso_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def load_flagged(path: Path, *, include_info: bool = False) -> list[FlaggedEntry]:
    """Read ``alerts.jsonl`` and return one entry per qualifying line.

    Severity ``info`` is skipped unless ``include_info=True``. Lines
    that do not parse as JSON are skipped. ``captured_at`` stays
    ``None``; call :func:`resolve_snapshot_times` next to populate it.
    """
    if not path.exists():
        return []
    out: list[FlaggedEntry] = []
    with open(path, encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                continue
            sev = str(obj.get("severity") or "info").lower()
            if not include_info and sev == "info":
                continue
            out.append(FlaggedEntry(
                line_no=line_no,
                snapshot_id=_int_or_none(obj.get("snapshot_id")),
                process_name=obj.get("process_name"),
                pid=_int_or_none(obj.get("pid")),
                rule=obj.get("rule"),
                severity=sev,
                captured_at=None,
            ))
    return out


def filter_by_since(
    entries: Iterable[FlaggedEntry], since_seconds: int
) -> list[FlaggedEntry]:
    """Keep entries whose resolved ``captured_at`` is within the window."""
    cutoff = datetime.now(UTC) - timedelta(seconds=since_seconds)
    return [e for e in entries if e.captured_at is not None and e.captured_at >= cutoff]


def _int_or_none(v: object) -> int | None:
    try:
        return int(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def resolve_snapshot_times(
    entries: Iterable[FlaggedEntry], db_path: Path
) -> list[FlaggedEntry]:
    """Look up ``snapshots.captured_at`` for each entry's ``snapshot_id``.

    Returns a new list with ``captured_at`` populated when the snapshot
    row was found. Missing or malformed timestamps stay ``None``. The
    database is opened read-only; the caller's DB connection (if any)
    is untouched.
    """
    entries = list(entries)
    if not entries or not db_path.exists():
        return entries
    ids = sorted({e.snapshot_id for e in entries if e.snapshot_id is not None})
    if not ids:
        return entries
    times: dict[int, datetime] = {}
    from tcp.secure_db import open_database
    conn = open_database(db_path, readonly=True)
    try:
        qmarks = ",".join("?" * len(ids))
        rows = conn.execute(
            f"SELECT id, captured_at FROM snapshots WHERE id IN ({qmarks})", ids,
        ).fetchall()
        for sid, captured_at in rows:
            dt = parse_iso(str(captured_at))
            if dt is not None:
                times[int(sid)] = dt
    finally:
        conn.close()
    return [
        FlaggedEntry(
            line_no=e.line_no, snapshot_id=e.snapshot_id,
            process_name=e.process_name, pid=e.pid, rule=e.rule,
            severity=e.severity,
            captured_at=times.get(e.snapshot_id) if e.snapshot_id is not None else None,
        )
        for e in entries
    ]


def write_correlation(out_path: Path, record: dict) -> None:
    """Append one JSON object to ``out_path`` with 0700 dir / 0600 file."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(out_path.parent, DIR_MODE)
    except OSError:
        pass
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    with open(out_path, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    try:
        os.chmod(out_path, FILE_MODE)
    except OSError:
        pass


@dataclass(frozen=True)
class LogEvent:
    """One parsed event from ``log show`` ndjson output."""

    time: datetime | None
    process_name: str | None


_LOG_TIME_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)([+-]\d{4}|Z)?"
)


def _parse_log_show_time(raw: str | None) -> datetime | None:
    """``log show --style ndjson`` emits ``timestamp`` as ``YYYY-MM-DD HH:MM:SS.ffffff-0700``."""
    if not raw:
        return None
    m = _LOG_TIME_RE.match(raw)
    if not m:
        return parse_iso(raw)
    base = m.group(1).replace(" ", "T")
    tz = m.group(2) or "+0000"
    if len(tz) == 5 and tz not in ("Z",):
        tz = tz[:3] + ":" + tz[3:]
    return parse_iso(base + tz)


def parse_log_show_ndjson(text: str) -> list[LogEvent]:
    """Parse the ndjson stream emitted by ``log show --style ndjson``.

    Pulls the per-event timestamp and a best-effort process name from
    ``processImagePath`` (basename) or ``process``. Lines that do not
    parse are skipped silently — ``log show`` interleaves a header and
    occasional non-JSON status lines.
    """
    events: list[LogEvent] = []
    for raw in text.splitlines():
        raw = raw.strip()
        if not raw or not raw.startswith("{"):
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        proc = obj.get("processImagePath") or obj.get("process")
        if isinstance(proc, str) and "/" in proc:
            proc = proc.rsplit("/", 1)[-1]
        events.append(LogEvent(
            time=_parse_log_show_time(obj.get("timestamp")),
            process_name=proc if isinstance(proc, str) else None,
        ))
    return events



def correlate_by_name_and_time(
    flagged: Iterable[FlaggedEntry],
    events: Iterable[LogEvent],
    *,
    window_seconds: int,
) -> dict[int, int]:
    """Return ``{flagged.line_no: evidence_count}`` for Snitch/MicSnitch.

    A match requires (1) equal ``process_name`` (basename, case sensitive)
    and (2) the event's time is within ``±window_seconds`` of the
    flagged entry's resolved ``captured_at``. Flagged entries with no
    resolved time fall back to name-only matching.
    """
    by_name: dict[str, list[LogEvent]] = {}
    for ev in events:
        if ev.process_name:
            by_name.setdefault(ev.process_name, []).append(ev)
    counts: dict[int, int] = {}
    delta = timedelta(seconds=window_seconds)
    for fe in flagged:
        if not fe.process_name:
            counts[fe.line_no] = 0
            continue
        cands = by_name.get(fe.process_name, [])
        if fe.captured_at is None:
            counts[fe.line_no] = len(cands)
            continue
        lo, hi = fe.captured_at - delta, fe.captured_at + delta
        counts[fe.line_no] = sum(
            1 for ev in cands if ev.time is not None and lo <= ev.time <= hi
        )
    return counts


def correlate_by_time(
    flagged: Iterable[FlaggedEntry],
    epochs: Iterable[float],
    *,
    window_seconds: int,
) -> dict[int, int]:
    """Return ``{flagged.line_no: frame_count}`` for pcap correlation.

    This helper does not read process metadata; matching is time-window only. A
    flagged entry with no resolved ``captured_at`` is reported as
    ``0`` (we will not silently match every frame).
    """
    eps = sorted(float(e) for e in epochs)
    counts: dict[int, int] = {}
    for fe in flagged:
        if fe.captured_at is None:
            counts[fe.line_no] = 0
            continue
        center = fe.captured_at.timestamp()
        lo, hi = center - window_seconds, center + window_seconds
        counts[fe.line_no] = sum(1 for e in eps if lo <= e <= hi)
    return counts


def query_log_show(subsystem: str, since_seconds: int) -> str:
    """Shell out to ``log show`` with an ``obdev.*`` predicate."""
    last = _format_last(since_seconds)
    cmd = [
        "log", "show",
        "--predicate", f'subsystem CONTAINS "{subsystem}"',
        "--style", "ndjson", "--info", "--last", last,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"`log show` exited {proc.returncode}: {proc.stderr.strip()[:200]}"
        )
    return proc.stdout


def _format_last(seconds: int) -> str:
    if seconds % 86400 == 0:
        return f"{seconds // 86400}d"
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def tshark_frame_epochs(pcap_path: Path) -> list[float]:
    """Return per-frame epoch timestamps from ``tshark -r FILE``."""
    bundled = Path("/Applications/Wireshark.app/Contents/MacOS/tshark")
    binary = shutil.which("tshark") or (str(bundled) if bundled.is_file() else "tshark")
    cmd = [
        binary, "-r", str(pcap_path), "-T", "fields", "-e", "frame.time_epoch",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"tshark exited {proc.returncode} for {pcap_path.name}: "
            f"{proc.stderr.strip()[:200]}"
        )
    out: list[float] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(float(line))
        except ValueError:
            continue
    return out


def build_argparser(name: str, *, require_pcap_dir: bool) -> argparse.ArgumentParser:
    """Shared CLI surface for the three helper scripts."""
    p = argparse.ArgumentParser(
        prog=name,
        description=(
            f"Correlate TCP flagged entries against {name} log evidence. "
            "Read-only; never modifies alerts.jsonl or the TCP DB."
        ),
    )
    p.add_argument("--alerts-path", type=Path, default=default_alerts_path())
    p.add_argument("--db-path", type=Path, default=default_db_path())
    p.add_argument("--output", type=Path, default=default_correlations_path())
    p.add_argument("--since", type=parse_since, default=parse_since("24h"),
                   help="Time window for flagged entries (e.g. 24h, 30m, 2d).")
    p.add_argument("--window-seconds", type=int, default=DEFAULT_WINDOW_SECONDS,
                   help="Match window around each flagged entry's captured_at.")
    p.add_argument("--all", action="store_true",
                   help="Include info-severity flagged entries (default: warn+alert).")
    p.add_argument("--dry-run", action="store_true",
                   help="Print results to stdout; do not append to --output.")
    if require_pcap_dir:
        p.add_argument("--pcap-dir", type=Path, required=True,
                       help="Directory of .pcap / .pcapng files to scan.")
    return p
