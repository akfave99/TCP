"""Activity Monitor RTF snapshot ingester.

Parses a 32-column tab-separated export produced by Activity Monitor (saved
as RTF) into the TCP SQLite store. The original row is preserved
verbatim as JSON in ``processes.raw_json`` for forensic re-parse.

Column mapping is inferred from the canonical Activity Monitor "All
Columns" export. Required normalized fields are pulled by position; the
remaining 23 columns are kept only inside ``raw_json``.

Positional schema (1-indexed):
    1   Process Name
    2   Real Private Memory  (size string)
    3   Real Shared Memory   (size string)
    4   Mach Messages Sent   (int)
    5   Mach Messages Recvd  (int)
    6   PID                  (int)
    7   User
    8   Memory               (size string)  -> mem_bytes
    9   Threads              (int)
    10  Mach Ports           (int)          -> ports
    11  %CPU                                -> cpu_pct
    12  CPU Time             (string)
    13  GPU activity (often null)
    14  Kind (Apple / Intel)
    15  %GPU
    16  Energy Impact                       -> energy_impact
    17-32  misc bytes / yes-no / null
"""

from __future__ import annotations

import hashlib
import json
import re
import socket
import sqlite3
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

import click

from ..storage import connect, ensure_schema

EXPECTED_COLUMNS = 32

_NULL_TOKENS = {"", "(null)", "-"}

_SIZE_UNITS = {
    "BYTES": 1,
    "B": 1,
    "KB": 1024,
    "MB": 1024**2,
    "GB": 1024**3,
    "TB": 1024**4,
    "PB": 1024**5,
}

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

# Activity Monitor sometimes prepends a small unicode icon glyph to the
# process name; strip leading non-word chars together with whitespace.
_NAME_LEAD_RE = re.compile(r"^[\s\W_]+", re.UNICODE)


def _is_null(value: str | None) -> bool:
    return value is None or value.strip() in _NULL_TOKENS


def _parse_int(value: str | None) -> int | None:
    if _is_null(value):
        return None
    s = value.strip().replace(",", "")
    try:
        return int(s)
    except ValueError:
        return None


def _parse_float(value: str | None) -> float | None:
    if _is_null(value):
        return None
    s = value.strip().replace(",", "")
    try:
        return float(s)
    except ValueError:
        return None


def _parse_size(value: str | None) -> int | None:
    """Parse "1.2 MB", "537 KB", "1.17 GB", "0 bytes" -> integer bytes."""
    if _is_null(value):
        return None
    s = value.strip().replace(",", "")
    m = re.match(r"^([-+]?[0-9]*\.?[0-9]+)\s*([A-Za-z]+)$", s)
    if not m:
        try:
            return int(float(s))
        except ValueError:
            return None
    num = float(m.group(1))
    unit = m.group(2).upper()
    mult = _SIZE_UNITS.get(unit)
    if mult is None:
        return None
    return int(round(num * mult))


def _clean_name(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = _NAME_LEAD_RE.sub("", value).strip()
    return stripped or None


def parse_captured_at_from_filename(name: str, *, year: int | None = None) -> str | None:
    """Infer an ISO8601 timestamp from a filename like
    ``"saturday may 16 2201.rtf"`` (weekday, month, day, hhmm).

    Returns local-time ISO8601 (no offset) or ``None`` if unparseable.
    """
    stem = Path(name).stem.lower()
    tokens = re.findall(r"[a-z0-9]+", stem)
    month = day = hhmm = None
    for tok in tokens:
        if tok in _MONTHS:
            month = _MONTHS[tok]
        elif month and day is None and tok.isdigit() and 1 <= int(tok) <= 31:
            day = int(tok)
        elif month and day is not None and tok.isdigit() and len(tok) == 4:
            hhmm = tok
            break
    if not (month and day and hhmm):
        return None
    if year is None:
        year = datetime.now().year
    try:
        dt = datetime(year, month, day, int(hhmm[:2]), int(hhmm[2:]))
    except ValueError:
        return None
    return dt.isoformat(timespec="minutes")


def _rtf_to_text(path: Path) -> str:
    """Convert RTF -> UTF-8 text via macOS ``textutil``.

    Stdlib-only; no extra dependency. Falls back to reading the file as
    plain text (latin-1 decoded) when textutil is unavailable or refuses
    to parse it — this lets tests use plain tab-separated fixtures with
    an ``.rtf`` extension.
    """
    try:
        result = subprocess.run(
            ["textutil", "-convert", "txt", "-stdout", str(path)],
            check=False,
            capture_output=True,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.decode("utf-8", errors="replace")
    except FileNotFoundError:
        pass
    return path.read_bytes().decode("latin-1", errors="replace")


def _split_rows(text: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        if len(cols) < EXPECTED_COLUMNS:
            cols = cols + [""] * (EXPECTED_COLUMNS - len(cols))
        elif len(cols) > EXPECTED_COLUMNS:
            cols = cols[:EXPECTED_COLUMNS]
        rows.append(cols)
    return rows


def _normalize_row(cols: list[str]) -> dict[str, Any]:
    """Map the 32 raw columns onto the normalized process record."""
    return {
        "name": _clean_name(cols[0]),
        "pid": _parse_int(cols[5]),
        "user": None if _is_null(cols[6]) else cols[6].strip(),
        "mem_bytes": _parse_size(cols[7]),
        "cpu_pct": _parse_float(cols[10]),
        "threads": _parse_int(cols[8]),
        "ports": _parse_int(cols[9]),
        "energy_impact": _parse_float(cols[15]),
        "parent_pid": None,
    }


def _sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ingest_rtf(
    path: str | Path,
    *,
    source: str = "activity-monitor-rtf",
    captured_at: str | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Parse an Activity Monitor RTF export and persist into the SQLite store.

    Returns a dict ``{snapshot_id, row_count, sha256, captured_at, source,
    inserted}``. When the same file's sha256 already exists, ``inserted``
    is ``False`` and the pre-existing snapshot is returned unchanged
    (idempotent re-ingest).
    """
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(p)

    sha = _sha256_of(p)
    if captured_at is None:
        captured_at = parse_captured_at_from_filename(p.name)
    if captured_at is None:
        captured_at = datetime.fromtimestamp(p.stat().st_mtime).isoformat(
            timespec="minutes"
        )

    owns_conn = conn is None
    if owns_conn:
        conn = connect()
    try:
        ensure_schema(conn)
        existing = conn.execute(
            "SELECT id, row_count FROM snapshots WHERE sha256 = ?", (sha,)
        ).fetchone()
        if existing is not None:
            return {
                "snapshot_id": existing[0],
                "row_count": existing[1],
                "sha256": sha,
                "captured_at": captured_at,
                "source": source,
                "inserted": False,
            }

        text = _rtf_to_text(p)
        rows = _split_rows(text)
        host = socket.gethostname()

        cur = conn.execute(
            "INSERT INTO snapshots (source, captured_at, host, row_count, sha256) "
            "VALUES (?, ?, ?, ?, ?)",
            (source, captured_at, host, len(rows), sha),
        )
        snapshot_id = int(cur.lastrowid)

        records = []
        for cols in rows:
            norm = _normalize_row(cols)
            raw_json = json.dumps(cols, ensure_ascii=False)
            records.append(
                (
                    snapshot_id,
                    norm["pid"],
                    norm["name"],
                    norm["user"],
                    norm["mem_bytes"],
                    norm["cpu_pct"],
                    norm["threads"],
                    norm["ports"],
                    norm["energy_impact"],
                    norm["parent_pid"],
                    raw_json,
                )
            )
        conn.executemany(
            "INSERT INTO processes ("
            "  snapshot_id, pid, name, user, mem_bytes, cpu_pct, threads,"
            "  ports, energy_impact, parent_pid, raw_json"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            records,
        )
        conn.commit()
        return {
            "snapshot_id": snapshot_id,
            "row_count": len(rows),
            "sha256": sha,
            "captured_at": captured_at,
            "source": source,
            "inserted": True,
        }
    finally:
        if owns_conn:
            conn.close()


@click.command("ingest")
@click.argument(
    "path",
    type=click.Path(exists=True, dir_okay=False, readable=True, path_type=Path),
)
@click.option(
    "--source",
    default="activity-monitor-rtf",
    show_default=True,
    help="Source label recorded on the snapshot row.",
)
@click.option(
    "--captured-at",
    "captured_at",
    default=None,
    help="ISO8601 capture time; inferred from filename when omitted.",
)
def ingest(path: Path, source: str, captured_at: str | None) -> None:
    """Ingest an Activity Monitor RTF snapshot into the TCP DB."""
    result = ingest_rtf(path, source=source, captured_at=captured_at)
    if result["inserted"]:
        click.echo(
            f"ingested snapshot #{result['snapshot_id']}: "
            f"{result['row_count']} rows @ {result['captured_at']}"
        )
    else:
        click.echo(
            f"already ingested as snapshot #{result['snapshot_id']} "
            f"({result['row_count']} rows); skipping"
        )
