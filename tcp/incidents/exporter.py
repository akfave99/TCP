"""Render the ``anomalies`` table into a four-sheet xlsx workbook.

Sheets: ``Incidents``, ``Summary``, ``Run Stats``, ``Changelog``. The
Incidents sheet leads with a single-cell banner naming the active
detection-rules version so a reader opening the file knows the rule
semantics at a glance; the Changelog sheet records the history of those
versions.

Atomic-write semantics: write to ``<path>.tmp`` then ``os.replace()`` so
a crash mid-write never corrupts the prior workbook. Paths under the
TCP data root are chmodded 0600; paths elsewhere keep the user's
umask. Schema is owned by :mod:`tcp.storage` — this module is a
read-only consumer.
"""

from __future__ import annotations

import json
import os
import sqlite3
from tcp.secure_db import row_factory

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill

from ..config import load_config
from ..storage import DIR_MODE, FILE_MODE, data_dir

SEVERITY_FILLS: dict[str, PatternFill] = {
    "alert": PatternFill(start_color="FFFFE6E6", end_color="FFFFE6E6", fill_type="solid"),
    "warn": PatternFill(start_color="FFFFF4D6", end_color="FFFFF4D6", fill_type="solid"),
    "info": PatternFill(start_color="FFE6F0FF", end_color="FFE6F0FF", fill_type="solid"),
}
_SEVERITY_RANK = {"alert": 0, "warn": 1, "info": 2}
_ALLOWED_SEVERITIES = ("info", "warn", "alert")

INCIDENTS_HEADERS = (
    "anomaly_id", "snapshot_id", "captured_at_local", "severity", "rule",
    "process_name", "pid", "score", "mean", "stddev", "sample_count", "message",
)
SUMMARY_HEADERS = ("date_local", "severity", "count")
RUNSTATS_HEADERS = (
    "snapshot_id", "captured_at_local", "source", "row_count",
    "info_count", "warn_count", "alert_count",
)
CHANGELOG_HEADERS = ("version", "date", "change", "impact")

# Detection-rules version recorded in the Incidents banner row and at the
# top of the Changelog sheet. Bump this and prepend a new entry to
# ``CHANGELOG`` whenever rule semantics change in a user-visible way.
DETECTION_RULES_VERSION = "2"
CHANGELOG: tuple[dict[str, str], ...] = (
    {
        "version": "2",
        "date": "2026-05-30",
        "change": (
            "UNKNOWN_USER rule refined: ignore macOS sandbox identities "
            "(_underscore users), distinguish info-level new-real-user "
            "from alert-level root escalation on non-system paths."
        ),
        "impact": (
            "Eliminates ~30 false positives/month from macOS service "
            "daemons. Real privilege escalations now fire alert-severity "
            "notifications."
        ),
    },
)
INCIDENTS_BANNER = (
    f"Detection rules version: {DETECTION_RULES_VERSION}"
    f" — see Changelog sheet for history"
)


@dataclass(frozen=True)
class ExportResult:
    path: Path
    row_count: int
    sheet_count: int
    bytes_written: int


def resolved_default_path(cfg: dict | None = None) -> Path:
    """Return the absolute output path implied by ``[incidents].path``.

    Re-bases the documented ``~/.tcp/...`` default onto ``data_dir()``
    so ``TCP_HOME`` overrides are honored. Any other path is taken
    verbatim (after ``~`` expansion).
    """
    if cfg is None:
        cfg = load_config()
    section = cfg.get("incidents") if isinstance(cfg, dict) else None
    raw = (section or {}).get("path") if isinstance(section, dict) else None
    if not raw:
        return data_dir() / "incidents.xlsx"
    p = Path(str(raw)).expanduser()
    canonical_root = (Path.home() / ".tcp").expanduser()
    try:
        rel = p.relative_to(canonical_root)
    except ValueError:
        return p
    return data_dir() / rel


def _details_metrics(raw: object) -> tuple[object, object, object]:
    """Best-effort parse of an anomaly ``details`` JSON blob.

    The current schema does not expose a ``details`` column, but the
    contract is forward-compatible: a future migration can surface mean/
    stddev/sample_count via this hook without changing the exporter.
    """
    if not raw:
        return None, None, None
    try:
        blob = json.loads(raw) if isinstance(raw, str | bytes) else dict(raw)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None, None, None
    if not isinstance(blob, dict):
        return None, None, None
    return blob.get("mean"), blob.get("stddev"), (
        blob.get("sample_count") if "sample_count" in blob else blob.get("n")
    )


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    try:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    except sqlite3.DatabaseError:
        return False
    return any(r[1] == column for r in rows)


def _utc_to_local(value: object) -> str:
    """Render an ISO timestamp in the local timezone, best-effort."""
    if value in (None, ""):
        return ""
    text = str(value)
    try:
        normalized = text.replace("Z", "+00:00") if text.endswith("Z") else text
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return text
    if dt.tzinfo is None:
        return dt.isoformat(timespec="seconds")
    return dt.astimezone().isoformat(timespec="seconds")


@contextmanager
def _atomic_write(to_path: Path):
    """Yield a temp path; on success ``os.replace`` it onto ``to_path``.

    On any exception the temp file is unlinked so a retry never has to
    contend with a stale ``.tmp`` sibling.
    """
    tmp = to_path.with_suffix(to_path.suffix + ".tmp")
    try:
        yield tmp
    except BaseException:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise
    else:
        os.replace(tmp, to_path)


def _ensure_parent(to_path: Path, secure: bool) -> None:
    parent = to_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    if secure:
        try:
            os.chmod(parent, DIR_MODE)
        except OSError:
            pass


def _is_under_data_root(to_path: Path) -> bool:
    try:
        root = data_dir().resolve()
        return root in to_path.resolve().parents or to_path.resolve() == root
    except OSError:
        return False


def _query_incidents(
    conn: sqlite3.Connection,
    *,
    since: datetime | None,
    severity: str | None,
    has_details: bool,
) -> list[sqlite3.Row]:
    details_col = "a.details AS details" if has_details else "NULL AS details"
    sql = [
        "SELECT a.id AS anomaly_id, a.snapshot_id AS snapshot_id,",
        "       s.captured_at AS captured_at, s.source AS source,",
        "       a.severity AS severity, a.rule AS rule,",
        "       a.process_name AS process_name, a.pid AS pid,",
        f"       a.score AS score, {details_col},",
        "       a.message AS message",
        "  FROM anomalies a",
        "  LEFT JOIN snapshots s ON s.id = a.snapshot_id",
        " WHERE 1=1",
    ]
    params: list[object] = []
    if since is not None:
        sql.append("   AND COALESCE(s.captured_at, a.detected_at) >= ?")
        params.append(since.isoformat(timespec="seconds"))
    if severity is not None:
        sql.append("   AND a.severity = ?")
        params.append(severity)
    sql.append(
        " ORDER BY a.snapshot_id DESC,"
        " CASE a.severity WHEN 'alert' THEN 0 WHEN 'warn' THEN 1"
        " WHEN 'info' THEN 2 ELSE 9 END,"
        " a.process_name"
    )
    return conn.execute(" ".join(sql), tuple(params)).fetchall()


def _write_incidents_sheet(ws, rows: list[sqlite3.Row]) -> int:
    # Row 1: rules-version banner so a reader opening the workbook sees
    # the active rule semantics immediately. The banner spans the full
    # header width via a horizontal merge.
    ws.append([INCIDENTS_BANNER] + [""] * (len(INCIDENTS_HEADERS) - 1))
    ws.cell(row=1, column=1).font = Font(bold=True, italic=True)
    ws.merge_cells(
        start_row=1, start_column=1, end_row=1, end_column=len(INCIDENTS_HEADERS)
    )
    # Row 2: column headers.
    ws.append(list(INCIDENTS_HEADERS))
    for cell in ws[2]:
        cell.font = Font(bold=True)
    severity_col = INCIDENTS_HEADERS.index("severity") + 1
    for r in rows:
        mean, stddev, sample_count = _details_metrics(r["details"])
        ws.append([
            r["anomaly_id"], r["snapshot_id"], _utc_to_local(r["captured_at"]),
            r["severity"], r["rule"], r["process_name"], r["pid"], r["score"],
            mean, stddev, sample_count, r["message"],
        ])
        fill = SEVERITY_FILLS.get((r["severity"] or "").lower())
        if fill is not None:
            ws.cell(row=ws.max_row, column=severity_col).fill = fill
    return len(rows)


def _write_changelog_sheet(ws) -> None:
    ws.append(list(CHANGELOG_HEADERS))
    for cell in ws[1]:
        cell.font = Font(bold=True)
    for entry in CHANGELOG:
        ws.append([entry.get(k, "") for k in CHANGELOG_HEADERS])


def _write_summary_sheet(
    ws, conn: sqlite3.Connection, *, since: datetime | None, severity: str | None
) -> None:
    ws.append(list(SUMMARY_HEADERS))
    for cell in ws[1]:
        cell.font = Font(bold=True)
    sql = [
        "SELECT date(COALESCE(s.captured_at, a.detected_at), 'localtime')"
        "       AS date_local,",
        "       a.severity AS severity, COUNT(*) AS count",
        "  FROM anomalies a",
        "  LEFT JOIN snapshots s ON s.id = a.snapshot_id",
        " WHERE 1=1",
    ]
    params: list[object] = []
    if since is not None:
        sql.append("   AND COALESCE(s.captured_at, a.detected_at) >= ?")
        params.append(since.isoformat(timespec="seconds"))
    if severity is not None:
        sql.append("   AND a.severity = ?")
        params.append(severity)
    sql.append(
        " GROUP BY date_local, a.severity"
        " ORDER BY date_local DESC,"
        " CASE a.severity WHEN 'alert' THEN 0 WHEN 'warn' THEN 1"
        " WHEN 'info' THEN 2 ELSE 9 END"
    )
    for r in conn.execute(" ".join(sql), tuple(params)):
        ws.append([r["date_local"], r["severity"], int(r["count"] or 0)])


def _write_runstats_sheet(
    ws, conn: sqlite3.Connection, *, since: datetime | None, severity: str | None
) -> None:
    ws.append(list(RUNSTATS_HEADERS))
    for cell in ws[1]:
        cell.font = Font(bold=True)
    sql = [
        "SELECT s.id AS snapshot_id, s.captured_at AS captured_at,",
        "       s.source AS source, s.row_count AS row_count,",
        "       SUM(CASE WHEN a.severity='info'  THEN 1 ELSE 0 END) AS info_count,",
        "       SUM(CASE WHEN a.severity='warn'  THEN 1 ELSE 0 END) AS warn_count,",
        "       SUM(CASE WHEN a.severity='alert' THEN 1 ELSE 0 END) AS alert_count",
        "  FROM snapshots s",
        "  LEFT JOIN anomalies a ON a.snapshot_id = s.id",
    ]
    params: list[object] = []
    where: list[str] = []
    if since is not None:
        where.append("s.captured_at >= ?")
        params.append(since.isoformat(timespec="seconds"))
    if severity is not None:
        where.append("(a.severity = ? OR a.id IS NULL)")
        params.append(severity)
    if where:
        sql.append(" WHERE " + " AND ".join(where))
    sql.append(" GROUP BY s.id ORDER BY s.id DESC")
    for r in conn.execute(" ".join(sql), tuple(params)):
        ws.append([
            r["snapshot_id"], _utc_to_local(r["captured_at"]), r["source"],
            r["row_count"], int(r["info_count"] or 0),
            int(r["warn_count"] or 0), int(r["alert_count"] or 0),
        ])



def export_incidents(
    conn: sqlite3.Connection,
    *,
    to_path: Path,
    since: datetime | None = None,
    severity: str | None = None,
) -> ExportResult:
    """Write a 4-sheet xlsx of recorded anomalies to ``to_path``.

    Sheets: ``Incidents`` (banner row + headers + one row per anomaly),
    ``Summary``, ``Run Stats``, and ``Changelog``. The caller owns the
    ``conn`` lifecycle. Writes are atomic via a sibling ``.tmp`` file +
    ``os.replace``. Files under the TCP data root receive mode 0600
    (parent dir 0700); writes elsewhere keep the caller's umask, since
    the user has explicitly chosen that location.
    """
    if severity is not None and severity not in _ALLOWED_SEVERITIES:
        raise ValueError(
            f"invalid severity {severity!r}: expected one of {_ALLOWED_SEVERITIES}"
        )
    prior_factory = conn.row_factory
    conn.row_factory = row_factory(conn)
    try:
        has_details = _column_exists(conn, "anomalies", "details")
        rows = _query_incidents(
            conn, since=since, severity=severity, has_details=has_details
        )
        wb = Workbook()
        incidents_ws = wb.active
        incidents_ws.title = "Incidents"
        row_count = _write_incidents_sheet(incidents_ws, rows)
        _write_summary_sheet(
            wb.create_sheet("Summary"), conn, since=since, severity=severity
        )
        _write_runstats_sheet(
            wb.create_sheet("Run Stats"), conn, since=since, severity=severity
        )
        _write_changelog_sheet(wb.create_sheet("Changelog"))
    finally:
        conn.row_factory = prior_factory

    secure = _is_under_data_root(to_path)
    _ensure_parent(to_path, secure=secure)
    with _atomic_write(to_path) as tmp:
        wb.save(tmp)
    if secure:
        try:
            os.chmod(to_path, FILE_MODE)
        except OSError:
            pass
    bytes_written = to_path.stat().st_size if to_path.exists() else 0
    return ExportResult(
        path=to_path, row_count=row_count,
        sheet_count=len(wb.sheetnames), bytes_written=bytes_written,
    )
