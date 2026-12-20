"""Tests for the T15 incident xlsx exporter."""

from __future__ import annotations

import os
import stat
import time
from datetime import datetime
from pathlib import Path

import pytest
from click.testing import CliRunner
from openpyxl import load_workbook

from tcp import cli
from tcp.incidents.exporter import (
    SEVERITY_FILLS,
    export_incidents,
    resolved_default_path,
)
from tcp.storage import connect, ensure_schema
from tcp.watch import runner as watch_runner


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


def _seed_anomalies(
    home: Path,
    *,
    severities: tuple[str, ...] = ("info", "warn", "alert"),
    captured_at: str = "2026-05-17T12:00:00Z",
) -> int:
    """Insert one snapshot plus one anomaly per supplied severity."""
    home.mkdir(parents=True, exist_ok=True)
    conn = connect()
    try:
        ensure_schema(conn)
        sha = f"sha-{captured_at}-{'-'.join(severities)}"
        conn.execute(
            "INSERT INTO snapshots (source, captured_at, host, row_count, sha256)"
            " VALUES (?, ?, ?, ?, ?)",
            ("psutil", captured_at, "h", len(severities), sha),
        )
        sid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        for idx, sev in enumerate(severities):
            conn.execute(
                "INSERT INTO anomalies (snapshot_id, process_name, pid, rule,"
                " severity, score, message, detected_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (sid, f"proc-{sev}", 100 + idx, f"RULE_{sev.upper()}",
                 sev, 1.5 + idx, f"{sev} anomaly for proc-{sev}",
                 captured_at),
            )
        conn.commit()
        return int(sid)
    finally:
        conn.close()


def _export_default(home: Path, **kwargs):
    conn = connect()
    try:
        ensure_schema(conn)
        return export_incidents(
            conn, to_path=resolved_default_path(), **kwargs
        )
    finally:
        conn.close()


def test_round_trip_sheet_names_rows_and_severity_fills(home: Path) -> None:
    _seed_anomalies(home)
    result = _export_default(home)
    assert result.row_count == 3
    assert result.sheet_count == 4
    wb = load_workbook(result.path)
    assert wb.sheetnames == ["Incidents", "Summary", "Run Stats", "Changelog"]
    incidents_ws = wb["Incidents"]
    # row 1: rules-version banner, row 2: headers, rows 3-5: data.
    assert incidents_ws.max_row == 5
    banner = incidents_ws.cell(row=1, column=1).value or ""
    assert "Detection rules version" in banner
    assert "Changelog sheet" in banner
    header_row = list(
        next(incidents_ws.iter_rows(min_row=2, max_row=2, values_only=True))
    )
    sev_col = header_row.index("severity") + 1
    observed_fills: set[str] = set()
    for row_idx in range(3, incidents_ws.max_row + 1):
        cell = incidents_ws.cell(row=row_idx, column=sev_col)
        sev = (cell.value or "").lower()
        expected = SEVERITY_FILLS[sev]
        assert cell.fill.start_color.rgb == expected.start_color.rgb, sev
        observed_fills.add(sev)
    assert observed_fills == {"info", "warn", "alert"}
    changelog_ws = wb["Changelog"]
    headers = list(
        next(changelog_ws.iter_rows(min_row=1, max_row=1, values_only=True))
    )
    assert headers == ["version", "date", "change", "impact"]
    first_entry = list(
        next(changelog_ws.iter_rows(min_row=2, max_row=2, values_only=True))
    )
    assert first_entry[0] == "2"
    assert "UNKNOWN_USER" in (first_entry[2] or "")


def test_since_filter_excludes_older_anomalies(home: Path) -> None:
    _seed_anomalies(home, severities=("info",), captured_at="2026-05-10T08:00:00Z")
    _seed_anomalies(home, severities=("warn",), captured_at="2026-05-18T08:00:00Z")
    conn = connect()
    try:
        ensure_schema(conn)
        result = export_incidents(
            conn, to_path=resolved_default_path(),
            since=datetime.fromisoformat("2026-05-17"),
        )
    finally:
        conn.close()
    assert result.row_count == 1
    wb = load_workbook(result.path)
    ws = wb["Incidents"]
    # Data starts on row 3 (row 1 = banner, row 2 = headers).
    severities = [ws.cell(row=r, column=4).value for r in range(3, ws.max_row + 1)]
    assert severities == ["warn"]


def test_severity_filter_keeps_only_one_class(home: Path) -> None:
    _seed_anomalies(home)
    conn = connect()
    try:
        ensure_schema(conn)
        result = export_incidents(
            conn, to_path=resolved_default_path(), severity="alert",
        )
    finally:
        conn.close()
    assert result.row_count == 1
    ws = load_workbook(result.path)["Incidents"]
    severities = [ws.cell(row=r, column=4).value for r in range(3, ws.max_row + 1)]
    assert severities == ["alert"]


def test_atomic_write_no_tmp_leftover_after_retry(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_anomalies(home)
    to_path = resolved_default_path()
    tmp_path = to_path.with_suffix(to_path.suffix + ".tmp")

    from openpyxl.workbook import workbook as _wb_mod

    real_save = _wb_mod.Workbook.save
    calls = {"n": 0}

    def flaky_save(self, filename):  # type: ignore[no-redef]
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("simulated mid-write crash")
        return real_save(self, filename)

    monkeypatch.setattr(_wb_mod.Workbook, "save", flaky_save)
    with pytest.raises(RuntimeError):
        _export_default(home)
    assert not tmp_path.exists(), ".tmp must be cleaned up after a crash"
    assert not to_path.exists(), "no partial file should remain after a crash"
    # Retry succeeds with no orphan .tmp.
    result = _export_default(home)
    assert result.path.exists()


def test_default_path_file_mode_is_0600(home: Path) -> None:
    _seed_anomalies(home)
    result = _export_default(home)
    mode = stat.S_IMODE(result.path.stat().st_mode)
    assert mode == 0o600, f"expected 0o600, got {oct(mode)}"


def test_auto_export_advances_mtime_then_disables_cleanly(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two consecutive run_job() calls advance mtime when enabled;
    flipping auto_export off freezes mtime on subsequent runs."""
    monkeypatch.setattr("tcp.sample.run_sample", lambda *a, **k: None)
    monkeypatch.setattr(
        "tcp.baseline.build", lambda *a, **k: {"rows_upserted": 0}
    )
    monkeypatch.setattr("tcp.detect.detect", lambda *a, **k: [])
    _seed_anomalies(home)

    target = resolved_default_path()
    watch_runner.run_job(notify=False, log=False)
    assert target.exists()
    first_mtime = target.stat().st_mtime_ns

    time.sleep(0.05)
    watch_runner.run_job(notify=False, log=False)
    second_mtime = target.stat().st_mtime_ns
    assert second_mtime > first_mtime, "auto_export=true must rewrite the file"

    # Disable and confirm mtime no longer advances.
    from tcp.config import ensure_config
    cfg_path = ensure_config()
    raw = cfg_path.read_text(encoding="utf-8")
    cfg_path.write_text(
        raw.replace("auto_export = true", "auto_export = false"), encoding="utf-8"
    )
    os.chmod(cfg_path, 0o600)

    time.sleep(0.05)
    watch_runner.run_job(notify=False, log=False)
    third_mtime = target.stat().st_mtime_ns
    assert third_mtime == second_mtime, (
        f"auto_export=false should not rewrite the file "
        f"(mtime {second_mtime} -> {third_mtime})"
    )


def test_run_job_survives_xlsx_write_failure(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """If the xlsx write blows up, run_job must still return normally
    and the sampling loop must keep going."""
    monkeypatch.setattr("tcp.sample.run_sample", lambda *a, **k: None)
    monkeypatch.setattr(
        "tcp.baseline.build", lambda *a, **k: {"rows_upserted": 0}
    )
    monkeypatch.setattr("tcp.detect.detect", lambda *a, **k: [])
    _seed_anomalies(home)

    def explode(*a, **kw):
        raise OSError("simulated corrupted parent dir")

    monkeypatch.setattr("tcp.incidents.exporter.export_incidents", explode)

    # Must NOT raise; results dict carries the error and stderr has a warning.
    results = watch_runner.run_job(notify=False, log=False)
    err = capsys.readouterr().err
    assert "incidents export failed" in err
    assert results["incidents_export"]["ok"] is True
    assert results["incidents_export"]["value"]["status"] == "error"


def test_cli_export_writes_workbook_to_explicit_path(
    home: Path, tmp_path: Path
) -> None:
    """`tcp incidents export --to ...` honors the override path
    and falls back to the user's umask (no forced 0600 outside data
    root)."""
    _seed_anomalies(home)
    target = tmp_path / "elsewhere" / "out.xlsx"
    result = CliRunner().invoke(
        cli.main, ["incidents", "export", "--to", str(target)],
    )
    assert result.exit_code == 0, result.output
    assert target.exists()
    wb = load_workbook(target)
    assert wb.sheetnames == ["Incidents", "Summary", "Run Stats", "Changelog"]

