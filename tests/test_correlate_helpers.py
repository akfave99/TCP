"""Tests for the scripts/_correlate_common helpers (shared by SnitchHelper,
SharkHelper, MicHelper).

These exercise the pure-Python logic only: subprocess-bound functions
(``query_log_show``, ``tshark_frame_epochs``) are not invoked here.
"""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

_SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"


def _load_common():
    """Import scripts/_correlate_common.py without polluting sys.path."""
    spec = importlib.util.spec_from_file_location(
        "_correlate_common_under_test", _SCRIPTS_DIR / "_correlate_common.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


common = _load_common()


def _write_alerts(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


def _make_db(path: Path, snapshots: list[tuple[int, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "CREATE TABLE snapshots (id INTEGER PRIMARY KEY, source TEXT,"
            " captured_at TEXT, host TEXT, row_count INTEGER, sha256 TEXT)"
        )
        conn.executemany(
            "INSERT INTO snapshots(id, source, captured_at, host, row_count, sha256)"
            " VALUES (?, 'ps', ?, 'h', 0, ?)",
            [(sid, ts, f"hash{sid}") for sid, ts in snapshots],
        )
        conn.commit()
    finally:
        conn.close()


def test_parse_since_units():
    assert common.parse_since("30s") == 30
    assert common.parse_since("5m") == 300
    assert common.parse_since("2h") == 7200
    assert common.parse_since("1d") == 86400


def test_parse_since_rejects_garbage():
    import argparse

    with pytest.raises(argparse.ArgumentTypeError):
        common.parse_since("forever")


def test_load_flagged_skips_info_by_default(tmp_path: Path):
    alerts = tmp_path / "alerts.jsonl"
    _write_alerts(alerts, [
        {"snapshot_id": 1, "process_name": "p1", "pid": 10, "severity": "info"},
        {"snapshot_id": 2, "process_name": "p2", "pid": 20, "severity": "warn"},
        {"snapshot_id": 3, "process_name": "p3", "pid": 30, "severity": "alert"},
    ])
    out = common.load_flagged(alerts)
    assert [e.process_name for e in out] == ["p2", "p3"]
    out_all = common.load_flagged(alerts, include_info=True)
    assert len(out_all) == 3


def test_load_flagged_handles_malformed_lines(tmp_path: Path):
    alerts = tmp_path / "alerts.jsonl"
    alerts.write_text(
        '{"snapshot_id":1,"process_name":"p","severity":"warn"}\n'
        "not json at all\n"
        "\n"
        '{"snapshot_id":2,"process_name":"q","severity":"alert"}\n',
        encoding="utf-8",
    )
    out = common.load_flagged(alerts)
    assert [e.line_no for e in out] == [1, 4]


def test_resolve_snapshot_times_joins_db(tmp_path: Path):
    alerts = tmp_path / "alerts.jsonl"
    db = tmp_path / "tcp.db"
    t1 = "2026-05-30T12:00:00+00:00"
    t2 = "2026-05-30T13:00:00+00:00"
    _write_alerts(alerts, [
        {"snapshot_id": 1, "process_name": "a", "severity": "warn"},
        {"snapshot_id": 2, "process_name": "b", "severity": "alert"},
        {"snapshot_id": 99, "process_name": "c", "severity": "warn"},
    ])
    _make_db(db, [(1, t1), (2, t2)])
    resolved = common.resolve_snapshot_times(common.load_flagged(alerts), db)
    by_proc = {e.process_name: e for e in resolved}
    assert by_proc["a"].captured_at == datetime(2026, 5, 30, 12, 0, tzinfo=UTC)
    assert by_proc["b"].captured_at == datetime(2026, 5, 30, 13, 0, tzinfo=UTC)
    assert by_proc["c"].captured_at is None


def test_correlate_by_name_and_time_window(tmp_path: Path):
    base = datetime(2026, 5, 30, 12, 0, tzinfo=UTC)
    fe = common.FlaggedEntry(
        line_no=1, snapshot_id=1, process_name="zoom.us", pid=10,
        rule="r", severity="warn", captured_at=base,
    )
    events = [
        common.LogEvent(time=base - timedelta(seconds=10), process_name="zoom.us"),
        common.LogEvent(time=base + timedelta(seconds=1000), process_name="zoom.us"),
        common.LogEvent(time=base, process_name="other"),
    ]
    counts = common.correlate_by_name_and_time([fe], events, window_seconds=60)
    assert counts == {1: 1}


def test_correlate_by_time_pcap_window():
    base = datetime(2026, 5, 30, 12, 0, tzinfo=UTC)
    fe = common.FlaggedEntry(
        line_no=7, snapshot_id=1, process_name="x", pid=1,
        rule="r", severity="alert", captured_at=base,
    )
    center = base.timestamp()
    epochs = [center - 1000, center - 5, center, center + 5, center + 1000]
    counts = common.correlate_by_time([fe], epochs, window_seconds=60)
    assert counts == {7: 3}


def test_correlate_by_time_skips_unresolved():
    fe = common.FlaggedEntry(
        line_no=1, snapshot_id=None, process_name="x", pid=1,
        rule="r", severity="alert", captured_at=None,
    )
    counts = common.correlate_by_time([fe], [1.0, 2.0, 3.0], window_seconds=60)
    assert counts == {1: 0}


def test_parse_log_show_ndjson_extracts_basename():
    sample = (
        '{"timestamp":"2026-05-30 12:00:00.123456+0000",'
        '"processImagePath":"/Applications/zoom.us.app/Contents/MacOS/zoom.us"}\n'
        "header line not json\n"
        '{"timestamp":"2026-05-30 12:00:05.000000+0000","process":"Mail"}\n'
    )
    events = common.parse_log_show_ndjson(sample)
    assert [e.process_name for e in events] == ["zoom.us", "Mail"]
    assert events[0].time == datetime(2026, 5, 30, 12, 0, 0, 123456, tzinfo=UTC)


def test_write_correlation_appends_and_chmods(tmp_path: Path):
    out = tmp_path / "logs" / "correlations.jsonl"
    common.write_correlation(out, {"a": 1})
    common.write_correlation(out, {"a": 2})
    lines = out.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line) for line in lines] == [{"a": 1}, {"a": 2}]
    assert (out.stat().st_mode & 0o777) == 0o600
    assert (out.parent.stat().st_mode & 0o777) == 0o700


def test_filter_by_since_drops_old_entries():
    now = datetime.now(UTC)
    fresh = common.FlaggedEntry(
        line_no=1, snapshot_id=1, process_name="p", pid=1,
        rule="r", severity="warn", captured_at=now - timedelta(seconds=10),
    )
    stale = common.FlaggedEntry(
        line_no=2, snapshot_id=2, process_name="q", pid=2,
        rule="r", severity="warn", captured_at=now - timedelta(days=2),
    )
    kept = common.filter_by_since([fresh, stale], since_seconds=3600)
    assert [e.line_no for e in kept] == [1]



def test_tshark_uses_wireshark_bundle_if_not_on_path(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(common.shutil, "which", lambda _: None)
    class Result:
        returncode = 0
        stdout = "1.0\n2.5\n"
        stderr = ""
    monkeypatch.setattr(common.subprocess, "run", lambda args, **kwargs: calls.append(args) or Result())
    assert common.tshark_frame_epochs(tmp_path / "capture.pcap") == [1.0, 2.5]
    assert calls[0][0].endswith("tshark")
