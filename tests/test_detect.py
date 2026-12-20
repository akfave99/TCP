"""Tests for the rules + z-score anomaly detector (T5)."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path

import pytest
from click.testing import CliRunner

from tcp import cli
from tcp.detect import detect
from tcp.storage import connect, ensure_schema


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


def _insert_snapshot(
    conn: sqlite3.Connection,
    *,
    source: str = "psutil",
    captured_at: str,
    sha: str,
    processes: Iterable[Mapping[str, object]],
) -> int:
    plist = list(processes)
    cur = conn.execute(
        "INSERT INTO snapshots (source, captured_at, host, row_count, sha256)"
        " VALUES (?, ?, ?, ?, ?)",
        (source, captured_at, "testhost", len(plist), sha),
    )
    sid = int(cur.lastrowid)
    for p in plist:
        raw = p.get("raw_json")
        if raw is None:
            import json as _json
            exe = p.get("exe")
            raw = _json.dumps({"exe": exe}) if exe is not None else "{}"
        conn.execute(
            "INSERT INTO processes (snapshot_id, pid, name, user, mem_bytes,"
            " cpu_pct, threads, ports, energy_impact, parent_pid, raw_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                sid, p.get("pid"), p.get("name"), p.get("user"),
                p.get("mem_bytes"), p.get("cpu_pct"), p.get("threads"),
                p.get("ports"), p.get("energy_impact"), p.get("parent_pid"),
                raw,
            ),
        )
    return sid


def _insert_baseline(
    conn: sqlite3.Connection, *, name: str, source: str, metric: str,
    mean: float | None, stddev: float | None, p50: float | None = None,
    p95: float | None = None, n: int = 10,
) -> None:
    conn.execute(
        "INSERT INTO baselines (process_name, source, metric, mean, stddev,"
        " p50, p95, sample_count, first_seen, last_seen, computed_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (name, source, metric, mean, stddev, p50, p95, n,
         "2026-01-01T00:00:00Z", "2026-05-01T00:00:00Z",
         "2026-05-17T00:00:00Z"),
    )


def test_zscore_mem_alert(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        _insert_baseline(conn, name="FakeProc", source="psutil",
                         metric="mem_mb", mean=100.0, stddev=10.0,
                         p50=100.0, p95=120.0, n=10)
        sid = _insert_snapshot(
            conn, captured_at="2026-05-17T01:00:00Z", sha="sha-z-1",
            processes=[{"pid": 42, "name": "FakeProc",
                        "mem_bytes": 200 * 1024 * 1024,
                        "cpu_pct": 1.0, "threads": 4}],
        )
        conn.commit()
    finally:
        conn.close()

    findings = detect(snapshot_id=sid)
    mem = [f for f in findings if f.rule == "ZSCORE_MEM"]
    assert len(mem) == 1
    assert mem[0].severity == "alert"
    assert mem[0].score == pytest.approx(10.0)
    assert mem[0].pid == 42
    assert mem[0].process_name == "FakeProc"


def test_new_process(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        _insert_snapshot(
            conn, captured_at="2026-05-17T00:00:00Z", sha="sha-prior",
            processes=[{"pid": 1, "name": "OldProc",
                        "mem_bytes": 1024 * 1024,
                        "cpu_pct": 0.1, "threads": 1}],
        )
        sid = _insert_snapshot(
            conn, captured_at="2026-05-17T01:00:00Z", sha="sha-new",
            processes=[
                {"pid": 1, "name": "OldProc", "mem_bytes": 1024 * 1024,
                 "cpu_pct": 0.1, "threads": 1},
                {"pid": 2, "name": "BrandNew", "mem_bytes": 2 * 1024 * 1024,
                 "cpu_pct": 0.2, "threads": 1},
            ],
        )
        conn.commit()
    finally:
        conn.close()

    findings = detect(snapshot_id=sid)
    new = [f for f in findings if f.rule == "NEW_PROCESS"]
    assert {f.process_name for f in new} == {"BrandNew"}
    assert new[0].severity == "info"



def test_zero_stddev_does_not_emit_or_crash(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        _insert_baseline(conn, name="Flat", source="psutil",
                         metric="mem_mb", mean=50.0, stddev=0.0,
                         p50=50.0, p95=50.0, n=10)
        sid = _insert_snapshot(
            conn, captured_at="2026-05-17T01:00:00Z", sha="sha-flat",
            processes=[{"pid": 9, "name": "Flat",
                        "mem_bytes": 500 * 1024 * 1024,
                        "cpu_pct": 0.0, "threads": 1}],
        )
        conn.commit()
    finally:
        conn.close()

    findings = detect(snapshot_id=sid)
    assert [f for f in findings if f.rule == "ZSCORE_MEM"] == []


def test_zscore_cpu_warn(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        _insert_baseline(conn, name="Cpuhog", source="psutil",
                         metric="cpu_pct", mean=5.0, stddev=1.0,
                         p50=5.0, p95=7.0, n=10)
        sid = _insert_snapshot(
            conn, captured_at="2026-05-17T01:00:00Z", sha="sha-cpu",
            processes=[{"pid": 11, "name": "Cpuhog",
                        "mem_bytes": 10 * 1024 * 1024,
                        "cpu_pct": 9.0, "threads": 1}],
        )
        conn.commit()
    finally:
        conn.close()

    findings = detect(snapshot_id=sid)
    cpu = [f for f in findings if f.rule == "ZSCORE_CPU"]
    assert len(cpu) == 1
    assert cpu[0].severity == "warn"
    assert cpu[0].score == pytest.approx(4.0)


def test_thread_explosion(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        _insert_baseline(conn, name="Forker", source="psutil",
                         metric="threads", mean=5.0, stddev=1.0,
                         p50=5.0, p95=10.0, n=10)
        sid = _insert_snapshot(
            conn, captured_at="2026-05-17T01:00:00Z", sha="sha-thr",
            processes=[{"pid": 21, "name": "Forker",
                        "mem_bytes": 10 * 1024 * 1024,
                        "cpu_pct": 1.0, "threads": 50}],
        )
        conn.commit()
    finally:
        conn.close()

    findings = detect(snapshot_id=sid)
    thr = [f for f in findings if f.rule == "THREAD_EXPLOSION"]
    assert len(thr) == 1
    assert thr[0].severity == "warn"
    assert thr[0].pid == 21


def test_z_below_min_baseline_samples_skipped(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        _insert_baseline(conn, name="Tiny", source="psutil",
                         metric="mem_mb", mean=10.0, stddev=1.0,
                         p50=10.0, p95=12.0, n=2)
        sid = _insert_snapshot(
            conn, captured_at="2026-05-17T01:00:00Z", sha="sha-tiny",
            processes=[{"pid": 5, "name": "Tiny",
                        "mem_bytes": 100 * 1024 * 1024,
                        "cpu_pct": 0.0, "threads": 1}],
        )
        conn.commit()
    finally:
        conn.close()

    findings = detect(snapshot_id=sid)
    assert [f for f in findings if f.rule == "ZSCORE_MEM"] == []


def test_detect_is_idempotent(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        _insert_baseline(conn, name="FakeProc", source="psutil",
                         metric="mem_mb", mean=100.0, stddev=10.0,
                         p50=100.0, p95=120.0, n=10)
        sid = _insert_snapshot(
            conn, captured_at="2026-05-17T01:00:00Z", sha="sha-idem",
            processes=[{"pid": 42, "name": "FakeProc",
                        "mem_bytes": 200 * 1024 * 1024,
                        "cpu_pct": 1.0, "threads": 4}],
        )
        conn.commit()
    finally:
        conn.close()

    first = detect(snapshot_id=sid)
    conn = connect()
    try:
        n_first = conn.execute(
            "SELECT COUNT(*) FROM anomalies WHERE snapshot_id = ?", (sid,)
        ).fetchone()[0]
    finally:
        conn.close()
    assert n_first == len(first) and n_first >= 1

    detect(snapshot_id=sid)
    conn = connect()
    try:
        n_second = conn.execute(
            "SELECT COUNT(*) FROM anomalies WHERE snapshot_id = ?", (sid,)
        ).fetchone()[0]
    finally:
        conn.close()
    assert n_second == n_first


def test_defaults_to_latest_snapshot(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        _insert_snapshot(
            conn, captured_at="2026-05-17T00:00:00Z", sha="sha-a",
            processes=[{"pid": 1, "name": "Stable", "mem_bytes": 1024 * 1024,
                        "cpu_pct": 0.1, "threads": 1}],
        )
        sid_b = _insert_snapshot(
            conn, captured_at="2026-05-17T01:00:00Z", sha="sha-b",
            processes=[{"pid": 2, "name": "Surprise",
                        "mem_bytes": 2 * 1024 * 1024,
                        "cpu_pct": 0.1, "threads": 1}],
        )
        conn.commit()
    finally:
        conn.close()

    findings = detect()
    assert any(f.rule == "NEW_PROCESS" and f.process_name == "Surprise"
               for f in findings)
    assert all(f.snapshot_id == sid_b for f in findings)


def test_message_privacy(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        _insert_baseline(conn, name="FakeProc", source="psutil",
                         metric="mem_mb", mean=100.0, stddev=10.0,
                         p50=100.0, p95=120.0, n=10)
        sid = _insert_snapshot(
            conn, captured_at="2026-05-17T01:00:00Z", sha="sha-priv",
            processes=[{"pid": 42, "name": "FakeProc",
                        "mem_bytes": 200 * 1024 * 1024,
                        "cpu_pct": 1.0, "threads": 4}],
        )
        conn.commit()
    finally:
        conn.close()

    findings = detect(snapshot_id=sid)
    for f in findings:
        assert "/" not in f.message
        assert "\\" not in f.message
        assert "=" in f.message or f.rule == "NEW_PROCESS"


def test_cli_analyze_runs(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        sid = _insert_snapshot(
            conn, captured_at="2026-05-17T00:00:00Z", sha="sha-cli",
            processes=[{"pid": 1, "name": "Hello", "mem_bytes": 1024 * 1024,
                        "cpu_pct": 0.1, "threads": 1}],
        )
        conn.commit()
    finally:
        conn.close()

    runner = CliRunner()
    result = runner.invoke(cli.main, ["analyze", "--snapshot-id", str(sid)])
    assert result.exit_code == 0, result.output
    assert "NEW_PROCESS" in result.output


def test_cli_analyze_no_snapshots(home: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(cli.main, ["analyze"])
    assert result.exit_code == 0, result.output
    assert "0 findings" in result.output

