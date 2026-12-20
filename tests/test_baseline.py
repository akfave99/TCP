"""Tests for the baseline builder."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path

import pytest
from click.testing import CliRunner

from tcp import cli
from tcp.baseline import build
from tcp.storage import connect, ensure_schema


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


def _insert_snapshot(
    conn: sqlite3.Connection,
    *,
    source: str,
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
        conn.execute(
            "INSERT INTO processes (snapshot_id, pid, name, user, mem_bytes,"
            " cpu_pct, threads, ports, energy_impact, parent_pid, raw_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                sid, p.get("pid"), p.get("name"), p.get("user"),
                p.get("mem_bytes"), p.get("cpu_pct"), p.get("threads"),
                p.get("ports"), p.get("energy_impact"), p.get("parent_pid"),
                "{}",
            ),
        )
    return sid


def _seed_three_snapshots(home: Path, name: str = "Firefox") -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        for i in range(3):
            _insert_snapshot(
                conn,
                source="psutil",
                captured_at=f"2026-05-17T0{i}:00:00Z",
                sha=f"sha-{name}-{i}",
                processes=[
                    {
                        "pid": 100 + i, "name": name, "user": "fixture-user",
                        "mem_bytes": (100 + i) * 1024 * 1024,
                        "cpu_pct": 1.0 + i, "threads": 10 + i,
                    },
                    {
                        "pid": 200 + i, "name": "ssh", "user": "fixture-user",
                        "mem_bytes": 5 * 1024 * 1024,
                        "cpu_pct": 0.1, "threads": 1,
                    },
                ],
            )
        conn.commit()
    finally:
        conn.close()


def test_build_produces_rows_per_metric(home: Path) -> None:
    _seed_three_snapshots(home)
    result = build()
    assert result["rows_upserted"] > 0
    assert result["min_samples"] == 3

    conn = connect()
    try:
        rows = conn.execute(
            "SELECT metric, sample_count, mean, stddev, p50, p95,"
            " first_seen, last_seen"
            " FROM baselines WHERE process_name='Firefox' AND source='psutil'"
            " ORDER BY metric"
        ).fetchall()
    finally:
        conn.close()
    by_metric = {r[0]: r for r in rows}
    assert set(by_metric) == {"mem_mb", "cpu_pct", "threads"}
    for metric, (_m, n, mean, sd, p50, p95, first, last) in by_metric.items():
        assert n == 3, metric
        assert mean is not None
        assert sd is not None and sd >= 0
        assert p50 is not None and p95 is not None
        assert first == "2026-05-17T00:00:00Z"
        assert last == "2026-05-17T02:00:00Z"
    mem = by_metric["mem_mb"]
    assert mem[2] == pytest.approx(101.0)


def test_build_skips_groups_below_min_samples(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        _insert_snapshot(
            conn, source="psutil", captured_at="2026-05-17T00:00:00Z",
            sha="sha-once",
            processes=[
                {"pid": 1, "name": "OnlyOnce",
                 "mem_bytes": 1024 * 1024, "cpu_pct": 0.0, "threads": 1}
            ],
        )
        conn.commit()
    finally:
        conn.close()

    result = build(min_samples=3)
    assert result["rows_upserted"] == 0
    assert result["rows_skipped_min_samples"] >= 1

    conn = connect()
    try:
        n = conn.execute(
            "SELECT COUNT(*) FROM baselines WHERE process_name='OnlyOnce'"
        ).fetchone()[0]
    finally:
        conn.close()
    assert n == 0


def test_build_is_idempotent(home: Path) -> None:
    _seed_three_snapshots(home)
    r1 = build()
    r2 = build()
    assert r1["rows_upserted"] == r2["rows_upserted"]

    conn = connect()
    try:
        total = conn.execute("SELECT COUNT(*) FROM baselines").fetchone()[0]
    finally:
        conn.close()
    assert total == r1["rows_upserted"]


def test_build_tolerates_null_columns(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        for i in range(3):
            _insert_snapshot(
                conn, source="psutil",
                captured_at=f"2026-05-17T0{i}:00:00Z",
                sha=f"sha-null-{i}",
                processes=[
                    {
                        "pid": 7, "name": "Foo",
                        "mem_bytes": (10 + i) * 1024 * 1024,
                        "cpu_pct": None,  # all NULL — should be filtered out
                        "threads": 2,
                        "ports": None, "energy_impact": None,
                    }
                ],
            )
        conn.commit()
    finally:
        conn.close()

    build()

    conn = connect()
    try:
        rows = {
            r[0]: r[1] for r in conn.execute(
                "SELECT metric, sample_count FROM baselines"
                " WHERE process_name='Foo'"
            )
        }
    finally:
        conn.close()
    assert rows.get("mem_mb") == 3
    assert rows.get("threads") == 3
    assert "cpu_pct" not in rows  # all NULL → below min_samples → skipped


def test_build_separates_baselines_by_source(home: Path) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        for i in range(3):
            _insert_snapshot(
                conn, source="psutil",
                captured_at=f"2026-05-17T0{i}:00:00Z",
                sha=f"sha-mix-p-{i}",
                processes=[{"pid": 1, "name": "Mix",
                            "mem_bytes": 50 * 1024 * 1024,
                            "cpu_pct": 1.0, "threads": 4}],
            )
        for i in range(3):
            _insert_snapshot(
                conn, source="activity-monitor-rtf",
                captured_at=f"2026-05-18T0{i}:00:00Z",
                sha=f"sha-mix-r-{i}",
                processes=[{"pid": 2, "name": "Mix",
                            "mem_bytes": 80 * 1024 * 1024,
                            "cpu_pct": 5.0, "threads": 12,
                            "ports": 100, "energy_impact": 0.2}],
            )
        conn.commit()
    finally:
        conn.close()

    build()

    conn = connect()
    try:
        sources = sorted({
            r[0] for r in conn.execute(
                "SELECT source FROM baselines WHERE process_name='Mix'"
            )
        })
    finally:
        conn.close()
    assert sources == ["activity-monitor-rtf", "psutil"]


def test_cli_baseline_build_and_show(home: Path) -> None:
    _seed_three_snapshots(home)
    runner = CliRunner()
    built = runner.invoke(cli.main, ["baseline", "build"])
    assert built.exit_code == 0, built.output
    assert "baseline build" in built.output

    shown = runner.invoke(cli.main, ["baseline", "show", "Firefox"])
    assert shown.exit_code == 0, shown.output
    assert "Firefox" in shown.output
    assert "psutil" in shown.output
    assert "mem_mb" in shown.output
    assert "cpu_pct" in shown.output

    missing = runner.invoke(cli.main, ["baseline", "show", "Nonexistent"])
    assert missing.exit_code == 0, missing.output
    assert "no baseline rows" in missing.output


def test_cli_baseline_help_lists_subcommands(home: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(cli.main, ["baseline", "--help"])
    assert result.exit_code == 0, result.output
    assert "build" in result.output
    assert "show" in result.output

