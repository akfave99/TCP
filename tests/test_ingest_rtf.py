"""Tests for the Activity Monitor RTF ingester."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest
from click.testing import CliRunner

from tcp import cli
from tcp.ingest import activity_monitor_rtf as ingest_mod
from tcp.ingest.activity_monitor_rtf import (
    _normalize_row,
    _parse_int,
    _parse_size,
    ingest_rtf,
    parse_captured_at_from_filename,
)

_rtf_override = os.environ.get("TCP_E2E_RTF")
REAL_RTF = Path(_rtf_override).expanduser() if _rtf_override else None


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


# ---------- pure-function unit tests ----------


def test_parse_size_handles_units_and_commas() -> None:
    assert _parse_size("0 bytes") == 0
    assert _parse_size("537 KB") == 537 * 1024
    assert _parse_size("1.2 MB") == int(round(1.2 * 1024 * 1024))
    assert _parse_size("1.17 GB") == int(round(1.17 * 1024**3))
    assert _parse_size("1,024 KB") == 1024 * 1024


def test_parse_size_null_tokens() -> None:
    for token in ("", "  ", "(null)", "-"):
        assert _parse_size(token) is None


def test_parse_int_handles_commas_and_nulls() -> None:
    assert _parse_int("2,255") == 2255
    assert _parse_int("0") == 0
    assert _parse_int("(null)") is None
    assert _parse_int("-") is None
    assert _parse_int("") is None


def test_parse_captured_at_from_filename() -> None:
    assert (
        parse_captured_at_from_filename("saturday may 16 2201.rtf", year=2026)
        == "2026-05-16T22:01"
    )
    assert parse_captured_at_from_filename("no-date-here.rtf") is None


def test_normalize_row_required_fields() -> None:
    row = [
        " ExampleApp", "1.2 MB", "537 KB", "2,255", "1,701",
        "1234", "fixture-user", "1.17 GB", "104", "1,027",
        "7.1", "3:31:58.79", "154", "Apple", "0.0",
        "0.05", "0 bytes", "0 bytes", "0 bytes", "No",
        "No", "No", "(null)", "No", "0 bytes",
        "0 bytes", "-", "0 bytes", "0 bytes", "Yes",
        "(null)", "",
    ]
    n = _normalize_row(row)
    assert n["name"] == "ExampleApp"
    assert n["pid"] == 1234
    assert n["user"] == "fixture-user"
    assert n["mem_bytes"] == int(round(1.17 * 1024**3))
    assert n["cpu_pct"] == 7.1
    assert n["threads"] == 104
    assert n["ports"] == 1027
    assert n["energy_impact"] == 0.05
    assert n["parent_pid"] is None


def test_normalize_row_null_tokens_become_none() -> None:
    row = [" mdworker_shared"] + [""] * 5 + ["(null)"] + ["-"] * 4 + ["(null)"] * 21
    n = _normalize_row(row)
    assert n["name"] == "mdworker_shared"
    assert n["pid"] is None
    assert n["user"] is None
    assert n["mem_bytes"] is None
    assert n["cpu_pct"] is None
    assert n["threads"] is None
    assert n["ports"] is None
    assert n["energy_impact"] is None


# ---------- end-to-end against synthetic fixture ----------


def _write_fixture(path: Path, rows: list[list[str]]) -> None:
    lines = ["\t".join(r) for r in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _sample_row(name: str, pid: int) -> list[str]:
    base = [
        f" {name}", "1.2 MB", "293 KB", "100", "50",
        str(pid), "fixture-user", "10.5 MB", "5", "120",
        "0.4", "0.10", "(null)", "Apple", "0.0",
        "0.01", "0 bytes", "0 bytes", "0 bytes", "No",
        "No", "No", "(null)", "No", "0 bytes",
        "0 bytes", "-", "0 bytes", "0 bytes", "No",
        "(null)", "",
    ]
    return base


def test_ingest_fixture_round_trip(home: Path, tmp_path: Path) -> None:
    fx = tmp_path / "saturday may 16 2201.rtf"
    _write_fixture(fx, [_sample_row("proc-a", 100), _sample_row("proc-b", 200)])
    result = ingest_rtf(fx)
    assert result["inserted"] is True
    assert result["row_count"] == 2
    assert result["captured_at"] == "2026-05-16T22:01"
    assert result["source"] == "activity-monitor-rtf"

    with sqlite3.connect(home / "db" / "tcp.db") as conn:
        snaps = conn.execute(
            "SELECT id, source, captured_at, row_count, sha256 FROM snapshots"
        ).fetchall()
        assert len(snaps) == 1
        rows = conn.execute(
            "SELECT pid, name, user, mem_bytes, cpu_pct, threads, ports, energy_impact, raw_json"
            " FROM processes ORDER BY pid"
        ).fetchall()
    assert [r[0] for r in rows] == [100, 200]
    assert [r[1] for r in rows] == ["proc-a", "proc-b"]
    assert all(r[2] == "fixture-user" for r in rows)
    assert rows[0][3] == int(round(10.5 * 1024 * 1024))
    assert rows[0][4] == 0.4
    assert rows[0][5] == 5
    assert rows[0][6] == 120
    assert rows[0][7] == 0.01
    raw = json.loads(rows[0][8])
    assert len(raw) == 32
    assert raw[0] == " proc-a"


def test_ingest_is_idempotent_by_sha256(home: Path, tmp_path: Path) -> None:
    fx = tmp_path / "saturday may 16 2201.rtf"
    _write_fixture(fx, [_sample_row("proc-a", 100), _sample_row("proc-b", 200)])

    first = ingest_rtf(fx)
    second = ingest_rtf(fx)
    assert first["inserted"] is True
    assert second["inserted"] is False
    assert second["snapshot_id"] == first["snapshot_id"]

    with sqlite3.connect(home / "db" / "tcp.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM processes").fetchone()[0] == 2


def test_ingest_textutil_fallback(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Force the latin-1 fallback path when textutil is unavailable."""
    fx = tmp_path / "monday jan 5 0930.rtf"
    _write_fixture(fx, [_sample_row("proc-x", 42)])

    def _no_textutil(*args, **kwargs):
        raise FileNotFoundError("textutil")

    monkeypatch.setattr(ingest_mod.subprocess, "run", _no_textutil)
    result = ingest_rtf(fx)
    assert result["row_count"] == 1
    assert result["captured_at"] == "2026-01-05T09:30"


def test_cli_ingest_runs_against_fixture(home: Path, tmp_path: Path) -> None:
    fx = tmp_path / "saturday may 16 2201.rtf"
    _write_fixture(fx, [_sample_row("proc-a", 100)])

    runner = CliRunner()
    result = runner.invoke(cli.main, ["ingest", str(fx)])
    assert result.exit_code == 0, result.output
    assert "ingested snapshot" in result.output
    assert "1 rows" in result.output

    repeat = runner.invoke(cli.main, ["ingest", str(fx)])
    assert repeat.exit_code == 0, repeat.output
    assert "already ingested" in repeat.output


def test_cli_ingest_help_lists_options() -> None:
    runner = CliRunner()
    result = runner.invoke(cli.main, ["ingest", "--help"])
    assert result.exit_code == 0, result.output
    assert "--source" in result.output
    assert "--captured-at" in result.output


# ---------- real-file smoke test (skipped if the snapshot is absent) ----------


@pytest.mark.skipif(
    REAL_RTF is None or not REAL_RTF.is_file(),
    reason="set TCP_E2E_RTF to the original 548-row test snapshot",
)
def test_ingest_real_rtf_inserts_548_rows(home: Path) -> None:
    result = ingest_rtf(REAL_RTF)
    assert result["inserted"] is True
    assert result["row_count"] == 548
    assert result["captured_at"] == "2026-05-16T22:01"

    with sqlite3.connect(home / "db" / "tcp.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM processes").fetchone()[0] == 548
        firefox = conn.execute(
            "SELECT pid, mem_bytes, cpu_pct, threads, ports"
            " FROM processes WHERE name = 'Firefox' LIMIT 1"
        ).fetchone()
    assert firefox is not None
    pid, mem, cpu, threads, ports = firefox
    assert isinstance(pid, int) and pid > 0
    assert isinstance(mem, int) and mem > 100 * 1024 * 1024
    assert isinstance(cpu, float)
    assert isinstance(threads, int) and threads > 0
    assert isinstance(ports, int) and ports > 0
