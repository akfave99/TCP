"""Tests for the psutil-backed self-sampler.

The tests fully mock ``psutil.process_iter`` so they run hermetically and
deterministically (no real processes inspected, no real psutil import
required at test-collection time).
"""

from __future__ import annotations

import gzip
import json
import sqlite3
import stat
import sys
import types
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tcp.sample import psutil_sampler
from tcp.sample.psutil_sampler import run_sample


class _FakeMemoryInfo:
    def __init__(self, rss: int, vms: int) -> None:
        self.rss = rss
        self.vms = vms


class _FakeProc:
    def __init__(self, info: dict) -> None:
        self._info = info

    def as_dict(self, attrs):
        return {k: self._info.get(k) for k in attrs}


class _FailingProc:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    def as_dict(self, attrs):
        raise self._exc


def _fake_psutil_module():
    mod = types.SimpleNamespace()

    class AccessDenied(Exception):
        pass

    class NoSuchProcess(Exception):
        pass

    mod.AccessDenied = AccessDenied
    mod.NoSuchProcess = NoSuchProcess
    return mod


def _make_procs(fake_psutil):
    return [
        _FakeProc(
            {
                "pid": 1,
                "ppid": 0,
                "name": "launchd",
                "exe": "/sbin/launchd",
                "username": "root",
                "num_threads": 4,
                "cpu_percent": 0.1,
                "memory_info": _FakeMemoryInfo(rss=2048, vms=4096),
                "num_fds": 32,
                "status": "running",
                "create_time": 1_700_000_000.0,
            }
        ),
        _FakeProc(
            {
                "pid": 42,
                "ppid": 1,
                "name": "python",
                "exe": "/usr/bin/python3",
                "username": "fixture-user",
                "num_threads": 7,
                "cpu_percent": 1.5,
                "memory_info": _FakeMemoryInfo(rss=10_485_760, vms=20_971_520),
                "num_fds": 16,
                "status": "sleeping",
                "create_time": 1_700_000_100.0,
            }
        ),
        _FailingProc(fake_psutil.AccessDenied()),
        _FailingProc(fake_psutil.NoSuchProcess()),
    ]


def test_run_sample_persists_snapshot_and_handles_failures(tmp_path: Path) -> None:
    fake_psutil = _fake_psutil_module()
    procs = _make_procs(fake_psutil)

    fixed_now = datetime(2026, 5, 17, 12, 34, 56, tzinfo=UTC)
    result = run_sample(
        data_dir=tmp_path,
        proc_iter=lambda: iter(procs),
        psutil_module=fake_psutil,
        now=fixed_now,
    )

    assert result.row_count == 2
    assert result.skipped == 2
    assert result.snapshot_id == 1
    assert result.jsonl_path.exists()
    assert result.db_path.exists()

    snaps_dir = tmp_path / "snapshots"
    assert stat.S_IMODE(snaps_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(result.jsonl_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(result.db_path.stat().st_mode) == 0o600

    with gzip.open(result.jsonl_path, "rb") as fh:
        lines = [json.loads(line) for line in fh.read().splitlines() if line]
    meta = lines[0]
    rows = lines[1:]
    assert meta["_type"] == "snapshot_meta"
    assert meta["source"] == "psutil"
    assert meta["row_count"] == 2
    assert meta["skipped"] == 2
    assert meta["sha256"] == result.sha256
    assert all(r["_type"] == "process" for r in rows)
    assert {r["pid"] for r in rows} == {1, 42}

    conn = sqlite3.connect(result.db_path)
    try:
        snap_count = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
        proc_count = conn.execute("SELECT COUNT(*) FROM processes").fetchone()[0]
        names = sorted(
            r[0] for r in conn.execute("SELECT name FROM processes ORDER BY pid")
        )
        sample_row = conn.execute(
            "SELECT mem_bytes, cpu_pct, threads, parent_pid, raw_json "
            "FROM processes WHERE pid = 42"
        ).fetchone()
    finally:
        conn.close()

    assert snap_count == 1
    assert proc_count == 2
    assert names == ["launchd", "python"]
    mem_bytes, cpu_pct, threads, ppid, raw_json = sample_row
    assert mem_bytes == 10_485_760
    assert cpu_pct == pytest.approx(1.5)
    assert threads == 7
    assert ppid == 1
    raw = json.loads(raw_json)
    assert raw["exe"] == "/usr/bin/python3"
    assert raw["rss"] == 10_485_760
    assert raw["vms"] == 20_971_520
    assert raw["num_fds"] == 16
    assert raw["status"] == "sleeping"


def test_collect_snapshot_skips_unexpected_errors(monkeypatch) -> None:
    fake_psutil = _fake_psutil_module()
    procs = [
        _FakeProc({"pid": 7, "name": "ok", "memory_info": _FakeMemoryInfo(1, 2)}),
        _FailingProc(RuntimeError("boom")),
    ]
    rows, skipped = psutil_sampler.collect_snapshot(
        proc_iter=lambda: iter(procs), psutil_module=fake_psutil
    )
    assert len(rows) == 1
    assert skipped == 1
    assert rows[0]["pid"] == 7


def test_two_samples_with_identical_processes_have_distinct_sha256(tmp_path: Path) -> None:
    """Mixing captured_at into the sha256 prevents UNIQUE collisions on back-to-back samples."""
    fake_psutil = _fake_psutil_module()

    def procs_factory():
        return iter(_make_procs(fake_psutil))

    r1 = run_sample(
        data_dir=tmp_path,
        proc_iter=procs_factory,
        psutil_module=fake_psutil,
        now=datetime(2026, 5, 17, 12, 0, 0, tzinfo=UTC),
    )
    r2 = run_sample(
        data_dir=tmp_path,
        proc_iter=procs_factory,
        psutil_module=fake_psutil,
        now=datetime(2026, 5, 17, 12, 0, 1, tzinfo=UTC),
    )
    assert r1.sha256 != r2.sha256
    assert r1.snapshot_id != r2.snapshot_id


def test_module_importable_without_psutil(monkeypatch) -> None:
    """Top-level import of the sampler must not require psutil to be installed."""
    monkeypatch.setitem(sys.modules, "psutil", None)
    import importlib

    mod = importlib.reload(psutil_sampler)
    assert hasattr(mod, "run_sample")

