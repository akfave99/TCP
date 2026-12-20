"""End-to-end smoke test for the full TCP lifecycle.

Gated by ``TCP_RUN_E2E=1``. The test uses a synthetic input and a
fresh ``TCP_HOME`` under ``tmp_path``; it does not move or modify the
user's actual data directory. The sampler does read the current process table.
The launchd ``install`` step is skipped; we exercise in-process ``watch run``.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

E2E_ON = os.environ.get("TCP_RUN_E2E") == "1"

pytestmark = pytest.mark.skipif(
    not E2E_ON,
    reason="set TCP_RUN_E2E=1 to run the end-to-end smoke",
)


def _invoke(cmd_args: list[str]) -> "object":
    """Invoke ``tcp ...`` via CliRunner and assert exit code 0."""
    from tcp.cli import main

    result = CliRunner().invoke(main, cmd_args, catch_exceptions=False)
    assert result.exit_code == 0, (
        f"`tcp {' '.join(cmd_args)}` exited "
        f"{result.exit_code}\n--- output ---\n{result.output}"
    )
    return result


@pytest.fixture
def spy_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point TCP_HOME at a throwaway directory for the entire test.

    Also pins the sampler's module-level ``DEFAULT_DATA_DIR`` to the same
    path. ``DEFAULT_DATA_DIR`` is captured at import time, so without this
    pin the CLI ``sample`` / ``watch run`` commands would write to the
    real ``~/.tcp`` even when the env var is set.
    """
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    monkeypatch.setattr(
        "tcp.sample.psutil_sampler.DEFAULT_DATA_DIR", root,
    )
    return root


def test_e2e_smoke(spy_home: Path, tmp_path: Path) -> None:
    # The parser also supports tab-separated fixtures with an .rtf extension.
    fixture = tmp_path / "activity-fixture.rtf"
    rows = []
    for index in range(2):
        row = [""] * 32
        row[0], row[5], row[6] = f"fixture-process-{index}", str(100 + index), "fixture"
        row[7], row[8], row[9], row[10] = "10 MB", "4", "8", "0.1"
        rows.append("\t".join(row))
    fixture.write_text("\n".join(rows) + "\n", encoding="utf-8")

    started = time.monotonic()

    # (c) status — bootstraps layout, creates 0700 dirs and the DB.
    _invoke(["status"])
    assert spy_home.is_dir()
    for d in (spy_home, spy_home / "snapshots", spy_home / "db", spy_home / "logs"):
        assert stat.S_IMODE(d.stat().st_mode) == 0o700, f"{d} mode != 0o700"

    # (d) Ingest the synthetic input as snapshot #1.
    _invoke(["ingest", str(fixture)])
    db = spy_home / "db" / "tcp.db"
    assert db.exists() and stat.S_IMODE(db.stat().st_mode) == 0o600
    with sqlite3.connect(db) as conn:
        conn.row_factory = sqlite3.Row
        snap = conn.execute(
            "SELECT id, source, row_count FROM snapshots WHERE id = 1"
        ).fetchone()
        assert snap is not None, "ingest did not create snapshot #1"
        assert snap["source"] == "activity-monitor-rtf"
        assert snap["row_count"] == 2, snap["row_count"]
        proc_count = conn.execute(
            "SELECT COUNT(*) FROM processes WHERE snapshot_id = 1"
        ).fetchone()[0]
        assert proc_count == 2

    # (e) Self-sample 3x with short sleeps so captured_at + sha256 differ.
    for _ in range(3):
        _invoke(["sample"])
        time.sleep(0.5)
    with sqlite3.connect(db) as conn:
        psutil_rows = conn.execute(
            "SELECT id, sha256 FROM snapshots WHERE source = 'psutil'"
        ).fetchall()
        assert len(psutil_rows) == 3, len(psutil_rows)
        shas = {r[1] for r in psutil_rows}
        assert len(shas) == 3, f"expected 3 distinct sha256, got {shas}"

    # (f) Build baselines. With 3 psutil samples and min_samples=3, we
    # expect a nonzero number of baseline rows.
    _invoke(["baseline", "build"])
    with sqlite3.connect(db) as conn:
        baseline_rows = conn.execute("SELECT COUNT(*) FROM baselines").fetchone()[0]
        assert baseline_rows > 0, "baseline build produced 0 rows"

    # (g) Analyze snapshot 1 with --log. With no prior snapshots, every
    # process is NEW_PROCESS, so anomalies > 0 is guaranteed. alerts.jsonl
    # must exist with 0600.
    _invoke(["analyze", "--snapshot-id", "1", "--log"])
    with sqlite3.connect(db) as conn:
        anomaly_count = conn.execute("SELECT COUNT(*) FROM anomalies").fetchone()[0]
        assert anomaly_count > 0, "analyze produced 0 anomalies"
    alerts_log = spy_home / "logs" / "alerts.jsonl"
    assert alerts_log.exists(), "alerts.jsonl was not created"
    assert stat.S_IMODE(alerts_log.stat().st_mode) == 0o600

    # (h) Real watch run (in-process — no launchctl bootstrap in tests).
    # Must add another snapshot and complete cleanly.
    _invoke(["watch", "run", "--no-notify", "--no-log"])
    with sqlite3.connect(db) as conn:
        total_snaps = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
        assert total_snaps >= 5, f"watch run did not add a snapshot (have {total_snaps})"

    # (i) Doctor --json. All non-Ollama checks must PASS; Ollama-related
    # checks are allowed to FAIL/SKIP because Ollama is not required.
    from tcp.cli import main

    doctor_result = CliRunner().invoke(main, ["doctor", "--json"])
    assert doctor_result.output.strip(), "doctor produced no output"
    payload = json.loads(doctor_result.output)
    assert "checks" in payload and "ok" in payload
    # Ollama-related checks are allowed to FAIL/SKIP — Ollama is not a
    # smoke-test prerequisite. ``plist_safety`` is SKIP because we never
    # install the LaunchAgent in tests. Everything else must PASS.
    ollama_names = {"llm_ollama_reachable", "llm_model_present"}
    skippable = {"plist_safety"}
    for c in payload["checks"]:
        if c["name"] in ollama_names:
            assert c["status"] in ("PASS", "FAIL", "SKIP"), c
            continue
        if c["name"] in skippable:
            assert c["status"] in ("PASS", "SKIP"), c
            continue
        assert c["status"] == "PASS", f"non-Ollama check not PASS: {c}"

    # (j) Privacy spot-check: neither the anomalies table nor alerts.jsonl
    # may contain a /Users/ path. The redaction layer strips them.
    with sqlite3.connect(db) as conn:
        leaked_db = conn.execute(
            "SELECT COUNT(*) FROM anomalies WHERE message LIKE '%/Users/%'"
        ).fetchone()[0]
        assert leaked_db == 0, f"anomalies table leaks /Users/: {leaked_db} row(s)"
    log_text = alerts_log.read_text(encoding="utf-8")
    assert "/Users/" not in log_text, "alerts.jsonl leaks /Users/"

    elapsed = time.monotonic() - started
    assert elapsed < 30.0, f"smoke took {elapsed:.1f}s, target < 30s"

