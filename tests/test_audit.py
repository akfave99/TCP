"""Tests for tcp.audit (Layer E: hash-chained audit log)."""

from __future__ import annotations

import json
import re
import stat
from pathlib import Path

import pytest
from click.testing import CliRunner

from tcp import cli
from tcp.audit import append_entry, audit_path, walk_chain


@pytest.fixture
def spy_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


# ---------- chain integrity ----------

def test_chain_valid_for_n_entries(spy_home: Path) -> None:
    for i in range(5):
        append_entry(f"test.cmd{i}", integrity_ok=True, integrity_mode="enforce")
    result = walk_chain()
    assert result.ok
    assert result.total == 5


def test_chain_break_detected_at_correct_line(spy_home: Path) -> None:
    for i in range(4):
        append_entry(f"test.cmd{i}", integrity_ok=True, integrity_mode="enforce")
    path = audit_path()
    lines = path.read_text(encoding="utf-8").splitlines()
    # Flip a single character in line 3 (1-based). Edit a value field that
    # participates in the hash chain (e.g. integrity_ok true→fals0).
    target_line = lines[2]
    munged = target_line.replace('"integrity_ok":true', '"integrity_ok":false', 1)
    assert munged != target_line, "fixture assumption broke"
    lines[2] = munged
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = walk_chain()
    assert not result.ok
    assert result.first_break_line == 3


def test_chain_seq_gap_detected(spy_home: Path) -> None:
    for i in range(3):
        append_entry(f"test.cmd{i}", integrity_ok=True, integrity_mode="enforce")
    path = audit_path()
    lines = path.read_text(encoding="utf-8").splitlines()
    # Delete the middle entry so seq jumps 1 → 3.
    del lines[1]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = walk_chain()
    assert not result.ok
    assert result.first_break_line == 2
    assert "seq gap" in result.reason


def test_audit_log_permissions(spy_home: Path) -> None:
    append_entry("test.perm", integrity_ok=True, integrity_mode="enforce")
    path = audit_path()
    assert path.exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_argv_with_sensitive_path_not_stored_raw(
    spy_home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even if argv contains a /Users/ path, only the sha256 is persisted."""
    monkeypatch.setattr(
        "sys.argv",
        ["tcp", "ingest", "/Users/secret/leak/credentials.txt"],
    )
    append_entry("ingest", integrity_ok=True, integrity_mode="enforce")
    text = audit_path().read_text(encoding="utf-8")
    assert "/Users/" not in text, f"raw path leaked: {text!r}"
    assert "secret" not in text
    assert "credentials" not in text
    # ...but argv_sha256 must be present.
    obj = json.loads(text.splitlines()[0])
    assert re.fullmatch(r"[0-9a-f]{64}", obj["argv_sha256"])


def test_user_is_hashed_not_raw(spy_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USER", "alice_test_username_12345")
    append_entry("test.user", integrity_ok=True, integrity_mode="enforce")
    text = audit_path().read_text(encoding="utf-8")
    assert "alice_test_username_12345" not in text
    obj = json.loads(text.splitlines()[0])
    assert re.fullmatch(r"[0-9a-f]{64}", obj["user_sha256"])


def test_audit_verify_and_integrity_verify_are_themselves_logged(spy_home: Path) -> None:
    runner = CliRunner()
    runner.invoke(cli.main, ["integrity", "verify"])
    runner.invoke(cli.main, ["audit", "verify"])
    text = audit_path().read_text(encoding="utf-8")
    cmds = [json.loads(ln)["cmd"] for ln in text.splitlines() if ln.strip()]
    assert "integrity.verify" in cmds
    assert "audit.verify" in cmds


# ---------- CLI commands ----------

def test_audit_tail_default(spy_home: Path) -> None:
    for i in range(3):
        append_entry(f"x.{i}", integrity_ok=True, integrity_mode="enforce")
    runner = CliRunner()
    result = runner.invoke(cli.main, ["audit", "tail", "-n", "2"])
    assert result.exit_code == 0
    # Tail prints the file as of body-execution time (its own audit entry
    # is appended at context close), so we see the two most recent seeds.
    assert "x.1" in result.output
    assert "x.2" in result.output
    # ...and the tail invocation itself ends up in the on-disk log.
    text = audit_path().read_text(encoding="utf-8")
    cmds = [json.loads(ln)["cmd"] for ln in text.splitlines() if ln.strip()]
    assert "audit.tail" in cmds


def test_audit_stats_reports_chain_ok(spy_home: Path) -> None:
    append_entry("seed.a", integrity_ok=True, integrity_mode="enforce")
    runner = CliRunner()
    result = runner.invoke(cli.main, ["audit", "stats"])
    assert result.exit_code == 0
    assert "chain:    ok" in result.output
    assert "seed.a" in result.output


def test_audit_verify_exits_nonzero_on_break(spy_home: Path) -> None:
    for i in range(3):
        append_entry(f"y.{i}", integrity_ok=True, integrity_mode="enforce")
    path = audit_path()
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace('"integrity_ok":true', '"integrity_ok":false', 1)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(cli.main, ["audit", "verify"])
    # Group preflight appended one entry first, but the chain still has the
    # pre-existing break at line 2.
    assert result.exit_code != 0
    assert "line 2" in result.output or "line 2" in (result.stderr_bytes or b"").decode()


def test_entry_fields_complete(spy_home: Path) -> None:
    rec = append_entry("schema.check", integrity_ok=True, integrity_mode="enforce")
    expected = {
        "ts_utc", "seq", "cmd", "argv_sha256", "pid", "user_sha256",
        "integrity_ok", "integrity_mode", "note", "prev_hash", "self_hash",
    }
    assert expected.issubset(rec.keys())
    assert rec["seq"] == 1
    assert rec["prev_hash"] == "0" * 64
    assert re.fullmatch(r"[0-9a-f]{64}", rec["self_hash"])

