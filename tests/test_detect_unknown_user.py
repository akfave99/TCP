"""Tests for the layered UNKNOWN_USER rule (T16, rule version 2)."""

from __future__ import annotations

import importlib
import pwd
import shutil
from pathlib import Path

import pytest

from tcp.detect import detect
from tcp.storage import connect, data_dir, db_path, ensure_schema
from tests.test_detect import _insert_snapshot

# The package re-exports the ``detect`` function under the same name as
# the submodule, so we have to import the submodule explicitly to reach
# the rule helpers (``_load_detect_cfg``, ``DEFAULTS``, etc.).
detect_mod = importlib.import_module("tcp.detect.detect")


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


@pytest.fixture
def fake_passwd(monkeypatch: pytest.MonkeyPatch) -> set[str]:
    """Replace ``pwd.getpwnam`` with a hermetic in-memory passwd db."""
    real_users: set[str] = {"root", "fixture-user", "macports", "nobody", "daemon"}

    class _Pw:
        def __init__(self, name: str) -> None:
            self.pw_name = name

    def fake_getpwnam(name: str):
        if name in real_users:
            return _Pw(name)
        raise KeyError(name)

    monkeypatch.setattr(pwd, "getpwnam", fake_getpwnam)
    return real_users


def _seed_prior(home: Path, name: str, user: str) -> None:
    conn = connect()
    try:
        ensure_schema(conn)
        _insert_snapshot(
            conn, captured_at="2026-05-17T00:00:00Z", sha=f"sha-prior-{name}-{user}",
            processes=[{"pid": 1, "name": name, "user": user,
                        "mem_bytes": 1024, "cpu_pct": 0.0, "threads": 1}],
        )
        conn.commit()
    finally:
        conn.close()


def _seed_now(home: Path, name: str, user: str, *, exe: str | None = None) -> int:
    conn = connect()
    try:
        ensure_schema(conn)
        sid = _insert_snapshot(
            conn, captured_at="2026-05-17T01:00:00Z", sha=f"sha-now-{name}-{user}",
            processes=[{"pid": 2, "name": name, "user": user, "exe": exe,
                        "mem_bytes": 1024, "cpu_pct": 0.0, "threads": 1}],
        )
        conn.commit()
        return sid
    finally:
        conn.close()


def test_underscore_user_never_fires(home: Path, fake_passwd) -> None:
    _seed_prior(home, "modelmanagerd", "fixture-user")
    sid = _seed_now(home, "modelmanagerd", "_modelmanagerd",
                    exe="/usr/libexec/modelmanagerd")
    findings = [f for f in detect(snapshot_id=sid) if f.rule == "UNKNOWN_USER"]
    assert findings == []


def test_config_ignore_glob_extends_allowlist(
    home: Path, fake_passwd, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        detect_mod, "_load_detect_cfg",
        lambda: {**detect_mod.DEFAULTS,
                 "unknown_user_ignore_users": ("_*", "macports")},
    )
    _seed_prior(home, "port", "fixture-user")
    sid = _seed_now(home, "port", "macports", exe="/opt/local/bin/port")
    findings = [f for f in detect(snapshot_id=sid) if f.rule == "UNKNOWN_USER"]
    assert findings == []


def test_new_real_user_is_info(home: Path, fake_passwd) -> None:
    _seed_prior(home, "editor", "fixture-user")
    sid = _seed_now(home, "editor", "alice", exe="/Users/alice/bin/editor")
    # alice isn't in the fake passwd, so make her real for this test only.
    fake_passwd.add("alice")
    findings = [f for f in detect(snapshot_id=sid) if f.rule == "UNKNOWN_USER"]
    assert len(findings) == 1
    assert findings[0].severity == "info"


def test_root_escalation_on_non_system_path_is_alert(
    home: Path, fake_passwd
) -> None:
    _seed_prior(home, "sketchy", "fixture-user")
    sid = _seed_now(home, "sketchy", "root", exe="/Users/example/sketchy")
    findings = [f for f in detect(snapshot_id=sid) if f.rule == "UNKNOWN_USER"]
    assert len(findings) == 1
    assert findings[0].severity == "alert"


def test_root_on_system_path_is_no_finding(home: Path, fake_passwd) -> None:
    _seed_prior(home, "spotlightknowledged", "fixture-user")
    sid = _seed_now(home, "spotlightknowledged", "root",
                    exe="/usr/libexec/spotlightknowledged")
    findings = [f for f in detect(snapshot_id=sid) if f.rule == "UNKNOWN_USER"]
    assert findings == []


def test_phantom_uid_is_alert(home: Path, fake_passwd) -> None:
    _seed_prior(home, "weird", "fixture-user")
    sid = _seed_now(home, "weird", "ghostuser", exe="/tmp/weird")
    findings = [f for f in detect(snapshot_id=sid) if f.rule == "UNKNOWN_USER"]
    assert len(findings) == 1
    assert findings[0].severity == "alert"


@pytest.mark.skipif(
    not (Path.home() / ".tcp" / "db" / "tcp.db").exists(),
    reason="live TCP DB not present",
)
def test_snapshot_16_no_sandbox_findings_under_new_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: re-analyzing live snapshot #16 must not flag any
    macOS sandbox identities under the new rule."""
    live = Path.home() / ".tcp" / "db" / "tcp.db"
    iso_root = tmp_path / ".tcp"
    (iso_root / "db").mkdir(parents=True, exist_ok=True)
    shutil.copy(live, iso_root / "db" / "tcp.db")
    monkeypatch.setenv("TCP_HOME", str(iso_root))
    assert db_path() == iso_root / "db" / "tcp.db"
    assert data_dir() == iso_root
    conn = connect()
    try:
        row = conn.execute(
            "SELECT 1 FROM snapshots WHERE id = 16"
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        pytest.skip("snapshot id 16 not present in live DB")
    findings = detect(snapshot_id=16)
    unknown = [f for f in findings if f.rule == "UNKNOWN_USER"]
    assert unknown == [], f"expected 0 UNKNOWN_USER findings, got {len(unknown)}"

