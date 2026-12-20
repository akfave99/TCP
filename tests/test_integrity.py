"""Tests for tcp._integrity (Layer A: code integrity)."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from tcp import cli
from tcp._integrity import (
    compute_manifest,
    manifest_bytes,
    manifest_path,
    pkg_root,
    verify_integrity,
    write_manifest,
)
from tcp._integrity import keychain as kc

# ---------- helpers ----------

@pytest.fixture
def spy_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".tcp"
    monkeypatch.setenv("TCP_HOME", str(root))
    return root


@pytest.fixture
def fake_pkg(tmp_path: Path) -> Path:
    """Build a tiny on-disk ``tcp/`` clone we can mutate freely."""
    root = tmp_path / "tcp"
    (root / "_integrity").mkdir(parents=True)
    (root / "__init__.py").write_text("X = 1\n", encoding="utf-8")
    (root / "cli.py").write_text("CLI = True\n", encoding="utf-8")
    (root / "_integrity" / "__init__.py").write_text("", encoding="utf-8")
    return root


def _ok(stdout: str = "", returncode: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr="")


# ---------- manifest determinism ----------

def test_compute_manifest_is_deterministic(fake_pkg: Path) -> None:
    m1 = compute_manifest(fake_pkg)
    m2 = compute_manifest(fake_pkg)
    assert m1["files"] == m2["files"]
    # Bytes (excluding the timestamp) must hash identically.
    b1 = manifest_bytes({**m1, "generated_at_utc": "X"})
    b2 = manifest_bytes({**m2, "generated_at_utc": "X"})
    assert hashlib.sha256(b1).hexdigest() == hashlib.sha256(b2).hexdigest()
    assert "tcp/cli.py" in m1["files"]
    assert "tcp/__init__.py" in m1["files"]


def test_verify_clean_returns_ok(fake_pkg: Path) -> None:
    write_manifest(compute_manifest(fake_pkg), manifest_path(fake_pkg))
    result = verify_integrity(root=fake_pkg, keychain_check=False)
    assert result.ok, result.describe()
    assert not result.mismatches and not result.added and not result.deleted


def test_verify_detects_modified_file(fake_pkg: Path) -> None:
    write_manifest(compute_manifest(fake_pkg), manifest_path(fake_pkg))
    (fake_pkg / "cli.py").write_text("CLI = False  # tampered\n", encoding="utf-8")
    result = verify_integrity(root=fake_pkg, keychain_check=False)
    assert not result.ok
    assert "tcp/cli.py" in result.mismatches


def test_verify_detects_added_file(fake_pkg: Path) -> None:
    write_manifest(compute_manifest(fake_pkg), manifest_path(fake_pkg))
    (fake_pkg / "evil.py").write_text("steal()\n", encoding="utf-8")
    result = verify_integrity(root=fake_pkg, keychain_check=False)
    assert not result.ok
    assert "tcp/evil.py" in result.added


def test_verify_detects_deleted_file(fake_pkg: Path) -> None:
    write_manifest(compute_manifest(fake_pkg), manifest_path(fake_pkg))
    (fake_pkg / "cli.py").unlink()
    result = verify_integrity(root=fake_pkg, keychain_check=False)
    assert not result.ok
    assert "tcp/cli.py" in result.deleted


def test_verify_integrity_under_50ms() -> None:
    # Real tcp/ tree, freshly rehashed by the build step.
    start = time.perf_counter()
    result = verify_integrity(keychain_check=False)
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert result.ok, result.describe()
    assert elapsed_ms < 50, f"verify_integrity took {elapsed_ms:.1f} ms"


# ---------- keychain ----------

def test_keychain_disabled_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TCP_KEYCHAIN_DISABLE", "1")
    assert kc.get_root_hash() is None
    assert kc.set_root_hash("deadbeef") is False
    assert kc.check_root_hash("deadbeef") == "unavailable"


def test_keychain_bootstrap_on_first_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TCP_KEYCHAIN_DISABLE", raising=False)
    calls = []

    def fake_run(args, **kw):
        calls.append(args[1])
        if args[1] == "find-generic-password":
            return _ok(returncode=44)  # not found
        if args[1] == "add-generic-password":
            return _ok(returncode=0)
        return _ok(returncode=1)

    monkeypatch.setattr(kc, "_security_bin", lambda: "/usr/bin/security")
    with patch("tcp._integrity.keychain.subprocess.run", side_effect=fake_run):
        status = kc.bootstrap_if_needed("abc123" * 10)
    assert status == "bootstrap_written"
    assert "find-generic-password" in calls
    assert "add-generic-password" in calls


def test_keychain_mismatch_refuses_to_run(monkeypatch: pytest.MonkeyPatch, fake_pkg: Path) -> None:
    monkeypatch.delenv("TCP_KEYCHAIN_DISABLE", raising=False)
    write_manifest(compute_manifest(fake_pkg), manifest_path(fake_pkg))
    monkeypatch.setattr(kc, "_security_bin", lambda: "/usr/bin/security")
    with patch("tcp._integrity.keychain.subprocess.run",
               return_value=_ok(stdout="000000\n", returncode=0)):
        result = verify_integrity(root=fake_pkg, keychain_check=True)
    assert not result.ok
    assert result.keychain_status.startswith("mismatch:")


def test_keychain_unavailable_doesnt_break_primary(
    monkeypatch: pytest.MonkeyPatch, fake_pkg: Path,
) -> None:
    monkeypatch.delenv("TCP_KEYCHAIN_DISABLE", raising=False)
    write_manifest(compute_manifest(fake_pkg), manifest_path(fake_pkg))
    monkeypatch.setattr(kc, "_security_bin", lambda: None)  # binary absent
    result = verify_integrity(root=fake_pkg, keychain_check=True)
    assert result.ok
    assert result.keychain_status == "unavailable"


def test_keychain_timeout_doesnt_break_primary(
    monkeypatch: pytest.MonkeyPatch, fake_pkg: Path,
) -> None:
    monkeypatch.delenv("TCP_KEYCHAIN_DISABLE", raising=False)
    write_manifest(compute_manifest(fake_pkg), manifest_path(fake_pkg))
    monkeypatch.setattr(kc, "_security_bin", lambda: "/usr/bin/security")

    def raise_timeout(*a, **kw):
        raise subprocess.TimeoutExpired(cmd="security", timeout=2.0)

    with patch("tcp._integrity.keychain.subprocess.run", side_effect=raise_timeout):
        result = verify_integrity(root=fake_pkg, keychain_check=True)
    # Timeout → get_root_hash returns None → check_root_hash returns "bootstrap"
    # (treated as ok for primary purposes; no mismatch).
    assert result.ok
    assert result.keychain_status in ("bootstrap", "unavailable")


# ---------- CLI integration ----------

def test_rehash_requires_env(spy_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TCP_ALLOW_REHASH", raising=False)
    runner = CliRunner()
    result = runner.invoke(cli.main, ["integrity", "rehash"])
    assert result.exit_code != 0
    assert "TCP_ALLOW_REHASH" in result.output


def test_integrity_mode_warn_falls_through(
    spy_home: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """With mode=warn, a tampered manifest still allows execution but warns."""
    # Point the package root at a tmp copy so we can mutate without
    # affecting other tests.
    real = pkg_root()
    fake = tmp_path / "tcp_clone"
    shutil.copytree(real, fake)
    # Mutate one file (manifest stays at its committed hash so verify fails).
    (fake / "cli.py").write_text((fake / "cli.py").read_text() + "\n# tamper\n",
                                 encoding="utf-8")
    monkeypatch.setattr("tcp._integrity.manifest.pkg_root", lambda: fake)
    # Write security.integrity_mode=warn in the config.
    spy_home.mkdir(parents=True, exist_ok=True)
    (spy_home / "config.toml").write_text(
        '[security]\nintegrity_mode = "warn"\naudit_enabled = true\n',
        encoding="utf-8",
    )
    runner = CliRunner()
    result = runner.invoke(cli.main, ["status"])
    # warn mode allows the command to run despite tamper.
    assert "integrity warning" in result.output
    assert result.exit_code == 0


def test_integrity_mode_off_emits_loud_audit(
    spy_home: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    spy_home.mkdir(parents=True, exist_ok=True)
    (spy_home / "config.toml").write_text(
        '[security]\nintegrity_mode = "off"\naudit_enabled = true\n',
        encoding="utf-8",
    )
    runner = CliRunner()
    result = runner.invoke(cli.main, ["integrity", "verify"])
    assert result.exit_code == 0
    audit = (spy_home / "logs" / "audit.jsonl").read_text(encoding="utf-8")
    assert "INTEGRITY_MODE_OFF" in audit


def test_cli_main_tamper_blocks_execution(
    spy_home: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """In enforce mode, a tamper causes click.UsageError, exit code 2."""
    real = pkg_root()
    fake = tmp_path / "tcp_clone2"
    shutil.copytree(real, fake)
    (fake / "cli.py").write_text(
        (fake / "cli.py").read_text() + "\n# malicious\n", encoding="utf-8",
    )
    monkeypatch.setattr("tcp._integrity.manifest.pkg_root", lambda: fake)
    runner = CliRunner()
    result = runner.invoke(cli.main, ["status"])
    assert result.exit_code != 0
    assert "integrity check failed" in result.output


def test_manifest_keys_sorted_and_excludes_pycache(fake_pkg: Path) -> None:
    (fake_pkg / "__pycache__").mkdir()
    (fake_pkg / "__pycache__" / "junk.py").write_text("x=1\n", encoding="utf-8")
    m = compute_manifest(fake_pkg)
    keys = list(m["files"].keys())
    assert keys == sorted(keys)
    assert not any("__pycache__" in k for k in keys)


def test_manifest_includes_audit_and_integrity_modules() -> None:
    m = json.loads(manifest_path().read_text(encoding="utf-8"))
    files = m["files"]
    assert "tcp/audit/writer.py" in files
    assert "tcp/audit/verifier.py" in files
    assert "tcp/_integrity/manifest.py" in files
    assert "tcp/_integrity/keychain.py" in files

