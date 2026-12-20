"""Thin wrapper around the macOS ``security`` CLI for keychain access.

We only ever touch a single generic-password entry under the
``tcp.integrity`` service, which stores the SHA-256 of the on-disk
manifest as a defense-in-depth root of trust (so an attacker who edits
code AND regenerates the manifest still trips a mismatch).

Every call is best-effort: subprocess errors, timeouts, or a missing
``security`` binary downgrade to ``"unavailable"`` and never raise.
"""

from __future__ import annotations

import getpass
import shutil
import subprocess

from .._env import getenv as _getenv

SERVICE_NAME = "tcp.integrity"
LEGACY_SERVICE_NAME = "spyshoot.integrity"
DEFAULT_TIMEOUT = 2.0


def _account() -> str:
    try:
        return getpass.getuser() or "tcp"
    except Exception:
        return "tcp"


def _disabled() -> bool:
    return _getenv("TCP_KEYCHAIN_DISABLE") == "1"


def _security_bin() -> str | None:
    return shutil.which("security")


def get_root_hash(account: str | None = None) -> str | None:
    """Return the stashed SHA-256, or ``None`` if absent / unavailable."""
    if _disabled():
        return None
    binary = _security_bin()
    if binary is None:
        return None
    try:
        proc = subprocess.run(
            [binary, "find-generic-password", "-s", SERVICE_NAME,
             "-a", account or _account(), "-w"],
            capture_output=True, text=True, timeout=DEFAULT_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    value = (proc.stdout or "").strip()
    return value or None


def set_root_hash(value: str, account: str | None = None) -> bool:
    """Upsert the entry. Returns ``True`` on success, ``False`` otherwise."""
    if _disabled():
        return False
    binary = _security_bin()
    if binary is None:
        return False
    try:
        proc = subprocess.run(
            [binary, "add-generic-password", "-U", "-s", SERVICE_NAME,
             "-a", account or _account(), "-w", value],
            capture_output=True, text=True, timeout=DEFAULT_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def delete_root_hash(account: str | None = None) -> bool:
    if _disabled():
        return False
    binary = _security_bin()
    if binary is None:
        return False
    try:
        proc = subprocess.run(
            [binary, "delete-generic-password", "-s", SERVICE_NAME,
             "-a", account or _account()],
            capture_output=True, text=True, timeout=DEFAULT_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def check_root_hash(expected: str, account: str | None = None) -> str:
    """Compare ``expected`` against the stored keychain hash.

    Returns one of:
    - ``"ok"`` — keychain value matches.
    - ``"bootstrap"`` — keychain was empty; caller should write ``expected``.
    - ``"unavailable"`` — keychain disabled/missing/timed out; treat as
      pass for the primary integrity check.
    - ``"mismatch:<short_actual>"`` — keychain disagrees with manifest.
    """
    if _disabled() or _security_bin() is None:
        return "unavailable"
    actual = get_root_hash(account=account)
    if actual is None:
        return "bootstrap"
    if actual == expected:
        return "ok"
    return f"mismatch:{actual[:8]}"


def bootstrap_if_needed(expected: str, account: str | None = None) -> str:
    """Write ``expected`` if keychain is empty; return status."""
    status = check_root_hash(expected, account=account)
    if status == "bootstrap":
        ok = set_root_hash(expected, account=account)
        return "bootstrap_written" if ok else "unavailable"
    return status

