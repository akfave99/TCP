"""Privacy and security health checks reported by ``tcp doctor``.

Each check returns a :class:`CheckResult`. The CLI runs them in order and
exits non-zero if any check is ``FAIL`` or ``WARN``. ``SKIP`` results
(for example, a plist that is not installed) do not fail the doctor.
"""

from __future__ import annotations

import ast
import getpass
import os
import plistlib
import re
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

_USERS_PATH_RE = re.compile(r"/Users/([^/\s\"'<>]+)/")

Status = Literal["PASS", "WARN", "FAIL", "SKIP"]

# Forbidden network/telemetry modules. ``ask`` may use httpx + urllib for
# the loopback-only LLM call; nothing else may pull in network code.
_NET_FORBIDDEN = frozenset({
    "requests", "aiohttp", "grpc", "grpcio",
    "websocket", "websockets", "smtplib", "ftplib",
    "paramiko", "fabric",
})
_NET_ASK_ALLOWED = frozenset({"httpx", "urllib", "urllib.parse", "urllib.request"})
_TELEMETRY_FORBIDDEN = frozenset({
    "sentry_sdk", "posthog", "mixpanel", "segment",
    "datadog", "newrelic", "amplitude",
})


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: Status
    detail: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def _check_storage_perms() -> CheckResult:
    from .storage import data_dir

    root = data_dir()
    if not root.exists():
        return CheckResult("storage_perms", "SKIP", "data root does not exist")
    bad_dirs = 0
    bad_files = 0
    total_dirs = 0
    total_files = 0
    for cur, dirs, files in os.walk(root):
        cur_p = Path(cur)
        total_dirs += 1
        if stat.S_IMODE(cur_p.stat().st_mode) != 0o700:
            bad_dirs += 1
        for f in files:
            total_files += 1
            p = cur_p / f
            try:
                if stat.S_IMODE(p.stat().st_mode) != 0o600:
                    bad_files += 1
            except FileNotFoundError:
                continue
        _ = dirs
    if bad_dirs or bad_files:
        return CheckResult(
            "storage_perms", "FAIL",
            f"{bad_dirs}/{total_dirs} dirs != 0700, {bad_files}/{total_files} files != 0600",
        )
    return CheckResult(
        "storage_perms", "PASS", f"{total_dirs} dirs (0700), {total_files} files (0600)",
    )


def _check_db_perms() -> CheckResult:
    from .storage import db_path

    p = db_path()
    if not p.exists():
        return CheckResult("db_perms", "SKIP", "db file not initialized yet")
    mode = stat.S_IMODE(p.stat().st_mode)
    if mode != 0o600:
        return CheckResult("db_perms", "FAIL", f"db mode is {oct(mode)}, expected 0o600")
    return CheckResult("db_perms", "PASS", "0o600")


def _iter_plist_strings(value: object):
    """Yield every string value contained in a parsed plist tree."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _iter_plist_strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _iter_plist_strings(v)


def _check_plist_safety() -> CheckResult:
    from .watch.launchd import plist_path

    p = plist_path()
    if not p.exists():
        return CheckResult("plist_safety", "SKIP", "LaunchAgent plist not installed")
    mode = stat.S_IMODE(p.stat().st_mode)
    if mode != 0o644:
        return CheckResult("plist_safety", "FAIL", f"mode={oct(mode)}, expected 0o644")
    try:
        data = plistlib.loads(p.read_bytes())
    except (plistlib.InvalidFileException, ValueError, OSError) as exc:
        return CheckResult("plist_safety", "FAIL", f"unparseable plist: {exc}")
    me = getpass.getuser()
    foreign: set[str] = set()
    for s in _iter_plist_strings(data):
        for name in _USERS_PATH_RE.findall(s):
            if name != me:
                foreign.add(name)
    if foreign:
        return CheckResult(
            "plist_safety", "FAIL",
            f"plist references other user home(s): {sorted(foreign)}",
        )
    return CheckResult(
        "plist_safety", "PASS", "0o644, only current-user /Users/ paths",
    )


def _iter_py_modules(pkg_root: Path):
    for p in pkg_root.rglob("*.py"):
        if "__pycache__" in p.parts:
            continue
        yield p


def _imports_in(path: Path) -> set[str]:
    """Return the set of top-level imported module names in ``path``."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (SyntaxError, OSError):
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names.add(a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                names.add(node.module.split(".")[0])
    return names


def _check_no_network_imports() -> CheckResult:
    import tcp as _pkg

    pkg_root = Path(_pkg.__file__).resolve().parent
    ask_root = (pkg_root / "ask").resolve()
    offenders: list[str] = []
    scanned = 0
    for py in _iter_py_modules(pkg_root):
        scanned += 1
        in_ask = ask_root in py.resolve().parents or py.resolve() == ask_root
        imports = _imports_in(py)
        bad = imports & _NET_FORBIDDEN
        if not in_ask:
            # Outside ask/: httpx/urllib also forbidden.
            bad = bad | (imports & {"httpx", "urllib"})
        else:
            bad = bad - _NET_ASK_ALLOWED
        if bad:
            offenders.append(f"{py.relative_to(pkg_root)}({','.join(sorted(bad))})")
    if offenders:
        return CheckResult(
            "no_network_imports", "FAIL", f"{len(offenders)} file(s): {'; '.join(offenders)}",
        )
    return CheckResult("no_network_imports", "PASS", f"{scanned} file(s) scanned, clean")


def _check_loopback_only() -> CheckResult:
    from .ask.net_guard import LocalOnlyError, assert_loopback
    from .config import load_config

    cfg = load_config()
    endpoint = (cfg.get("llm") or {}).get("endpoint") or "http://127.0.0.1:11434"
    try:
        assert_loopback(str(endpoint))
        return CheckResult("loopback_only", "PASS", str(endpoint))
    except LocalOnlyError as exc:
        return CheckResult("loopback_only", "FAIL", str(exc))


def _check_redaction_active() -> CheckResult:
    from .ask.prompt import _redact_prompt

    sample = "leaked path /Users/test/foo.txt here"
    out = _redact_prompt(sample)
    if "/Users/test/" in out:
        return CheckResult(
            "redaction_active", "FAIL", "_redact_prompt left /Users/<name>/ in output",
        )
    if "~/foo.txt" not in out:
        return CheckResult(
            "redaction_active", "FAIL", f"unexpected redacted form: {out!r}",
        )
    return CheckResult("redaction_active", "PASS", "/Users/<name>/ -> ~/")


def _check_integrity_verify() -> CheckResult:
    from ._integrity import verify_integrity

    result = verify_integrity()
    if result.ok:
        detail = f"{result.keychain_status}"
        return CheckResult("integrity_verify", "PASS", detail)
    return CheckResult("integrity_verify", "FAIL", result.describe())


def _check_audit_verify() -> CheckResult:
    from .audit import walk_chain

    result = walk_chain()
    if result.ok:
        return CheckResult("audit_verify", "PASS", f"{result.total} entries")
    return CheckResult("audit_verify", "FAIL", result.describe())


_CHECKS = (
    _check_storage_perms,
    _check_db_perms,
    _check_plist_safety,
    _check_no_network_imports,
    _check_loopback_only,
    _check_redaction_active,
    _check_integrity_verify,
    _check_audit_verify,
)


def run_checks() -> list[dict]:
    """Run every privacy check and return a list of CheckResult dicts."""
    return [c().as_dict() for c in _CHECKS]

