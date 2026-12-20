"""launchd LaunchAgent management for the periodic TCP sampler.

Renders, installs, uninstalls and inspects a per-user ``LaunchAgent``
plist at ``~/Library/LaunchAgents/com.akfave99.tcp.sampler.plist``.
Privacy invariant: this module's source code never hard-codes a username
or hostname; the template is parameterized with ``$HOME``-derived paths
which are interpolated at install time from ``Path.home()`` and
``shutil.which("tcp")``.

The plist itself is written with mode **0644** (not 0600). launchd
refuses to load LaunchAgents that are not group/world readable, so this
deviation from TCP's default 0600 file mode is required.

The legacy ``com.spyshoot.sampler`` label is best-effort ``bootout``'d
on install so users upgrading from pre-T17a can re-run ``tcp
watch install`` without ending up with two scheduled jobs.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from .._env import getenv as _getenv
from ..storage import FILE_MODE, logs_dir

LABEL = "com.akfave99.tcp.sampler"
LEGACY_LABEL = "com.spyshoot.sampler"
PLIST_MODE = 0o644
# Twice-daily defaults: 09:00 and 21:00 local time.
DEFAULT_TIMES: tuple[tuple[int, int], ...] = ((9, 0), (21, 0))
MAX_TIMES = 4

_PLIST_TEMPLATE = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
{program_args}
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>TCP_HOME</key>
        <string>{tcp_home}</string>
    </dict>
    <key>StartCalendarInterval</key>
    <array>
{calendar_intervals}
    </array>
    <key>RunAtLoad</key>
    <false/>
    <key>KeepAlive</key>
    <false/>
    <key>AbandonProcessGroup</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{stdout_path}</string>
    <key>StandardErrorPath</key>
    <string>{stderr_path}</string>
</dict>
</plist>
"""


def _normalize_times(
    times: list[tuple[int, int]] | tuple[tuple[int, int], ...] | None,
) -> list[tuple[int, int]]:
    if times is None:
        return [tuple(t) for t in DEFAULT_TIMES]
    out: list[tuple[int, int]] = []
    for t in times:
        h, m = int(t[0]), int(t[1])
        if not (0 <= h <= 23 and 0 <= m <= 59):
            raise ValueError(f"invalid time {h:02d}:{m:02d}: must be 00:00..23:59")
        out.append((h, m))
    if not out:
        raise ValueError("at least one time is required")
    if len(out) > MAX_TIMES:
        raise ValueError(f"at most {MAX_TIMES} times allowed (got {len(out)})")
    return out


def _format_calendar_intervals(times: list[tuple[int, int]]) -> str:
    lines: list[str] = []
    for h, m in times:
        lines.append("        <dict>")
        lines.append(f"            <key>Hour</key>\n            <integer>{h}</integer>")
        lines.append(f"            <key>Minute</key>\n            <integer>{m}</integer>")
        lines.append("        </dict>")
    return "\n".join(lines)


def plist_path(home: Path | None = None) -> Path:
    """Return the on-disk path to the LaunchAgent plist."""
    base = home if home is not None else Path.home()
    return base / "Library" / "LaunchAgents" / f"{LABEL}.plist"


def stdout_log(tcp_home: Path | None = None) -> Path:
    base = tcp_home if tcp_home is not None else logs_dir()
    return base / "launchd.out"


def stderr_log(tcp_home: Path | None = None) -> Path:
    base = tcp_home if tcp_home is not None else logs_dir()
    return base / "launchd.err"


def _resolve_program_args() -> list[str]:
    """Return the argv that launchd should execute for ``watch run``.

    Prefers the installed ``tcp`` console script (so the user's
    Python environment is honored). Falls back to the current
    interpreter with ``-m tcp`` if the console script is not on
    ``PATH``.
    """
    exe = shutil.which("tcp")
    if exe:
        resolved = Path(exe).resolve()
        if resolved.parent.name in ("MacOS", "Resources") and resolved.parent.parent.name == "Contents" and resolved.parent.parent.parent.name == "TCP.app":
            # The running app emits native, quiet notifications from alerts.jsonl.
            return [exe, "watch", "run", "--no-notify"]
        return [exe, "watch", "run"]
    return [sys.executable, "-m", "tcp", "watch", "run"]


def render_plist(
    *,
    home: Path | None = None,
    tcp_home: Path | None = None,
    times: list[tuple[int, int]] | tuple[tuple[int, int], ...] | None = None,
    program_args: list[str] | None = None,
) -> str:
    """Render the plist XML, interpolating ``$HOME``-derived paths.

    ``times`` is a list of ``(hour, minute)`` pairs used to build the
    ``StartCalendarInterval`` array. Defaults to :data:`DEFAULT_TIMES`
    (09:00 and 21:00 local time).
    """
    home = home if home is not None else Path.home()
    tcp_home = (
        tcp_home if tcp_home is not None
        else Path(_getenv("TCP_HOME") or (home / ".tcp"))
    )
    program_args = program_args if program_args is not None else _resolve_program_args()
    args_xml = "\n".join(
        f"        <string>{a}</string>" for a in program_args
    )
    normalized = _normalize_times(times)
    return _PLIST_TEMPLATE.format(
        label=LABEL,
        program_args=args_xml,
        tcp_home=str(tcp_home),
        calendar_intervals=_format_calendar_intervals(normalized),
        stdout_path=str(stdout_log(tcp_home)),
        stderr_path=str(stderr_log(tcp_home)),
    )


def _ensure_log_files(tcp_home: Path | None = None) -> None:
    """Pre-create the launchd stdout/stderr log files with mode 0600."""
    base = tcp_home if tcp_home is not None else logs_dir()
    base.mkdir(parents=True, exist_ok=True)
    for p in (stdout_log(base), stderr_log(base)):
        if not p.exists():
            p.touch()
        try:
            os.chmod(p, FILE_MODE)
        except OSError:
            pass


def _write_plist(path: Path, contents: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents, encoding="utf-8")
    os.chmod(path, PLIST_MODE)


Runner = Callable[..., subprocess.CompletedProcess]


def _domain_target() -> str:
    return f"gui/{os.getuid()}"


def _service_target() -> str:
    return f"{_domain_target()}/{LABEL}"


def install(
    *,
    times: list[tuple[int, int]] | tuple[tuple[int, int], ...] | None = None,
    home: Path | None = None,
    tcp_home: Path | None = None,
    runner: Runner = subprocess.run,
) -> dict:
    """Render the plist, write it, and ``launchctl bootstrap`` the job."""
    home = home if home is not None else Path.home()
    tcp_home = (
        tcp_home if tcp_home is not None
        else Path(_getenv("TCP_HOME") or (home / ".tcp"))
    )
    normalized = _normalize_times(times)
    contents = render_plist(
        home=home, tcp_home=tcp_home, times=normalized,
    )
    path = plist_path(home)
    _ensure_log_files(tcp_home)
    _write_plist(path, contents)
    # Best-effort bootout for the legacy pre-T17a label so upgraders do
    # not end up running both jobs simultaneously.
    legacy_target = f"{_domain_target()}/{LEGACY_LABEL}"
    legacy_result = runner(
        ["launchctl", "bootout", legacy_target],
        check=False, capture_output=True, text=True,
    )
    legacy_bootout_rc = getattr(legacy_result, "returncode", 0)
    # Best-effort bootout of the current label first so re-install is
    # idempotent.
    runner(
        ["launchctl", "bootout", _service_target()],
        check=False, capture_output=True, text=True,
    )
    result = runner(
        ["launchctl", "bootstrap", _domain_target(), str(path)],
        check=False, capture_output=True, text=True,
    )
    return {
        "plist": str(path),
        "label": LABEL,
        "legacy_label": LEGACY_LABEL,
        "legacy_bootout_returncode": legacy_bootout_rc,
        "times": [f"{h:02d}:{m:02d}" for h, m in normalized],
        "returncode": getattr(result, "returncode", 0),
        "stdout": getattr(result, "stdout", "") or "",
        "stderr": getattr(result, "stderr", "") or "",
    }


def uninstall(
    *,
    home: Path | None = None,
    runner: Runner = subprocess.run,
) -> dict:
    """``launchctl bootout`` the job and remove the plist file."""
    path = plist_path(home)
    result = runner(
        ["launchctl", "bootout", _service_target()],
        check=False, capture_output=True, text=True,
    )
    removed = False
    if path.exists():
        try:
            path.unlink()
            removed = True
        except OSError:
            removed = False
    return {
        "plist": str(path),
        "label": LABEL,
        "removed": removed,
        "returncode": getattr(result, "returncode", 0),
        "stdout": getattr(result, "stdout", "") or "",
        "stderr": getattr(result, "stderr", "") or "",
    }


def status(*, runner: Runner = subprocess.run) -> dict:
    """Return ``launchctl list <label>`` output and parsed fields if present."""
    result = runner(
        ["launchctl", "list", LABEL],
        check=False, capture_output=True, text=True,
    )
    out = getattr(result, "stdout", "") or ""
    parsed: dict[str, str] = {}
    for line in out.splitlines():
        line = line.strip().rstrip(";")
        if "=" not in line:
            continue
        k, _, v = line.partition("=")
        parsed[k.strip().strip('"')] = v.strip().strip('"').strip(";").strip()
    return {
        "label": LABEL,
        "loaded": getattr(result, "returncode", 1) == 0,
        "returncode": getattr(result, "returncode", 0),
        "stdout": out,
        "stderr": getattr(result, "stderr", "") or "",
        "last_exit_status": parsed.get("LastExitStatus"),
        "pid": parsed.get("PID"),
    }


