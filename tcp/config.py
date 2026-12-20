"""TOML configuration with safe local-only defaults."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

from .storage import FILE_MODE, config_path, ensure_layout, secure_file

DEFAULT_CONFIG_TOML = """\
# TCP configuration — local-only. Do not add network endpoints
# other than loopback (127.0.0.1) for the local LLM.

[sampling]
interval_minutes = 10

[ingest]
# Default source label for `tcp ingest` snapshots.
source = "activity_monitor_rtf"

[sample]
# Default source label for psutil self-samples.
source = "psutil"

[watch]
# Local clock times (HH:MM) when launchd should run `tcp watch run`.
# Defaults to twice-daily 09:00 and 21:00. Override with one or more
# `tcp watch install --at HH:MM` flags (1..4 entries).
times = ["09:00", "21:00"]

[baseline]
# Minimum number of samples required for a (process, source, metric)
# group to produce a baseline row. Groups with fewer samples are skipped.
min_samples = 3

[detect]
# Absolute z-score threshold for mem_mb / cpu_pct anomaly rules.
z_threshold = 3.0
# Required baseline.sample_count before z-score rules apply.
min_baseline_samples = 5
# Multiplier on baseline.p95 for the thread-explosion rule.
thread_p95_multiplier = 3.0
# UNKNOWN_USER ignore list (fnmatch globs). Defaults to macOS sandbox
# identities (e.g. "_locationd", "_securityagent"). Append entries here
# to silence additional service users (e.g. "macports").
unknown_user_ignore_users = ["_*"]

[alert]
# Default sink toggles for `tcp analyze`. CLI flags still override.
notify = false
log = true
# Minimum severity that triggers a macOS notification.
# One of: "info", "warn", "alert". Default "alert" = emergencies only.
# LogSink (alerts.jsonl) and TerminalSink always capture every severity.
notify_min_severity = "alert"

[logging]
level = "info"

[llm]
# Local Ollama loopback only. TCP refuses any non-loopback host.
# `endpoint` is authoritative; `host`/`port` are kept for callers that
# read them directly. Empty `model` disables `tcp ask`.
backend = "ollama"
endpoint = "http://127.0.0.1:11434"
host = "127.0.0.1"
port = 11434
model = "llama3.2:3b"

[security]
# How verify_integrity() responds when tcp/**/*.py drift from the
# committed manifest. "enforce" (default) refuses to run; "warn" prints
# but proceeds; "off" silently proceeds and writes a LOUD audit entry
# every invocation (dev-only).
integrity_mode = "enforce"
# When true, every CLI invocation appends one chained entry to
# ~/.tcp/logs/audit.jsonl. argv/user are stored as sha256 only.
audit_enabled = true

[incidents]
# When true, `tcp watch run` re-exports the incident workbook to
# `path` after detection completes (best-effort; failures never break
# the sampling loop).
auto_export = true
# Default output for `tcp incidents export`. ~/.tcp/* paths
# are honored by TCP_HOME and written with mode 0600; other paths
# fall back to the user's umask.
path = "~/.tcp/incidents.xlsx"
"""

# Sections that every config file should contain, with the minimum default
# keys appended by `migrate_config` if the section is missing entirely.
# Keys are TOML snippets (with comments) appended verbatim.
_MIGRATE_SECTIONS: tuple[tuple[str, str], ...] = (
    (
        "ingest",
        '# Default source label for `tcp ingest` snapshots.\n'
        'source = "activity_monitor_rtf"\n',
    ),
    (
        "sample",
        '# Default source label for psutil self-samples.\nsource = "psutil"\n',
    ),
    (
        "baseline",
        "# Minimum samples required to emit a baseline row.\nmin_samples = 3\n",
    ),
    (
        "detect",
        "z_threshold = 3.0\nmin_baseline_samples = 5\nthread_p95_multiplier = 3.0\n"
        "# UNKNOWN_USER ignore globs (default ignores macOS sandbox UIDs).\n"
        'unknown_user_ignore_users = ["_*"]\n',
    ),
    (
        "alert",
        "# Default sink toggles for `tcp analyze`. CLI flags still override.\n"
        "notify = false\nlog = true\n"
        "# Minimum severity that triggers a macOS notification.\n"
        '# One of: "info", "warn", "alert". Default "alert" = emergencies only.\n'
        'notify_min_severity = "alert"\n',
    ),
    (
        "llm",
        'backend = "ollama"\nendpoint = "http://127.0.0.1:11434"\n'
        'host = "127.0.0.1"\nport = 11434\nmodel = "llama3.2:3b"\n',
    ),
    (
        "watch",
        "# Local clock times when launchd runs `tcp watch run`.\n"
        'times = ["09:00", "21:00"]\n',
    ),
    (
        "security",
        '# Tamper-detection mode: "enforce" | "warn" | "off".\n'
        'integrity_mode = "enforce"\n'
        "# Append one chained entry per invocation to audit.jsonl.\n"
        "audit_enabled = true\n",
    ),
    (
        "incidents",
        "# `tcp watch run` re-exports the workbook after detection.\n"
        "auto_export = true\n"
        '# Default output for `tcp incidents export`.\n'
        'path = "~/.tcp/incidents.xlsx"\n',
    ),
)


def ensure_config() -> Path:
    """Write the default config file if missing; enforce 0600 either way."""
    ensure_layout()
    path = config_path()
    if not path.exists():
        path.write_text(DEFAULT_CONFIG_TOML, encoding="utf-8")
    os.chmod(path, FILE_MODE)
    secure_file(path)
    return path


def migrate_config(path: Path | None = None) -> list[str]:
    """Append default blocks for any missing top-level sections.

    Idempotent: if every required section already exists in the file, the
    file is left untouched. New sections are appended at the end with
    their default keys and a leading comment. Returns the list of section
    names that were added (empty if nothing changed). The file is always
    re-chmodded to 0600.
    """
    path = path if path is not None else ensure_config()
    raw = path.read_text(encoding="utf-8")
    try:
        existing = tomllib.loads(raw)
    except tomllib.TOMLDecodeError:
        existing = {}
    added: list[str] = []
    appended: list[str] = []
    for name, body in _MIGRATE_SECTIONS:
        if name in existing:
            continue
        added.append(name)
        appended.append(f"\n[{name}]\n{body}")
    if appended:
        if raw and not raw.endswith("\n"):
            raw += "\n"
        path.write_text(raw + "".join(appended), encoding="utf-8")
        os.chmod(path, FILE_MODE)
        secure_file(path)
        # Re-parse so per-key migrations see the freshly added sections.
        try:
            existing = tomllib.loads(path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError:
            existing = existing
    # Per-key migrations: add notify_min_severity to an existing [alert]
    # section that pre-dates T13. Default mirrors DEFAULT_CONFIG_TOML.
    alert_section = existing.get("alert") if isinstance(existing, dict) else None
    if isinstance(alert_section, dict) and "notify_min_severity" not in alert_section:
        if _append_key_to_section(
            path, "alert",
            '# Minimum severity that triggers a macOS notification.\n'
            '# One of: "info", "warn", "alert". Default "alert" = emergencies only.\n'
            'notify_min_severity = "alert"\n',
        ):
            added.append("alert.notify_min_severity")
    # Per-key migration: add unknown_user_ignore_users to an existing
    # [detect] section that pre-dates T16. Default ignores macOS sandbox
    # identities (``_*``).
    detect_section = (
        existing.get("detect") if isinstance(existing, dict) else None
    )
    if (
        isinstance(detect_section, dict)
        and "unknown_user_ignore_users" not in detect_section
    ):
        if _append_key_to_section(
            path, "detect",
            "# UNKNOWN_USER ignore globs (default ignores macOS sandbox UIDs).\n"
            'unknown_user_ignore_users = ["_*"]\n',
        ):
            added.append("detect.unknown_user_ignore_users")
    return added


def _append_key_to_section(path: Path, section: str, key_block: str) -> bool:
    """Append ``key_block`` inside the existing ``[section]`` block.

    Preserves comments and ordering of other sections. Returns ``True``
    when the file was modified, ``False`` when the section header was
    not found (caller should fall back to creating the section).
    """
    import re

    raw = path.read_text(encoding="utf-8")
    # Match [section] header and everything until the next top-level
    # header (or end of file).
    pattern = re.compile(
        rf"(^|\n)\[{re.escape(section)}\][ \t]*\n((?:(?![ \t]*\[)[^\n]*\n?)*)",
    )
    m = pattern.search(raw)
    if not m:
        return False
    block = m.group(2)
    if not block.endswith("\n"):
        block += "\n"
    new_block = block + key_block
    new_raw = raw[: m.start(2)] + new_block + raw[m.end(2) :]
    path.write_text(new_raw, encoding="utf-8")
    os.chmod(path, FILE_MODE)
    secure_file(path)
    return True


def load_config() -> dict:
    """Load the TOML config, creating defaults on first access.

    Runs :func:`migrate_config` so older config files automatically gain
    any sections introduced by later releases (idempotent — only writes
    when something is missing).
    """
    path = ensure_config()
    migrate_config(path)
    with open(path, "rb") as f:
        return tomllib.load(f)


def set_watch_times(times: list[str], path: Path | None = None) -> Path:
    """Persist ``[watch].times`` in ``config.toml`` as a list of ``HH:MM`` strings.

    Rewrites just the ``[watch]`` section in place — other sections and
    comments outside that section are preserved verbatim. The file is
    chmodded back to 0600 after the write.
    """
    import re
    path = path if path is not None else ensure_config()
    raw = path.read_text(encoding="utf-8")
    quoted = ", ".join(f'"{t}"' for t in times)
    body = (
        "# Local clock times when launchd runs `tcp watch run`.\n"
        f"times = [{quoted}]\n"
    )
    new_section = f"[watch]\n{body}"
    # Match the [watch] section header and everything up to the next
    # top-level section header or end-of-file.
    pattern = re.compile(
        r"(^|\n)\[watch\][ \t]*\n(?:(?![ \t]*\[)[^\n]*\n?)*",
    )
    if pattern.search(raw):
        new = pattern.sub(lambda m: (m.group(1) or "") + new_section, raw, count=1)
    else:
        if raw and not raw.endswith("\n"):
            raw += "\n"
        new = raw + "\n" + new_section
    path.write_text(new, encoding="utf-8")
    os.chmod(path, FILE_MODE)
    secure_file(path)
    return path


def set_alert_notify_min(value: str, path: Path | None = None) -> Path:
    """Persist ``[alert].notify_min_severity`` in ``config.toml``.

    Replaces the existing ``notify_min_severity`` line inside the
    ``[alert]`` section if present, otherwise appends it inside the
    section. Other sections, comments, and the rest of ``[alert]`` are
    preserved verbatim. The file is chmodded back to 0600 after the
    write. Raises ``ValueError`` for unrecognised severities.
    """
    import re

    if value not in {"info", "warn", "alert"}:
        raise ValueError(
            f"invalid notify_min_severity {value!r}: expected info|warn|alert"
        )
    path = path if path is not None else ensure_config()
    # Make sure [alert] exists with its default keys before editing.
    migrate_config(path)
    raw = path.read_text(encoding="utf-8")
    line = f'notify_min_severity = "{value}"\n'
    # Replace existing key line inside [alert] if present.
    key_re = re.compile(
        r"(^|\n)(\[alert\][ \t]*\n(?:(?![ \t]*\[)[^\n]*\n?)*)",
    )
    m = key_re.search(raw)
    if m:
        block = m.group(2)
        existing_re = re.compile(r"^[ \t]*notify_min_severity[ \t]*=.*\n", re.MULTILINE)
        if existing_re.search(block):
            new_block = existing_re.sub(line, block, count=1)
        else:
            if not block.endswith("\n"):
                block += "\n"
            new_block = block + line
        new_raw = raw[: m.start(2)] + new_block + raw[m.end(2) :]
    else:
        if raw and not raw.endswith("\n"):
            raw += "\n"
        new_raw = raw + f"\n[alert]\n{line}"
    path.write_text(new_raw, encoding="utf-8")
    os.chmod(path, FILE_MODE)
    secure_file(path)
    return path
