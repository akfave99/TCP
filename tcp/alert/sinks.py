"""Alert sinks: terminal (ANSI), macOS notification, append-only JSONL log.

All sinks share an ``emit(anomaly: Anomaly) -> None`` method. Sinks redact
``/Users/<name>/`` prefixes via :func:`_redact` before output. No sink may
talk to the network — the only shell-out permitted is ``osascript`` for
macOS notifications.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Protocol

from ..storage import DIR_MODE, FILE_MODE, logs_dir
from .types import Anomaly, _redact

_ANSI = {
    "info": "\033[36m",   # cyan
    "warn": "\033[33m",   # yellow
    "alert": "\033[31m",  # red
}
_RESET = "\033[0m"

_SEVERITY_ORDER = {"info": 0, "warn": 1, "alert": 2}
_DEFAULT_NOTIFY_MIN = "alert"
_NOTIFY_MAX_LEN = 120


def _passes_threshold(severity: str, threshold: str) -> bool:
    """True when ``severity`` is at or above ``threshold``.

    Unknown severities are treated as ``info`` (lowest) so a typo never
    accidentally triggers a notification. Unknown thresholds fall back
    to ``alert`` (most restrictive — emergencies only).
    """
    sev = _SEVERITY_ORDER.get(severity, 0)
    floor = _SEVERITY_ORDER.get(threshold, _SEVERITY_ORDER[_DEFAULT_NOTIFY_MIN])
    return sev >= floor


class Sink(Protocol):
    def emit(self, anomaly: Anomaly) -> None: ...


class TerminalSink:
    """Pretty single-line ANSI-colored print to stdout."""

    def __init__(self, stream=None) -> None:
        self._stream = stream if stream is not None else sys.stdout

    def emit(self, anomaly: Anomaly) -> None:
        sev = anomaly.severity
        color = _ANSI.get(sev, "")
        proc = _redact(anomaly.process_name or "?")
        msg = _redact(anomaly.message or "")
        score = "n/a" if anomaly.score is None else f"{float(anomaly.score):.2f}"
        line = (
            f"{color}[{sev.upper():5}]{_RESET} "
            f"{proc} (pid={anomaly.pid}) "
            f"{anomaly.rule} score={score} :: {msg}"
        )
        print(line, file=self._stream)


class MacNotificationSink:
    """Trigger a macOS Notification Center alert via ``osascript``.

    Filters by a configurable severity floor (default ``"alert"`` —
    emergencies only). Findings below the floor are silently dropped so
    the user is not pinged for routine warns. LogSink and TerminalSink
    are unaffected — they still capture every severity. Severity
    ordering is ``info < warn < alert``. The notification body is the
    anomaly's ``message`` truncated to 120 chars and redacted. Title is
    the literal ``"TCP"`` — never a hostname.
    """

    def __init__(self, min_severity: str = _DEFAULT_NOTIFY_MIN) -> None:
        self._min_severity = (
            min_severity if min_severity in _SEVERITY_ORDER else _DEFAULT_NOTIFY_MIN
        )

    @property
    def min_severity(self) -> str:
        return self._min_severity

    def emit(self, anomaly: Anomaly) -> None:
        if not _passes_threshold(anomaly.severity, self._min_severity):
            return
        body = _redact(anomaly.message or "")
        if len(body) > _NOTIFY_MAX_LEN:
            body = body[: _NOTIFY_MAX_LEN - 1] + "\u2026"
        safe = body.replace("\\", "\\\\").replace('"', '\\"')
        script = f'display notification "{safe}" with title "TCP"'
        subprocess.run(
            ["osascript", "-e", script],
            check=False,
            capture_output=True,
        )


class LogSink:
    """Append one JSON object per anomaly to ``~/.tcp/logs/alerts.jsonl``.

    Parent directory is created with mode 0700 if missing; the log file is
    chmodded to 0600 on every write.
    """

    FILENAME = "alerts.jsonl"

    def __init__(self, path: Path | None = None) -> None:
        self._path = path if path is not None else logs_dir() / self.FILENAME

    @property
    def path(self) -> Path:
        return self._path

    def _ensure_paths(self) -> None:
        parent = self._path.parent
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, DIR_MODE)
        except OSError:
            pass

    def emit(self, anomaly: Anomaly) -> None:
        self._ensure_paths()
        record = asdict(anomaly)
        if isinstance(record.get("message"), str):
            record["message"] = _redact(record["message"])
        if isinstance(record.get("process_name"), str):
            record["process_name"] = _redact(record["process_name"])
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        with open(self._path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        try:
            os.chmod(self._path, FILE_MODE)
        except OSError:
            pass

