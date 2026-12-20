"""Alerting subpackage — terminal, macOS notification, append-only log.

Public surface kept small so the CLI can do::

    from tcp.alert import Anomaly, TerminalSink, MacNotificationSink, LogSink
"""

from __future__ import annotations

from .sinks import LogSink, MacNotificationSink, TerminalSink
from .types import Anomaly, _redact

__all__ = [
    "Anomaly",
    "LogSink",
    "MacNotificationSink",
    "TerminalSink",
    "_redact",
]

