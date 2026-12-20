"""Shared helpers for alert sinks.

Re-exports :class:`tcp.detect.Anomaly` so the alert package owns a
single public name without redefining the detector's API.
"""

from __future__ import annotations

import re

from ..detect import Anomaly

__all__ = ["Anomaly", "_redact"]

_USER_HOME_RE = re.compile(r"/Users/[^/]+/")


def _redact(msg: str) -> str:
    """Replace user-home prefixes with ``~/`` to avoid leaking usernames.

    ``/Users/<name>/foo`` becomes ``~/foo``. Plain strings are returned
    unchanged. Idempotent.
    """
    if not isinstance(msg, str):
        return msg
    return _USER_HOME_RE.sub("~/", msg)

