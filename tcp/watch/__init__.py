"""launchd-backed periodic sampler for TCP (T8).

Public surface kept small so the top-level CLI can simply do::

    from tcp.watch import watch
    cli.add_command(watch)
"""

from __future__ import annotations

from .cli import watch
from .launchd import (
    DEFAULT_TIMES,
    LABEL,
    MAX_TIMES,
    install,
    plist_path,
    render_plist,
    status,
    uninstall,
)
from .runner import run_job

__all__ = [
    "DEFAULT_TIMES",
    "LABEL",
    "MAX_TIMES",
    "install",
    "plist_path",
    "render_plist",
    "run_job",
    "status",
    "uninstall",
    "watch",
]

