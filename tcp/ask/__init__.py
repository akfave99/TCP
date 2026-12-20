"""Local LLM analyzer for TCP (T7).

Public surface kept small so the CLI can do::

    from tcp.ask import ask_command, doctor_command

The package is privacy-first: every HTTP call goes through
:func:`assert_loopback`, every outbound prompt is redacted via
:func:`_redact_prompt`, and there is no fallback to any non-local LLM.
"""

from __future__ import annotations

from .net_guard import LocalOnlyError, assert_loopback
from .prompt import _redact_prompt

__all__ = ["LocalOnlyError", "assert_loopback", "_redact_prompt"]

