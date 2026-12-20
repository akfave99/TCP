"""Loopback-only network guard.

Reused by every module in :mod:`tcp.ask` before any HTTP call.
The guard rejects anything whose hostname is not literally
``localhost``, ``127.0.0.1``, or ``::1`` (with optional brackets for
IPv6 in URLs). There is no environment variable, no flag, no override:
TCP only talks to local LLMs.
"""

from __future__ import annotations

from urllib.parse import urlparse

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class LocalOnlyError(RuntimeError):
    """Raised when an endpoint URL points to a non-loopback host."""


def assert_loopback(url: str) -> None:
    """Verify ``url`` is loopback-only. Raise :class:`LocalOnlyError` otherwise.

    Accepts ``http://localhost:11434``, ``http://127.0.0.1:11434``, and
    ``http://[::1]:11434``. Anything else — including DNS names that
    happen to resolve to loopback at runtime — is rejected without
    issuing a DNS lookup.
    """
    if not isinstance(url, str) or not url:
        raise LocalOnlyError(f"Refusing non-loopback endpoint: {url!r}. "
                             "TCP only talks to local LLMs.")
    parsed = urlparse(url)
    host = parsed.hostname
    if host is None:
        raise LocalOnlyError(
            f"Refusing non-loopback endpoint: {url!r}. "
            "TCP only talks to local LLMs."
        )
    if host not in LOOPBACK_HOSTS:
        raise LocalOnlyError(
            f"Refusing non-loopback endpoint: {host}. "
            "TCP only talks to local LLMs."
        )

