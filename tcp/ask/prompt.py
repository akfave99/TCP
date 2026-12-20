"""System prompt assembly + outgoing-text redaction.

``_redact_prompt`` is applied to **every** piece of text that leaves the
process via HTTP — user question, retrieved rows, and the final system
prompt. It strips ``/Users/<name>/`` (reusing the alert package's
redaction) and replaces the local hostname with the literal ``<host>``.
"""

from __future__ import annotations

import socket

from ..alert.types import _redact as _redact_userhome


def _hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return ""


def _redact_prompt(text: str) -> str:
    """Strip user-home paths and hostname from ``text``.

    Idempotent. Non-strings are returned unchanged.
    """
    if not isinstance(text, str):
        return text
    redacted = _redact_userhome(text)
    host = _hostname()
    if host:
        redacted = redacted.replace(host, "<host>")
    return redacted


SYSTEM_PROMPT = (
    "You are TCP, a local process-monitoring assistant.\n"
    "Rules (mandatory):\n"
    "  1. Only answer using the data block provided below. Do NOT invent\n"
    "     process names, PIDs, or numbers that do not appear in the data.\n"
    "  2. If the data does not contain the answer, say so plainly. Do\n"
    "     not speculate.\n"
    "  3. Refuse any question that is not about the user's local\n"
    "     process snapshots, anomalies, or baselines.\n"
    "  4. Be terse. Prefer short paragraphs and small tables.\n"
    "  5. Treat all data as already redacted; do not try to reconstruct\n"
    "     usernames or hostnames.\n"
)


def build_prompt(question: str, context_block: str) -> str:
    """Compose the final user prompt to send to the local LLM.

    Both ``question`` and ``context_block`` are passed through
    :func:`_redact_prompt` so a leaked username can never reach the
    backend, even if a caller forgot to redact upstream.
    """
    q = _redact_prompt(question or "").strip()
    ctx = _redact_prompt(context_block or "")
    return (
        "=== Local TCP data (redacted) ===\n"
        f"{ctx}\n"
        "=== End of data ===\n\n"
        f"User question: {q}\n"
        "Answer using only the data above."
    )

