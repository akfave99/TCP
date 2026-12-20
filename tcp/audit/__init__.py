"""Hash-chained, append-only audit log of every CLI invocation.

One JSON line per invocation under ``~/.tcp/logs/audit.jsonl``
(mode 0600). Every entry carries the previous entry's ``self_hash`` so
``tcp audit verify`` can detect tampering (line edits, deletions,
re-orderings, gaps). See ``writer.py``/``verifier.py`` for details.
"""

from __future__ import annotations

from .verifier import ChainResult, walk_chain
from .writer import (
    AUDIT_FILENAME,
    AUDIT_LOCK_FILENAME,
    audit_path,
    append_entry,
    canonical_json,
    log_invocation,
)

__all__ = [
    "AUDIT_FILENAME",
    "AUDIT_LOCK_FILENAME",
    "ChainResult",
    "append_entry",
    "audit_path",
    "canonical_json",
    "log_invocation",
    "walk_chain",
]

