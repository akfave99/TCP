"""Chain validator for ``audit.jsonl``."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .writer import ZERO_HASH, _HASHED_KEYS, audit_path, canonical_json


@dataclass(frozen=True)
class ChainResult:
    ok: bool
    total: int
    first_break_line: int | None = None
    reason: str = ""

    def describe(self) -> str:
        if self.ok:
            return f"audit chain ok ({self.total} entries)"
        if self.first_break_line is None:
            return f"audit chain FAIL: {self.reason}"
        return f"audit chain FAIL at line {self.first_break_line}: {self.reason}"


def walk_chain(path: Path | None = None) -> ChainResult:
    """Walk the chain top-to-bottom and report the first inconsistency."""
    path = path if path is not None else audit_path()
    if not path.exists():
        return ChainResult(ok=True, total=0)
    prev_hash = ZERO_HASH
    expected_seq = 1
    line_no = 0
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line_no += 1
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                return ChainResult(
                    ok=False, total=line_no - 1, first_break_line=line_no,
                    reason=f"invalid json ({exc.msg})",
                )
            seq = obj.get("seq")
            if seq != expected_seq:
                return ChainResult(
                    ok=False, total=line_no - 1, first_break_line=line_no,
                    reason=f"seq gap: expected {expected_seq}, got {seq!r}",
                )
            stated_prev = obj.get("prev_hash")
            if stated_prev != prev_hash:
                return ChainResult(
                    ok=False, total=line_no - 1, first_break_line=line_no,
                    reason=f"prev_hash mismatch: expected {prev_hash[:8]}, got "
                    f"{str(stated_prev)[:8]}",
                )
            missing = [k for k in _HASHED_KEYS if k not in obj]
            if missing:
                return ChainResult(
                    ok=False, total=line_no - 1, first_break_line=line_no,
                    reason=f"missing fields: {','.join(missing)}",
                )
            hashed = {k: obj[k] for k in _HASHED_KEYS}
            computed = hashlib.sha256(
                prev_hash.encode("ascii") + canonical_json(hashed),
            ).hexdigest()
            stated_self = obj.get("self_hash")
            if computed != stated_self:
                return ChainResult(
                    ok=False, total=line_no - 1, first_break_line=line_no,
                    reason=f"self_hash mismatch: expected {computed[:8]}, got "
                    f"{str(stated_self)[:8]}",
                )
            prev_hash = computed
            expected_seq += 1
    return ChainResult(ok=True, total=line_no)

