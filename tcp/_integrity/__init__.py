"""Code integrity (refuse-to-run on tamper) for TCP.

Walks ``tcp/**/*.py`` at build time to produce a deterministic
SHA-256 manifest and re-verifies it at runtime from the top of every
CLI command. See ``tcp/_integrity/manifest.py`` for details.
"""

from __future__ import annotations

from .manifest import (
    INTEGRITY_MODES,
    IntegrityResult,
    compute_manifest,
    load_manifest,
    manifest_bytes,
    manifest_path,
    pkg_root,
    verify_integrity,
    write_manifest,
)

__all__ = [
    "INTEGRITY_MODES",
    "IntegrityResult",
    "compute_manifest",
    "load_manifest",
    "manifest_bytes",
    "manifest_path",
    "pkg_root",
    "verify_integrity",
    "write_manifest",
]

