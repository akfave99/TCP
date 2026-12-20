"""Deterministic SHA-256 manifest of every shipped ``tcp/**/*.py`` file.

The manifest is JSON with sorted keys so the on-disk bytes are stable
across machines. ``verify_integrity`` re-hashes the live tree and
reports mismatches/added/deleted files plus a defense-in-depth check
that the manifest's own SHA-256 matches what we previously stashed in
the macOS Keychain.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

import tcp as _pkg

MANIFEST_VERSION = 1
MANIFEST_RELPATH = "_integrity/manifest.json"
INTEGRITY_MODES = ("enforce", "warn", "off")


def pkg_root() -> Path:
    """Return the directory containing the installed ``tcp`` package."""
    return Path(_pkg.__file__).resolve().parent


def manifest_path(root: Path | None = None) -> Path:
    return (root if root is not None else pkg_root()) / MANIFEST_RELPATH


def _iter_protected_files(root: Path):
    """Yield every ``.py`` file under ``root`` we want to fingerprint."""
    for p in sorted(root.rglob("*.py")):
        if "__pycache__" in p.parts:
            continue
        yield p


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _relkey(path: Path, root: Path) -> str:
    """Stable, forward-slash key relative to the package's parent dir."""
    rel = path.relative_to(root.parent).as_posix()
    return rel


def compute_manifest(root: Path | None = None) -> dict:
    """Walk ``root`` (defaults to the installed tcp dir) and return
    a deterministic manifest dict with version, generated_at_utc, and
    a sorted ``files`` mapping of relpath → sha256.
    """
    root = root if root is not None else pkg_root()
    files: dict[str, str] = {}
    for p in _iter_protected_files(root):
        files[_relkey(p, root)] = _sha256_file(p)
    return {
        "version": MANIFEST_VERSION,
        "generated_at_utc": _dt.datetime.now(_dt.UTC).isoformat(timespec="seconds"),
        "files": dict(sorted(files.items())),
    }


def manifest_bytes(manifest: dict) -> bytes:
    """Canonical bytes for hashing/persistence."""
    return (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")


def write_manifest(manifest: dict, path: Path | None = None) -> Path:
    """Persist the manifest at ``path`` (default: ``<pkg>/_integrity/manifest.json``)."""
    path = path if path is not None else manifest_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(manifest_bytes(manifest))
    return path


def load_manifest(path: Path | None = None) -> dict | None:
    """Return the on-disk manifest, or ``None`` if missing/unparseable."""
    path = path if path is not None else manifest_path()
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


@dataclass(frozen=True)
class IntegrityResult:
    ok: bool
    manifest_present: bool
    mismatches: tuple[str, ...] = field(default_factory=tuple)
    added: tuple[str, ...] = field(default_factory=tuple)
    deleted: tuple[str, ...] = field(default_factory=tuple)
    manifest_sha256: str | None = None
    keychain_status: str = "unchecked"

    def describe(self) -> str:
        if not self.manifest_present:
            return "manifest missing — run `TCP_ALLOW_REHASH=1 tcp integrity rehash`."
        bits: list[str] = []
        if self.mismatches:
            bits.append(f"modified: {', '.join(self.mismatches)}")
        if self.added:
            bits.append(f"added: {', '.join(self.added)}")
        if self.deleted:
            bits.append(f"deleted: {', '.join(self.deleted)}")
        if self.keychain_status.startswith("mismatch"):
            bits.append(f"keychain: {self.keychain_status}")
        return "; ".join(bits) if bits else "ok"


def verify_integrity(
    root: Path | None = None,
    manifest_file: Path | None = None,
    keychain_check: bool = True,
) -> IntegrityResult:
    """Re-hash protected files and compare with the on-disk manifest."""
    root = root if root is not None else pkg_root()
    on_disk = load_manifest(manifest_file if manifest_file is not None else manifest_path(root))
    if on_disk is None:
        return IntegrityResult(ok=False, manifest_present=False)
    expected: dict[str, str] = dict(on_disk.get("files") or {})
    actual: dict[str, str] = {
        _relkey(p, root): _sha256_file(p) for p in _iter_protected_files(root)
    }
    mismatches = tuple(sorted(k for k in expected if k in actual and expected[k] != actual[k]))
    added = tuple(sorted(k for k in actual if k not in expected))
    deleted = tuple(sorted(k for k in expected if k not in actual))
    manifest_sha = hashlib.sha256(manifest_bytes(on_disk)).hexdigest()
    keychain_status = "unchecked"
    if keychain_check:
        from .keychain import check_root_hash

        keychain_status = check_root_hash(manifest_sha)
    primary_ok = not (mismatches or added or deleted)
    keychain_ok = not keychain_status.startswith("mismatch")
    return IntegrityResult(
        ok=primary_ok and keychain_ok,
        manifest_present=True,
        mismatches=mismatches,
        added=added,
        deleted=deleted,
        manifest_sha256=manifest_sha,
        keychain_status=keychain_status,
    )

