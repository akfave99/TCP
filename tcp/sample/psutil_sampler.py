"""psutil-backed self-sampler for TCP.

Captures a snapshot of the current process table, persists it to SQLite
(matching the T2 normalized schema) and to a compressed JSONL file under
``~/.tcp/snapshots/`` for forensic replay. Privacy invariant: all
artifacts stay on disk under ``~/.tcp/`` with mode 0600 files /
0700 dirs; nothing is ever sent off the machine.
"""

from __future__ import annotations

import hashlib
import json
import socket
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import click

from . import _storage
from tcp.secure_db import resolve_db_path

DEFAULT_DATA_DIR = Path.home() / ".tcp"

PSUTIL_ATTRS: Sequence[str] = (
    "pid",
    "ppid",
    "name",
    "exe",
    "username",
    "num_threads",
    "cpu_percent",
    "memory_info",
    "num_fds",
    "status",
    "create_time",
)


@dataclass(frozen=True)
class SampleResult:
    snapshot_id: int
    row_count: int
    skipped: int
    sha256: str
    jsonl_path: Path
    db_path: Path


def _import_psutil():
    try:
        import psutil  # type: ignore
    except ImportError as exc:  # pragma: no cover - hit only when dep missing
        raise click.ClickException(
            "psutil is not installed. Add it to project deps: `uv add psutil`."
        ) from exc
    return psutil


def _normalize_proc(info: Mapping[str, object]) -> dict:
    """Map a psutil ``as_dict`` payload onto T2's normalized process row."""
    mem = info.get("memory_info")
    rss = getattr(mem, "rss", None) if mem is not None else None
    vms = getattr(mem, "vms", None) if mem is not None else None
    raw = {
        "pid": info.get("pid"),
        "ppid": info.get("ppid"),
        "name": info.get("name"),
        "exe": info.get("exe"),
        "username": info.get("username"),
        "num_threads": info.get("num_threads"),
        "cpu_percent": info.get("cpu_percent"),
        "rss": rss,
        "vms": vms,
        "num_fds": info.get("num_fds"),
        "status": info.get("status"),
        "create_time": info.get("create_time"),
    }
    return {
        "pid": info.get("pid"),
        "name": info.get("name"),
        "user": info.get("username"),
        "mem_bytes": rss,
        "cpu_pct": info.get("cpu_percent"),
        "threads": info.get("num_threads"),
        "ports": None,
        "energy_impact": None,
        "parent_pid": info.get("ppid"),
        "raw_json": json.dumps(raw, sort_keys=True, default=str),
    }


def collect_snapshot(
    proc_iter: Callable[[], Iterable[object]] | None = None,
    psutil_module=None,
) -> tuple[list[dict], int]:
    """Collect normalized process rows.

    ``proc_iter`` is a zero-arg callable returning an iterable of objects with an
    ``as_dict(attrs=...)`` method. Defaults to ``psutil.process_iter``.
    ``psutil_module`` lets tests inject a fake module exposing ``AccessDenied``
    and ``NoSuchProcess`` exception types.
    """
    psutil = psutil_module or _import_psutil()
    iterator = proc_iter() if proc_iter is not None else psutil.process_iter()
    rows: list[dict] = []
    skipped = 0
    for proc in iterator:
        try:
            info = proc.as_dict(attrs=list(PSUTIL_ATTRS))
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            skipped += 1
            continue
        except Exception:
            skipped += 1
            continue
        rows.append(_normalize_proc(info))
    return rows, skipped


def _compute_sha256(
    captured_at: str,
    source: str,
    host: str,
    rows: Sequence[Mapping[str, object]],
) -> str:
    """Mix captured_at + source + host into the hash so back-to-back samples never collide."""
    h = hashlib.sha256()
    h.update(f"{source}|{host}|{captured_at}\n".encode())
    for r in rows:
        h.update(json.dumps(r, sort_keys=True, default=str).encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()


def run_sample(
    data_dir: Path | None = None,
    *,
    source: str = "psutil",
    proc_iter: Callable[[], Iterable[object]] | None = None,
    psutil_module=None,
    now: datetime | None = None,
) -> SampleResult:
    """Take one snapshot and persist it to SQLite + JSONL.gz."""
    if data_dir is None:
        from tcp.storage import data_dir as configured_data_dir
        data_dir = configured_data_dir()
    data_dir = Path(data_dir)
    snaps_dir = _storage.ensure_secure_dir(data_dir / "snapshots")
    db_path = resolve_db_path(data_dir)

    captured = (now or datetime.now(UTC)).replace(microsecond=0)
    captured_iso = captured.isoformat().replace("+00:00", "Z")

    rows, skipped = collect_snapshot(proc_iter=proc_iter, psutil_module=psutil_module)
    host = socket.gethostname()
    sha256 = _compute_sha256(captured_iso, source, host, rows)

    safe_iso = captured_iso.replace(":", "-")
    jsonl_path = snaps_dir / f"{safe_iso}.jsonl.gz"
    meta = {
        "version": 1,
        "source": source,
        "captured_at": captured_iso,
        "host": host,
        "row_count": len(rows),
        "skipped": skipped,
        "sha256": sha256,
    }
    _storage.write_jsonl_gz(jsonl_path, meta, rows)

    conn = _storage.open_db(db_path)
    try:
        snapshot_id = _storage.insert_snapshot(
            conn,
            source=source,
            captured_at=captured_iso,
            host=host,
            row_count=len(rows),
            sha256=sha256,
        )
        _storage.insert_processes(conn, snapshot_id, rows)
        conn.commit()
    finally:
        conn.close()

    return SampleResult(
        snapshot_id=snapshot_id,
        row_count=len(rows),
        skipped=skipped,
        sha256=sha256,
        jsonl_path=jsonl_path,
        db_path=db_path,
    )


@click.command("sample")
@click.option(
    "--data-dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=None,
    help="Override the TCP data directory (default: ~/.tcp).",
)
def sample(data_dir: Path | None) -> None:
    """Take a process-table snapshot via psutil and persist it locally."""
    result = run_sample(data_dir=data_dir)
    click.echo(
        f"snapshot {result.snapshot_id}: {result.row_count} processes "
        f"(skipped {result.skipped}) -> {result.jsonl_path}"
    )


if __name__ == "__main__":  # pragma: no cover
    sample()

