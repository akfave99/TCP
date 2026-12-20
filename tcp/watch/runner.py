"""launchd job entry point: sample → baseline build → analyze.

Wraps each step in its own try/except so a single failure (e.g.,
``psutil`` raising AccessDenied on a partial set of processes) does not
prevent the later steps from running. Emits a single summary line to
stdout — which launchd routes to ``~/.tcp/logs/launchd.out``.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from typing import IO


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _run_step(fn, label: str, results: dict) -> None:
    try:
        results[label] = {"ok": True, "value": fn()}
    except Exception as exc:  # noqa: BLE001 — must continue past any failure
        results[label] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def run_job(*, notify: bool = True, log: bool = True, stream: IO[str] | None = None) -> dict:
    """Run the full periodic flow. Returns a results dict for tests.

    Steps:
      1. ``sample.run_sample()`` — capture current process table.
      2. ``baseline.build()`` — recompute baselines (idempotent upsert).
      3. ``detect(only_new=True)`` + emit via sinks — write NEW anomalies
         to the JSONL log and (optionally) notification center; the
         ``only_new`` flag prevents the JSONL file from growing on every
         periodic run when no new anomalies were detected.
    """
    out = stream if stream is not None else sys.stdout
    results: dict = {"started_at": _now_iso()}

    from ..alert.replay import build_sinks, emit_all
    from ..baseline import build as baseline_build
    from ..detect import detect
    from ..sample import run_sample

    _run_step(run_sample, "sample", results)
    _run_step(baseline_build, "baseline", results)

    def _analyze() -> dict:
        findings = detect(only_new=True)
        sinks = build_sinks(notify=notify, log=log)
        emit_all(findings, sinks)
        return {"new_findings": len(findings), "sinks": len(sinks)}

    _run_step(_analyze, "analyze", results)
    _run_step(_auto_export_incidents, "incidents_export", results)
    results["finished_at"] = _now_iso()

    def _fmt(label: str) -> str:
        r = results.get(label, {})
        if r.get("ok"):
            v = r.get("value")
            if label == "sample" and v is not None:
                return f"sample=snapshot:{getattr(v, 'snapshot_id', '?')}"
            if label == "baseline" and isinstance(v, dict):
                return f"baseline=rows:{v.get('rows_upserted', '?')}"
            if label == "analyze" and isinstance(v, dict):
                return f"analyze=new:{v.get('new_findings', '?')}"
            if label == "incidents_export" and isinstance(v, dict):
                status = v.get("status", "ok")
                return f"incidents={status}"
            return f"{label}=ok"
        return f"{label}=ERR:{r.get('error', '?')}"

    line = (
        f"[{results['finished_at']}] tcp watch run "
        f"{_fmt('sample')} {_fmt('baseline')} {_fmt('analyze')} "
        f"{_fmt('incidents_export')}"
    )
    print(line, file=out, flush=True)
    return results


def _auto_export_incidents() -> dict:
    """Best-effort xlsx re-export. Never raises to the caller.

    A misconfigured ``[incidents].path`` or a transient filesystem error
    must NOT break the sampling loop. We swallow exceptions, log a
    single warning to stderr, and append an audit note so post-hoc
    debugging is still possible.
    """
    from ..config import load_config
    from ..incidents.exporter import export_incidents, resolved_default_path
    from ..storage import connect, ensure_schema

    try:
        cfg = load_config()
    except Exception as exc:  # noqa: BLE001 — never raise from the hook
        return {"status": "skipped", "reason": f"config_error:{type(exc).__name__}"}
    section = cfg.get("incidents") if isinstance(cfg, dict) else None
    if not isinstance(section, dict) or not bool(section.get("auto_export", True)):
        return {"status": "disabled"}

    to_path = resolved_default_path(cfg)
    try:
        conn = connect()
        try:
            ensure_schema(conn)
            result = export_incidents(conn, to_path=to_path)
        finally:
            conn.close()
        return {"status": "ok", "path": str(result.path), "rows": result.row_count}
    except Exception as exc:  # noqa: BLE001
        import sys

        msg = f"incidents export failed: {type(exc).__name__}: {exc}"
        print(f"warning: {msg}", file=sys.stderr, flush=True)
        try:
            from ..audit.writer import append_entry

            append_entry(
                "incidents.auto_export", integrity_ok=True,
                integrity_mode="enforce", note=msg,
            )
        except Exception:  # noqa: BLE001 — audit best-effort too
            pass
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}

