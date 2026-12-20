"""Rule + z-score anomaly detector for TCP (T5).

Compares per-process metrics in a single snapshot against the
``baselines`` table and writes findings to ``anomalies``. NULL-safe and
idempotent (UNIQUE on ``(snapshot_id, process_name, pid, rule)``).

Privacy: messages contain only ``process_name``, ``pid``, metric name,
and numbers. They MUST NOT contain cmdlines, paths, env vars, or user
home directories. The CLI logs aggregate counts only.
"""

from __future__ import annotations

import fnmatch
import json
import pwd
import sqlite3
from tcp.secure_db import row_factory

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

import click

from ..config import load_config
from ..storage import connect, ensure_schema

DEFAULTS = {
    "z_threshold": 3.0,
    "min_baseline_samples": 5,
    "thread_p95_multiplier": 3.0,
}

# Globs of user names whose first-sighting never produces a finding. The
# default ignores macOS sandbox identities (``_locationd``, ``_securityagent``,
# ``_modelmanagerd``, etc.) which are per-service UIDs, not real users.
DEFAULT_UNKNOWN_USER_IGNORE = ("_*",)
# Always ignored on the UNKNOWN_USER path; ``root`` is handled separately so
# escalation from a non-root identity can still fire.
_ALWAYS_IGNORE_USERS = frozenset({"daemon", "nobody"})
# Executable-path prefixes treated as Apple-shipped system binaries. A new
# ``root`` sighting under any of these is not considered escalation.
_SYSTEM_PATH_PREFIXES: tuple[str, ...] = (
    "/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/",
    "/Library/Apple/",
)


@dataclass(frozen=True)
class Anomaly:
    """Single finding. Shape consumed by T6 (alerting)."""

    snapshot_id: int
    process_name: str | None
    pid: int | None
    rule: str
    severity: str
    score: float | None
    message: str


def _load_detect_cfg() -> dict:
    try:
        cfg = load_config()
    except Exception:
        cfg = {}
    section = cfg.get("detect") or {} if isinstance(cfg, dict) else {}
    out = dict(DEFAULTS)
    for k, default in DEFAULTS.items():
        try:
            v = section.get(k, default)
            out[k] = type(default)(v) if v is not None else default
        except (TypeError, ValueError):
            out[k] = default
    raw_globs = section.get("unknown_user_ignore_users")
    if isinstance(raw_globs, list | tuple):
        globs = tuple(str(g) for g in raw_globs if isinstance(g, str) and g)
    else:
        globs = DEFAULT_UNKNOWN_USER_IGNORE
    out["unknown_user_ignore_users"] = globs or DEFAULT_UNKNOWN_USER_IGNORE
    return out


def _latest_snapshot_id(conn: sqlite3.Connection) -> int | None:
    row = conn.execute("SELECT MAX(id) FROM snapshots").fetchone()
    return None if row is None or row[0] is None else int(row[0])


def _snapshot_source(conn: sqlite3.Connection, sid: int) -> str | None:
    row = conn.execute("SELECT source FROM snapshots WHERE id = ?", (sid,)).fetchone()
    return None if row is None else row[0]


def _z_severity(z_abs: float) -> str:
    return "alert" if z_abs > 5.0 else "warn"


def _mem_mb(mem_bytes: int | None) -> float | None:
    return None if mem_bytes is None else mem_bytes / (1024 * 1024)


def detect(snapshot_id: int | None = None, *, only_new: bool = False) -> list[Anomaly]:
    """Run rules against ``snapshot_id`` (or latest) and persist findings.

    Idempotent: re-running on the same snapshot will not duplicate rows
    thanks to the UNIQUE constraint on
    ``(snapshot_id, process_name, pid, rule)``.

    When ``only_new`` is True, return only the findings that were
    actually inserted on this call (i.e., findings whose
    ``(snapshot_id, process_name, pid, rule)`` key was not already in the
    ``anomalies`` table). Used by the launchd \`watch run\` flow so the
    LogSink does not append duplicate JSONL rows on each periodic run.
    """
    cfg = _load_detect_cfg()
    conn = connect()
    try:
        ensure_schema(conn)
        conn.row_factory = row_factory(conn)
        if snapshot_id is None:
            snapshot_id = _latest_snapshot_id(conn)
        if snapshot_id is None:
            return []
        source = _snapshot_source(conn, snapshot_id)
        if source is None:
            return []

        baselines: dict[tuple[str, str], sqlite3.Row] = {}
        for r in conn.execute(
            "SELECT process_name, metric, mean, stddev, p50, p95, sample_count"
            "  FROM baselines WHERE source = ?",
            (source,),
        ):
            baselines[(r["process_name"], r["metric"])] = r

        prior_names: set[str] = {
            r[0]
            for r in conn.execute(
                "SELECT DISTINCT p.name FROM processes p"
                " JOIN snapshots s ON s.id = p.snapshot_id"
                " WHERE s.source = ? AND s.id < ? AND p.name IS NOT NULL",
                (source, snapshot_id),
            )
        }
        prior_users: dict[str, set[str]] = {}
        for name, user in conn.execute(
            "SELECT DISTINCT p.name, p.user FROM processes p"
            " JOIN snapshots s ON s.id = p.snapshot_id"
            " WHERE s.source = ? AND s.id < ?"
            "   AND p.name IS NOT NULL AND p.user IS NOT NULL",
            (source, snapshot_id),
        ):
            prior_users.setdefault(name, set()).add(user)

        rows = conn.execute(
            "SELECT pid, name, user, mem_bytes, cpu_pct, threads, raw_json"
            "  FROM processes WHERE snapshot_id = ?",
            (snapshot_id,),
        ).fetchall()

        findings = _run_rules(
            snapshot_id, rows, baselines, prior_names, prior_users, cfg
        )
        if only_new:
            existing_keys = {
                (int(r[0]), r[1], r[2], r[3])
                for r in conn.execute(
                    "SELECT snapshot_id, process_name, pid, rule"
                    " FROM anomalies WHERE snapshot_id = ?",
                    (snapshot_id,),
                )
            }
            _persist(conn, findings)
            return [
                a for a in findings
                if (a.snapshot_id, a.process_name, a.pid, a.rule)
                not in existing_keys
            ]
        _persist(conn, findings)
        return findings
    finally:
        conn.close()


def _run_rules(
    snapshot_id: int,
    rows: list[sqlite3.Row],
    baselines: dict[tuple[str, str], sqlite3.Row],
    prior_names: set[str],
    prior_users: dict[str, set[str]],
    cfg: dict,
) -> list[Anomaly]:
    findings: list[Anomaly] = []
    z_thresh = float(cfg["z_threshold"])
    min_n = int(cfg["min_baseline_samples"])
    p95_mult = float(cfg["thread_p95_multiplier"])
    ignore_globs = tuple(
        cfg.get("unknown_user_ignore_users") or DEFAULT_UNKNOWN_USER_IGNORE
    )
    pwd_cache: dict[str, bool] = {}

    seen_new: set[str] = set()
    for r in rows:
        name = r["name"]
        pid = r["pid"]

        if name and name not in prior_names and name not in seen_new:
            seen_new.add(name)
            findings.append(Anomaly(
                snapshot_id=snapshot_id, process_name=name, pid=pid,
                rule="NEW_PROCESS", severity="info", score=None,
                message=f"new process {name!r} (pid={pid}) not seen in prior snapshots",
            ))

        for metric, current_value in (
            ("mem_mb", _mem_mb(r["mem_bytes"])),
            ("cpu_pct", r["cpu_pct"]),
        ):
            if name is None or current_value is None:
                continue
            b = baselines.get((name, metric))
            if b is None or b["sample_count"] is None or b["sample_count"] < min_n:
                continue
            mean = b["mean"]
            sd = b["stddev"]
            if mean is None or sd is None or sd == 0:
                continue
            z = (float(current_value) - float(mean)) / float(sd)
            if abs(z) <= z_thresh:
                continue
            rule = "ZSCORE_MEM" if metric == "mem_mb" else "ZSCORE_CPU"
            findings.append(Anomaly(
                snapshot_id=snapshot_id, process_name=name, pid=pid,
                rule=rule, severity=_z_severity(abs(z)), score=float(z),
                message=(
                    f"{name} (pid={pid}) {metric}={float(current_value):.2f} "
                    f"z={z:+.2f} (baseline mean={float(mean):.2f} "
                    f"stddev={float(sd):.2f} n={int(b['sample_count'])})"
                ),
            ))

        threads = r["threads"]
        if name is not None and threads is not None:
            b = baselines.get((name, "threads"))
            if b is not None and b["p95"] is not None and b["sample_count"] >= min_n:
                threshold = float(b["p95"]) * p95_mult
                if threshold > 0 and float(threads) > threshold:
                    findings.append(Anomaly(
                        snapshot_id=snapshot_id, process_name=name, pid=pid,
                        rule="THREAD_EXPLOSION", severity="warn",
                        score=float(threads) / threshold,
                        message=(
                            f"{name} (pid={pid}) threads={int(threads)} > "
                            f"p95={float(b['p95']):.2f} * {p95_mult:g} "
                            f"(n={int(b['sample_count'])})"
                        ),
                    ))

        user = r["user"]
        if name and user:
            ua = _classify_unknown_user(
                snapshot_id, name, pid, user, _exe_from_raw(r["raw_json"]),
                prior_users.get(name) or set(), ignore_globs, pwd_cache,
            )
            if ua is not None:
                findings.append(ua)

    return findings


def _exe_from_raw(raw: object) -> str | None:
    """Pull the executable path out of a ``processes.raw_json`` blob."""
    if not raw:
        return None
    try:
        blob = json.loads(raw) if isinstance(raw, str | bytes | bytearray) else raw
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    if not isinstance(blob, dict):
        return None
    exe = blob.get("exe")
    return exe if isinstance(exe, str) and exe else None


def _user_in_passwd(user: str, cache: dict[str, bool]) -> bool:
    if user in cache:
        return cache[user]
    try:
        pwd.getpwnam(user)
        cache[user] = True
    except (KeyError, TypeError):
        cache[user] = False
    return cache[user]


def _matches_ignore(user: str, globs: Sequence[str]) -> bool:
    return any(fnmatch.fnmatchcase(user, g) for g in globs)


def _is_system_path(exe: str | None) -> bool:
    if not exe:
        return False
    return any(exe.startswith(p) for p in _SYSTEM_PATH_PREFIXES)


def _classify_unknown_user(
    snapshot_id: int, name: str, pid: int | None, user: str, exe: str | None,
    historic_users: set[str], ignore_globs: Sequence[str],
    pwd_cache: dict[str, bool],
) -> Anomaly | None:
    """Layered UNKNOWN_USER classifier (rule version 2).

    Returns an alert when a process previously observed as a non-root user
    now runs as ``root`` on a non-system path or when the user is not in
    the local passwd database. Returns an info-level finding when a real
    new user is observed for a process that has prior history. Sandbox
    identities (``_*``) and configured ignore globs never produce a
    finding. The message never contains the executable path or raw user
    id — only ``process_name`` and ``pid``.
    """
    if user in historic_users:
        return None
    if user.startswith("_") or _matches_ignore(user, ignore_globs):
        return None
    if user == "root":
        non_root_history = {u for u in historic_users if u != "root"}
        if non_root_history and not _is_system_path(exe):
            return Anomaly(
                snapshot_id=snapshot_id, process_name=name, pid=pid,
                rule="UNKNOWN_USER", severity="alert", score=None,
                message=(
                    f"{name} (pid={pid}) escalated to root from prior "
                    f"non-root identity on non-system path"
                ),
            )
        return None
    if user in _ALWAYS_IGNORE_USERS:
        return None
    if not _user_in_passwd(user, pwd_cache):
        return Anomaly(
            snapshot_id=snapshot_id, process_name=name, pid=pid,
            rule="UNKNOWN_USER", severity="alert", score=None,
            message=(
                f"{name} (pid={pid}) running as user not present in "
                f"local passwd database"
            ),
        )
    if historic_users:
        return Anomaly(
            snapshot_id=snapshot_id, process_name=name, pid=pid,
            rule="UNKNOWN_USER", severity="info", score=None,
            message=(
                f"{name} (pid={pid}) running as previously-unseen real user"
            ),
        )
    return None


def _persist(conn: sqlite3.Connection, findings: list[Anomaly]) -> None:
    if not findings:
        return
    now = (
        datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    )
    conn.executemany(
        "INSERT OR IGNORE INTO anomalies"
        " (snapshot_id, process_name, pid, rule, severity, score, message, detected_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (a.snapshot_id, a.process_name, a.pid, a.rule, a.severity,
             a.score, a.message, now)
            for a in findings
        ],
    )
    conn.commit()


@click.command("analyze")
@click.option(
    "--snapshot-id", type=int, default=None,
    help="Snapshot to analyze. Defaults to the most recent snapshot.",
)
def analyze(snapshot_id: int | None) -> None:
    """Run rule + z-score anomaly detection on one snapshot."""
    findings = detect(snapshot_id=snapshot_id)
    if not findings:
        click.echo("analyze: 0 findings")
        return
    by_rule: dict[str, int] = {}
    for a in findings:
        by_rule[a.rule] = by_rule.get(a.rule, 0) + 1
    click.echo(f"analyze: {len(findings)} findings (snapshot {findings[0].snapshot_id})")
    for rule, count in sorted(by_rule.items()):
        click.echo(f"  {rule}: {count}")
    order = {"alert": 0, "warn": 1, "info": 2}
    for a in sorted(findings, key=lambda x: (order.get(x.severity, 9), x.rule)):
        click.echo(f"  [{a.severity}] {a.rule}: {a.message}")

