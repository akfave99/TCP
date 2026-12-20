"""``tcp audit {verify,tail,stats}`` click commands."""

from __future__ import annotations

import json
from collections import Counter

import click

from .verifier import walk_chain
from .writer import audit_path


@click.group("audit")
@click.pass_context
def audit(ctx: click.Context) -> None:
    """Audit log inspection commands (no PII reconstruction)."""
    from ..cli import refine_cmd_path

    refine_cmd_path(ctx, ctx.invoked_subcommand or "")


@audit.command("verify")
def audit_verify() -> None:
    """Walk the hash chain and report the first break (exit 2 on failure)."""
    result = walk_chain()
    if result.ok:
        click.echo(result.describe())
        return
    click.echo(result.describe(), err=True)
    raise SystemExit(2)


@audit.command("tail")
@click.option("-n", "--n", "count", type=int, default=20,
              help="Number of trailing entries to print (default 20).")
def audit_tail(count: int) -> None:
    """Print the last N audit entries (raw JSON, no PII to reconstruct)."""
    path = audit_path()
    if not path.exists():
        click.echo("audit log is empty")
        return
    lines = [ln.rstrip("\n") for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    for ln in lines[-max(count, 0):]:
        click.echo(ln)


@audit.command("stats")
def audit_stats() -> None:
    """Print per-cmd counts, first/last ts, and chain status."""
    path = audit_path()
    if not path.exists():
        click.echo("audit log is empty")
        return
    counts: Counter[str] = Counter()
    first_ts: str | None = None
    last_ts: str | None = None
    total = 0
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        total += 1
        counts[str(obj.get("cmd") or "?")] += 1
        ts = obj.get("ts_utc")
        if ts:
            if first_ts is None:
                first_ts = ts
            last_ts = ts
    chain = walk_chain()
    click.echo(f"entries: {total}")
    click.echo(f"first_ts: {first_ts or '-'}")
    click.echo(f"last_ts:  {last_ts or '-'}")
    click.echo(f"chain:    {'ok' if chain.ok else chain.describe()}")
    click.echo("by cmd:")
    for cmd, n in counts.most_common():
        click.echo(f"  {cmd}: {n}")

