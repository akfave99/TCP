"""CLI subcommands under ``tcp incidents``."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import click

from ..config import load_config
from ..storage import connect, ensure_schema
from .exporter import export_incidents, resolved_default_path


def _parse_since(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError as exc:
        raise click.BadParameter(
            f"invalid --since {value!r}: expected YYYY-MM-DD"
        ) from exc


@click.group("incidents")
@click.pass_context
def incidents(ctx: click.Context) -> None:
    """Human-readable xlsx export of recorded anomalies."""
    from ..cli import refine_cmd_path

    refine_cmd_path(ctx, ctx.invoked_subcommand or "")


@incidents.command("export")
@click.option(
    "--to", "to_path", type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Output xlsx path. Defaults to [incidents].path in config.",
)
@click.option(
    "--since", "since", default=None, metavar="YYYY-MM-DD",
    help="Only export anomalies whose snapshot captured_at is >= this date.",
)
@click.option(
    "--severity", "severity",
    type=click.Choice(["info", "warn", "alert"], case_sensitive=False),
    default=None, help="Only export anomalies at this severity.",
)
def incidents_export(
    to_path: Path | None, since: str | None, severity: str | None
) -> None:
    """Render the anomalies table into a 3-sheet xlsx workbook."""
    cfg = load_config()
    out_path = to_path.expanduser() if to_path is not None else resolved_default_path(cfg)
    since_dt = _parse_since(since)
    sev = severity.lower() if severity is not None else None
    conn = connect()
    try:
        ensure_schema(conn)
        result = export_incidents(
            conn, to_path=out_path, since=since_dt, severity=sev
        )
    finally:
        conn.close()
    click.echo(
        f"incidents export: wrote {result.row_count} incident row(s) across "
        f"{result.sheet_count} sheet(s) to {result.path} "
        f"({result.bytes_written} bytes)"
    )

