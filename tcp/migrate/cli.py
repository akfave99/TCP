"""``tcp migrate`` click command."""

from __future__ import annotations

import click

from .runner import run_migration


@click.command("migrate")
@click.option(
    "--cleanup", is_flag=True,
    help=(
        "After a successful copy, delete the legacy ~/.spyshoot tree. "
        "Off by default — 17a leaves the legacy data intact so users can "
        "roll back by pointing TCP_HOME at the old path."
    ),
)
@click.option(
    "--dry-run", is_flag=True,
    help="Report what would be copied without writing anything.",
)
def migrate(cleanup: bool, dry_run: bool) -> None:
    """Copy ~/.spyshoot → ~/.tcp (idempotent, non-destructive)."""
    if dry_run:
        # The runner is cheap enough to run for real; for a true dry-run we
        # just describe the source tree without touching the destination.
        from pathlib import Path
        legacy = Path.home() / ".spyshoot"
        if not legacy.exists():
            click.echo("dry-run: no legacy ~/.spyshoot present")
            return
        count = sum(1 for p in legacy.rglob("*") if p.is_file())
        click.echo(
            f"dry-run: would copy ~{count} files from {legacy} to "
            f"{Path.home() / '.tcp'}"
        )
        return
    result = run_migration(cleanup=cleanup)
    click.echo(f"migrate: {result.describe()}")
    if cleanup and not result.cleanup_performed:
        click.echo(
            "  (cleanup skipped — legacy tree not present or copy was empty)",
            err=True,
        )
    for note in result.notes:
        click.echo(f"  note: {note}")

