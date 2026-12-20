"""TCP CLI entry point — subcommands are stubbed in T1."""

from __future__ import annotations

import stat

import click

from . import __version__
from ._env import getenv as _getenv
from ._integrity import verify_integrity
from ._integrity.cli import integrity as _integrity_cmd
from ._integrity.keychain import bootstrap_if_needed
from .ask.cli import ask as _ask_cmd
from .ask.cli import doctor as _doctor_cmd
from .audit.cli import audit as _audit_cmd
from .audit.writer import log_invocation
from .baseline import baseline as _baseline_cmd
from .config import ensure_config, load_config, migrate_config
from .incidents import incidents as _incidents_cmd
from .incidents.exporter import resolved_default_path as _incidents_default_path
from .ingest import ingest as _ingest_cmd
from .migrate.cli import migrate as _migrate_cmd
from .sample import sample as _sample_cmd
from .storage import (
    config_path,
    data_dir,
    db_path,
    ensure_layout,
    init_db,
    logs_dir,
    snapshots_dir,
)
from .watch import watch as _watch_cmd


def refine_cmd_path(ctx: click.Context, child: str) -> None:
    """Nested group helper: append ``child`` to the deferred audit cmd path."""
    root = ctx.find_root()
    state = (root.obj or {}).get("_audit_state")
    if state is None or not child:
        return
    state["cmd_path"] = f"{state['cmd_path']}.{child}"


def _preflight(ctx: click.Context) -> None:
    """Run integrity check + register a deferred audit-log write."""
    cfg = load_config()
    sec = cfg.get("security") or {}
    mode = str(sec.get("integrity_mode") or "enforce").lower()
    if mode not in ("enforce", "warn", "off"):
        mode = "enforce"
    audit_enabled = bool(sec.get("audit_enabled", True))

    result = verify_integrity()
    note_parts: list[str] = []
    if not result.manifest_present:
        note_parts.append("manifest.missing")
    if result.mismatches or result.added or result.deleted:
        note_parts.append(
            f"tamper:{len(result.mismatches)}m+{len(result.added)}a"
            f"+{len(result.deleted)}d"
        )
    if result.keychain_status == "bootstrap":
        bootstrap_if_needed(result.manifest_sha256 or "")
        note_parts.append("keychain.bootstrap")
    elif result.keychain_status == "unavailable":
        note_parts.append("keychain.unavailable")
    elif result.keychain_status.startswith("mismatch"):
        note_parts.append("keychain.mismatch")
    if mode == "off":
        note_parts.append("INTEGRITY_MODE_OFF")

    state = {
        "cmd_path": ctx.invoked_subcommand or "?",
        "integrity_ok": result.ok,
        "integrity_mode": mode,
        "note": ";".join(note_parts) or None,
        "enabled": audit_enabled,
        "written": False,
    }
    ctx.ensure_object(dict)
    ctx.obj["_audit_state"] = state

    def _flush() -> None:
        if state["written"]:
            return
        state["written"] = True
        log_invocation(
            state["cmd_path"], integrity_ok=state["integrity_ok"],
            integrity_mode=state["integrity_mode"], enabled=state["enabled"],
            note=state["note"],
        )

    ctx.call_on_close(_flush)

    if result.ok or mode == "off":
        return
    bypass = (
        not result.manifest_present
        or _getenv("TCP_ALLOW_REHASH") == "1"
    )
    effective_mode = "warn" if bypass else mode
    if effective_mode == "warn":
        click.echo(f"integrity warning: {result.describe()}", err=True)
        return
    raise click.UsageError(f"integrity check failed — {result.describe()}")


@click.group()
@click.version_option(__version__, prog_name="tcp")
@click.pass_context
def main(ctx: click.Context) -> None:
    """Local-only macOS process monitoring agent."""
    if ctx.invoked_subcommand is None:
        return
    _preflight(ctx)


@main.command("encrypt-copy")
@click.option("--source", type=click.Path(exists=True, dir_okay=False, path_type=__import__("pathlib").Path), default=None,
              help="Plaintext SQLite database (default: the current TCP database).")
@click.option("--destination", type=click.Path(dir_okay=False, path_type=__import__("pathlib").Path), required=True,
              help="New encrypted database path; must not already exist.")
def encrypt_copy_command(source, destination) -> None:
    """Create and verify an encrypted copy; never replace the original database."""
    from .secure_db import create_key, encrypt_copy
    source = source or db_path()
    if destination.exists():
        raise click.ClickException("Destination already exists; no files were changed")
    try:
        key = create_key()
        encrypt_copy(source, destination, key)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Verified encrypted copy: {destination}. Original preserved: {source}")


@main.command("encrypt-activate")
@click.confirmation_option(prompt="Have you stopped all old TCP writers and samplers?")
def encrypt_activate_command() -> None:
    """Activate verified encrypted storage; preserve the original plaintext database."""
    from .secure_db import activate_encryption, create_key
    try:
        target = activate_encryption(data_dir(), create_key())
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Encrypted database active: {target}. The original plaintext database remains as a backup.")


main.add_command(_sample_cmd, name="sample")
main.add_command(_ingest_cmd, name="ingest")
main.add_command(_baseline_cmd, name="baseline")
main.add_command(_ask_cmd, name="ask")
main.add_command(_doctor_cmd, name="doctor")


@main.command()
@click.option(
    "--snapshot-id", type=int, default=None,
    help="Snapshot to analyze. Defaults to the most recent snapshot.",
)
@click.option("--notify", is_flag=True, help="Also send macOS notifications.")
@click.option("--log", is_flag=True, help="Append findings to ~/.tcp/logs/alerts.jsonl.")
@click.option(
    "--only-new", is_flag=True,
    help="Only emit findings whose anomaly row was freshly inserted "
         "on this run. Use this from periodic scheduled runs so the "
         "JSONL log does not grow on every poll.",
)
def analyze(snapshot_id: int | None, notify: bool, log: bool, only_new: bool) -> None:
    """Run rule + z-score anomaly detection and route findings through sinks."""
    from .alert.replay import build_sinks, emit_all
    from .detect import detect

    findings = detect(snapshot_id=snapshot_id, only_new=only_new)
    sinks = build_sinks(notify=notify, log=log)
    emit_all(findings, sinks)
    click.echo(f"analyze: {len(findings)} findings via {len(sinks)} sink(s)")


@main.group()
@click.pass_context
def alerts(ctx: click.Context) -> None:
    """Alert management (replay stored findings through sinks)."""
    refine_cmd_path(ctx, ctx.invoked_subcommand or "")


@alerts.command("replay")
@click.option("--since", default=None, help="ISO date/time lower bound, e.g. '2026-05-17'.")
@click.option("--notify", is_flag=True, help="Also send macOS notifications.")
@click.option("--log", is_flag=True, help="Append findings to alerts.jsonl.")
def alerts_replay(since: str | None, notify: bool, log: bool) -> None:
    """Re-emit stored anomalies through the alert sinks."""
    from .alert.replay import replay_since

    emitted = replay_since(since=since, notify=notify, log=log)
    click.echo(f"replay: {emitted} anomalies emitted")


main.add_command(_watch_cmd, name="watch")
main.add_command(_integrity_cmd, name="integrity")
main.add_command(_audit_cmd, name="audit")
main.add_command(_incidents_cmd, name="incidents")
main.add_command(_migrate_cmd, name="migrate")


def _fmt_mode(path) -> str:
    try:
        return oct(stat.S_IMODE(path.stat().st_mode))
    except FileNotFoundError:
        return "missing"


@main.command()
def status() -> None:
    """Initialize the data layout if needed and print config + permissions."""
    ensure_layout()
    init_db()
    ensure_config()
    migrate_config()
    cfg = load_config()

    root = data_dir()
    click.echo(f"tcp {__version__}")
    click.echo(f"data root: {root}  mode={_fmt_mode(root)}")
    click.echo(f"  snapshots: {snapshots_dir()}  mode={_fmt_mode(snapshots_dir())}")
    click.echo(f"  db:        {db_path()}  mode={_fmt_mode(db_path())}")
    click.echo(f"  logs:      {logs_dir()}  mode={_fmt_mode(logs_dir())}")
    click.echo(f"  config:    {config_path()}  mode={_fmt_mode(config_path())}")
    click.echo("")
    click.echo("config:")
    for section, values in cfg.items():
        click.echo(f"  [{section}]")
        if isinstance(values, dict):
            for k, v in values.items():
                click.echo(f"    {k} = {v!r}")
        else:
            click.echo(f"    {values!r}")


if __name__ == "__main__":
    main()

