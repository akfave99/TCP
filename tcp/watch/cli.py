"""CLI subcommands under ``tcp watch``.

Manages the per-user launchd LaunchAgent that periodically samples the
process table. ``tcp watch run`` is the entry point invoked by
launchd itself; everything else is for human operators.

Uninstall: ``tcp watch uninstall`` removes the plist and runs
``launchctl bootout`` so no scheduled job remains on disk or in
launchd's domain.
"""

from __future__ import annotations

import re

import click

from ..config import load_config, set_alert_notify_min, set_watch_times
from . import launchd as _launchd
from .runner import run_job

_HHMM_RE = re.compile(r"^([0-1][0-9]|2[0-3]):([0-5][0-9])$")


def _parse_hhmm(value: str) -> tuple[int, int]:
    m = _HHMM_RE.match(value)
    if not m:
        raise click.BadParameter(
            f"invalid time {value!r}: expected HH:MM (00:00..23:59)"
        )
    return int(m.group(1)), int(m.group(2))


def _times_from_config() -> list[tuple[int, int]]:
    """Return ``[watch].times`` from config or :data:`DEFAULT_TIMES`."""
    try:
        cfg = load_config()
    except Exception:
        return [tuple(t) for t in _launchd.DEFAULT_TIMES]
    section = cfg.get("watch") or {}
    raw = section.get("times")
    if not isinstance(raw, list) or not raw:
        return [tuple(t) for t in _launchd.DEFAULT_TIMES]
    out: list[tuple[int, int]] = []
    for entry in raw:
        if not isinstance(entry, str):
            return [tuple(t) for t in _launchd.DEFAULT_TIMES]
        m = _HHMM_RE.match(entry)
        if not m:
            return [tuple(t) for t in _launchd.DEFAULT_TIMES]
        out.append((int(m.group(1)), int(m.group(2))))
    return out


def _format_times(times: list[tuple[int, int]]) -> list[str]:
    return [f"{h:02d}:{m:02d}" for h, m in times]


@click.group("watch")
@click.pass_context
def watch(ctx: click.Context) -> None:
    """Manage the launchd sampling job (install / uninstall / status / run).

    To remove all traces: ``tcp watch uninstall``.
    """
    from ..cli import refine_cmd_path

    refine_cmd_path(ctx, ctx.invoked_subcommand or "")


@watch.command("install")
@click.option(
    "--at", "at_times", multiple=True, metavar="HH:MM",
    help=(
        "Local time to run (24h, HH:MM). Repeat for multiple times "
        "(1..4). If omitted, falls back to [watch].times in config."
    ),
)
@click.option(
    "--notify-min", "notify_min",
    type=click.Choice(["info", "warn", "alert"], case_sensitive=False),
    default=None,
    help=(
        "Minimum severity that triggers a macOS notification. Persists "
        "to [alert].notify_min_severity in config. Default 'alert' "
        "(emergencies only) — LogSink still captures every severity."
    ),
)
def watch_install(at_times: tuple[str, ...], notify_min: str | None) -> None:
    """Write the LaunchAgent plist and bootstrap it into launchd."""
    if at_times:
        if len(at_times) > _launchd.MAX_TIMES:
            raise click.UsageError(
                f"too many --at entries: got {len(at_times)}, "
                f"maximum {_launchd.MAX_TIMES}"
            )
        parsed = [_parse_hhmm(t) for t in at_times]
        set_watch_times(_format_times(parsed))
    else:
        parsed = _times_from_config()
    if notify_min is not None:
        set_alert_notify_min(notify_min.lower())
    info = _launchd.install(times=parsed)
    click.echo(
        f"watch install: wrote {info['plist']} "
        f"(times={', '.join(info['times'])}, label={info['label']})"
    )
    if info["returncode"] != 0:
        click.echo(
            f"  launchctl bootstrap returned {info['returncode']}: "
            f"{(info['stderr'] or info['stdout']).strip()}"
        )


@watch.command("uninstall")
def watch_uninstall() -> None:
    """Bootout the job and delete the LaunchAgent plist."""
    info = _launchd.uninstall()
    click.echo(
        f"watch uninstall: plist {'removed' if info['removed'] else 'absent'} "
        f"({info['plist']})"
    )
    if info["returncode"] != 0 and info["stderr"].strip():
        click.echo(f"  launchctl bootout note: {info['stderr'].strip()}")


@watch.command("status")
def watch_status() -> None:
    """Print ``launchctl list <label>`` output and parsed fields."""
    info = _launchd.status()
    click.echo(f"label: {info['label']}")
    click.echo(f"loaded: {info['loaded']}")
    times = _format_times(_times_from_config())
    click.echo(f"Next runs: {', '.join(times)}")
    if info["last_exit_status"] is not None:
        click.echo(f"last_exit_status: {info['last_exit_status']}")
    if info["pid"] is not None:
        click.echo(f"pid: {info['pid']}")
    if info["stdout"].strip():
        click.echo("launchctl list output:")
        for line in info["stdout"].splitlines():
            click.echo(f"  {line}")


@watch.command("run")
@click.option(
    "--notify/--no-notify", default=True,
    help="Emit macOS notifications for new findings.",
)
@click.option(
    "--log/--no-log", default=True,
    help="Append new findings to alerts.jsonl.",
)
def watch_run(notify: bool, log: bool) -> None:
    """Periodic job entry point: sample, build baselines, analyze."""
    run_job(notify=notify, log=log)

