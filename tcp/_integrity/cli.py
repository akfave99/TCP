"""``tcp integrity {verify,rehash}`` click commands."""

from __future__ import annotations

import click

from .._env import getenv as _getenv
from .keychain import set_root_hash
from .manifest import (
    compute_manifest,
    manifest_bytes,
    verify_integrity,
    write_manifest,
)


@click.group("integrity")
@click.pass_context
def integrity(ctx: click.Context) -> None:
    """Code integrity manifest commands."""
    from ..cli import refine_cmd_path

    refine_cmd_path(ctx, ctx.invoked_subcommand or "")


@integrity.command("verify")
def integrity_verify() -> None:
    """Re-hash tcp/**/*.py and compare to the committed manifest."""
    result = verify_integrity()
    if result.ok:
        click.echo(f"integrity verify: ok ({result.keychain_status})")
        return
    click.echo(f"integrity verify: FAIL — {result.describe()}", err=True)
    raise SystemExit(2)


@integrity.command("rehash")
def integrity_rehash() -> None:
    """Regenerate the manifest after legitimate code changes.

    Requires the ``TCP_ALLOW_REHASH=1`` env var so an attacker (or a
    fat-fingered shell history) cannot accidentally relabel tampered
    code as legitimate.
    """
    if _getenv("TCP_ALLOW_REHASH") != "1":
        raise click.UsageError(
            "refusing to rehash without TCP_ALLOW_REHASH=1",
        )
    manifest = compute_manifest()
    path = write_manifest(manifest)
    import hashlib as _h

    sha = _h.sha256(manifest_bytes(manifest)).hexdigest()
    keychain_ok = set_root_hash(sha)
    click.echo(
        f"integrity rehash: wrote {len(manifest['files'])} entries "
        f"to {path} (keychain={'updated' if keychain_ok else 'unavailable'})"
    )

