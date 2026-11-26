"""The `yakiire` command (alias `yk`)."""

import json
from pathlib import Path
from typing import Annotated

import typer

from yakiire.core.errors import YakiireError
from yakiire.core.folderhash import HashRefused, tree_manifest
from yakiire.telemetry.cli import app as telemetry_app

app = typer.Typer(
    help="Make agent skills measurable and trustworthy: proof before promotion.",
    no_args_is_help=True,
    add_completion=False,
)
scan_app = typer.Typer(help="Static checks on skills.", no_args_is_help=True)
app.add_typer(telemetry_app, name="telemetry")
app.add_typer(scan_app, name="scan")


@scan_app.command("hash")
def scan_hash(
    path: Annotated[Path, typer.Argument(help="A skill or plugin folder.")],
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
    verify: Annotated[
        str | None, typer.Option(help="Exit 1 unless the hash equals this value.")
    ] = None,
    show_files: Annotated[bool, typer.Option("--files", help="List every hashed file.")] = False,
) -> None:
    """Print the content hash of a skill folder (the identity every other check stamps)."""
    try:
        manifest = tree_manifest(path)
    except HashRefused as refusal:
        if as_json:
            typer.echo(
                json.dumps(
                    {"path": str(path), "refused": refusal.reason.value, "detail": refusal.detail}
                )
            )
        else:
            typer.echo(f"refused: {refusal}", err=True)
        raise typer.Exit(refusal.exit_code) from refusal
    mismatch = verify is not None and verify.lower().removeprefix("sha256:") != manifest.folder_hash
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "path": str(path),
                    "folder_hash": manifest.folder_hash,
                    "files": len(manifest.files),
                    "bytes": manifest.total_bytes,
                    "symlinks_skipped": len(manifest.symlinks),
                    "verified": None if verify is None else not mismatch,
                }
            )
        )
    else:
        typer.echo(
            f"{manifest.folder_hash}  ({len(manifest.files)} files, {manifest.total_bytes} bytes)"
        )
        if show_files:
            for entry in manifest.files:
                typer.echo(f"  {'x' if entry.executable else '-'} {entry.size:>9}  {entry.rel}")
        if mismatch:
            typer.echo("MISMATCH: the folder does not have the expected hash", err=True)
    if mismatch:
        raise typer.Exit(1)


def main() -> None:
    """Console entry point; typed errors become a message and their own exit code."""
    try:
        app()
    except YakiireError as error:
        typer.echo(f"error: {error}", err=True)
        raise SystemExit(error.exit_code) from error
