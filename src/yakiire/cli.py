"""The `yakiire` command (alias `yk`)."""

import json
from pathlib import Path
from typing import Annotated

import typer

import yakiire
from yakiire.core.errors import YakiireError
from yakiire.core.folderhash import HashRefused, tree_manifest
from yakiire.core.terminal import printable
from yakiire.telemetry.cli import app as telemetry_app


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"yakiire {yakiire.__version__}")
        raise typer.Exit()


app = typer.Typer(
    help=(
        "Find out which Claude Code skills you actually use, and which you never do. "
        "Reads your own session files; nothing leaves the machine."
    ),
    no_args_is_help=True,
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)
scan_app = typer.Typer(help="Checks on a skill folder.", no_args_is_help=True)


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_show_version, is_eager=True, help="Show the version and exit."
        ),
    ] = False,
) -> None:
    pass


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
    """Print the content hash of a skill folder (regular files only; not tamper evidence)."""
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
            typer.echo(f"refused: {printable(str(refusal))}", err=True)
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
                typer.echo(
                    f"  {'x' if entry.executable else '-'} {entry.size:>9}  {printable(entry.rel)}"
                )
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
