"""The `yakiire` command (alias `yk`)."""

import json
import signal
from pathlib import Path
from typing import Annotated

import typer

import yakiire
from yakiire.core.cli_doctor import doctor
from yakiire.core.errors import YakiireError
from yakiire.core.folderhash import HashRefused, TreeManifest, tree_manifest
from yakiire.core.lint.cli_lint import lint_app
from yakiire.core.terminal import printable
from yakiire.security.cli import register_scan_commands
from yakiire.telemetry.cli import app as telemetry_app
from yakiire.telemetry.cli import top, unused


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"yakiire {yakiire.__version__}")
        raise typer.Exit()


app = typer.Typer(
    help=(
        "Find out which Claude Code skills you actually use, and which you never do. "
        "Reads your own session files; nothing leaves the machine unless you pass --skillspector "
        "to scan skill or scan plugin, which may send hashes to OSV."
    ),
    no_args_is_help=True,
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
    epilog=(
        "top, unused and scan only read, and lint also only reads, unless you pass --output or "
        "--record to lint check, scan skill or scan plugin. "
        "The experimental hook collector (yakiire telemetry init, enable, disable, hooks, status) "
        "is the only part that writes without being asked, and only to its own state folder "
        "(~/.yakiire by default)."
    ),
)
scan_app = typer.Typer(help="Checks on a skill folder.", no_args_is_help=True)


@app.callback()
def _root(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_show_version, is_eager=True, help="Show the version and exit."
        ),
    ] = False,
) -> None:
    """Put the scan extension in `ctx.obj`, for `scan` only.

    Click runs this callback before it builds the context of the sub-command, and that context
    copies `ctx.obj`, so `scan skill` and `scan plugin` find the extension there. The bridge is
    imported here and nowhere else: `import yakiire.cli` and every other command load no module
    of `yakiire.supplychain`. `--version` and `--help` end the program before this runs, and a
    shell-completion run (`resilient_parsing`) is left alone.
    """
    if ctx.invoked_subcommand == "scan" and not ctx.resilient_parsing:
        from yakiire.supplychain.bridge import context_for

        ctx.obj = context_for(ctx.obj)


app.add_typer(telemetry_app, name="telemetry")
# The two read-only commands also work at the top level; the same functions, so no option is
# defined twice and the two spellings cannot differ.
app.command("top")(top)
app.command("unused")(unused)
app.add_typer(scan_app, name="scan")


@scan_app.command("hash")
def scan_hash(
    path: Annotated[Path, typer.Argument(help="A skill or plugin folder.")],
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
    verify: Annotated[
        str | None,
        typer.Option(
            help="Exit 1 unless the hash equals this value and no symlink or special file "
            "is skipped (see --allow-links)."
        ),
    ] = None,
    show_files: Annotated[bool, typer.Option("--files", help="List every hashed file.")] = False,
    allow_links: Annotated[
        bool,
        typer.Option(
            "--allow-links",
            help="With --verify: go ahead although symlinks or special files, which the hash "
            "does not cover, are in the folder.",
        ),
    ] = False,
) -> None:
    """Print the content hash of a skill folder (regular files only; not tamper evidence).

    Symlinks and special files are skipped; stderr says how many and names the first three
    (--json gives the counts only). --verify refuses a folder that has any, because a change
    behind them would still verify.
    """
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
    skipped = len(manifest.symlinks) + len(manifest.special)
    uncovered = verify is not None and skipped > 0 and not allow_links
    mismatch = (
        verify is not None
        and not uncovered
        and verify.lower().removeprefix("sha256:") != manifest.folder_hash
    )
    if as_json:
        report: dict[str, object] = {
            "path": str(path),
            "folder_hash": manifest.folder_hash,
            "files": len(manifest.files),
            "bytes": manifest.total_bytes,
            "symlinks_skipped": len(manifest.symlinks),
            "special_skipped": len(manifest.special),
            "verified": None if verify is None or uncovered else not mismatch,
        }
        if uncovered:
            report["refused"] = "links_not_covered"
        typer.echo(json.dumps(report))
    else:
        typer.echo(
            f"{manifest.folder_hash}  ({len(manifest.files)} files, {manifest.total_bytes} bytes)"
        )
        if skipped:
            typer.echo(f"note: {_skipped_summary(manifest)}", err=True)
        if uncovered:
            typer.echo(
                "refused: the hash does not cover these, so a change behind them would still "
                "verify; pass --allow-links to verify the regular files only",
                err=True,
            )
        if show_files:
            for entry in manifest.files:
                typer.echo(
                    f"  {'x' if entry.executable else '-'} {entry.size:>9}  {printable(entry.rel)}"
                )
        if mismatch:
            typer.echo("MISMATCH: the folder does not have the expected hash", err=True)
    if mismatch or uncovered:
        raise typer.Exit(1)


def _skipped_summary(manifest: TreeManifest) -> str:
    """ "1 symlink(s) and 0 special file(s) are not part of this hash: a, b, c ..."."""
    names = sorted([*manifest.symlinks, *manifest.special])
    shown = ", ".join(printable(name) for name in names[:3]) + (" ..." if len(names) > 3 else "")
    return (
        f"{len(manifest.symlinks)} symlink(s) and {len(manifest.special)} special file(s) are "
        f"not part of this hash (a change behind them would not change it): {shown}"
    )


# `lint` and the other `scan` commands live in their own modules; `scan hash` above stays here.
app.add_typer(lint_app, name="lint")
register_scan_commands(scan_app)
app.command("doctor")(doctor)

# --- wave 2 lane markers (plan rule R-1) -------------------------------------------------------
# Four lanes each add one registration block here. Every lane has its own section, so that no two
# merges edit the same lines. A lane edits ONLY its own section, ONLY in its docs-queue step, in
# the one commit that also carries its README row. Imports in a section stay lazy (IC-13):
# `import yakiire.cli` must load no heavy module (tests/test_cli_registration.py pins it). Where
# two merges touch the same section, the integration lane resolves by union.
#
# [wave 2 market (S02)] begin
# [wave 2 market (S02)] end
#
# [wave 2 install (S03)] begin
# [wave 2 install (S03)] end
#
# [wave 2 telemetry and dash (S05)] begin
# [wave 2 telemetry and dash (S05)] end
#
# [wave 2 lock and scan baseline (S12)] begin


class _DeferredTyper(typer.Typer):
    """A group that Typer sees as empty until it reads it, and that then builds the real app once.

    Typer reads `info`, `registered_commands`, `registered_groups` and `registered_callback` of a
    mounted app when it builds the command tree (every real call and every help page), not when
    the app is mounted. Those four are removed here, so they are forwarded, with every other
    public name, to the app that `_build` makes on first use. `import yakiire.cli` therefore
    loads none of the modules behind a mounted group (IC-13).
    """

    def __init__(self) -> None:
        super().__init__()
        for name in ("info", "registered_commands", "registered_groups", "registered_callback"):
            delattr(self, name)
        self._built: typer.Typer | None = None

    def _build(self) -> typer.Typer:
        raise NotImplementedError

    def __getattr__(self, name: str) -> object:
        if name.startswith("_"):
            raise AttributeError(name)
        if self._built is None:
            self._built = self._build()
        return getattr(self._built, name)


class _DeferredLock(_DeferredTyper):
    """The `lock` group, built from `yakiire.supplychain.cli_lock` the first time Typer reads it."""

    def _build(self) -> typer.Typer:
        from yakiire.supplychain.cli_lock import build_lock_app

        return build_lock_app()


class _DeferredBaseline(_DeferredTyper):
    """The `scan baseline` group, built from `yakiire.supplychain.cli_baseline` on first use."""

    def _build(self) -> typer.Typer:
        from yakiire.supplychain.cli_baseline import build_baseline_app

        return build_baseline_app()


app.add_typer(_DeferredLock(), name="lock")
scan_app.add_typer(_DeferredBaseline(), name="baseline")

# [wave 2 lock and scan baseline (S12)] end
# --- end of the wave 2 lane markers ------------------------------------------------------------


def main() -> None:
    """Console entry point; typed errors become a message and their own exit code.

    Anything else that escapes a command is a bug of the tool: it leaves as exit 2 and the line
    `error: internal error (TypeName)`, with no traceback and none of the text of the exception
    (that text may hold what the command read). Typer's own exits and its usage errors never get
    here: Typer ends the program itself, with `SystemExit`.
    """
    if hasattr(signal, "SIGPIPE"):
        # `yakiire ... | head` ends the program, quietly, as it does any Unix tool
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    try:
        app()
    except YakiireError as error:
        typer.echo(f"error: {error}", err=True)
        raise SystemExit(error.exit_code) from error
    except Exception as error:
        from yakiire.core.exitcodes import ExitCode  # only a failure needs it

        typer.echo(f"error: internal error ({type(error).__name__})", err=True)
        raise SystemExit(ExitCode.USAGE) from error
