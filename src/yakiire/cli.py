"""The `yakiire` command (alias `yk`)."""

import functools
import json
import os
import signal
from collections.abc import Callable, Iterator, Mapping, MutableMapping
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Final

import typer
from typer.core import TyperCommand, TyperGroup

import yakiire
from yakiire.core.cli_doctor import doctor
from yakiire.core.errors import YakiireError
from yakiire.core.folderhash import HashRefused, TreeManifest, tree_manifest
from yakiire.core.lint.cli_lint import lint_app
from yakiire.core.terminal import printable
from yakiire.security.cli import register_scan_commands
from yakiire.telemetry.cli import app as telemetry_app
from yakiire.telemetry.cli import top, unused

if TYPE_CHECKING:
    from yakiire.install.cli import InstallApps
    from yakiire.install.cli_deps import SyncSpawnRequest
    from yakiire.install.cli_sync import SyncOptions
    from yakiire.install.sync.engine import SyncDeps


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"yakiire {yakiire.__version__}")
        raise typer.Exit()


app = typer.Typer(
    help=(
        "Find out which Claude Code skills you actually use, and which you never do. "
        "Reads your own session files; nothing leaves the machine unless you pass --skillspector "
        "to scan skill or scan plugin, which may send hashes to OSV. The market command is the "
        "exception: it writes to a marketplace repository, and its release and sync steps can "
        "run git against a remote you name. sync is one too: it creates the database of the "
        "state folder and runs git against the remote of the marketplace that local.yaml "
        "there names, and install and agent run may start it in the background."
    ),
    no_args_is_help=True,
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
    epilog=(
        "top, unused and scan only read, and lint also only reads, unless you pass --output or "
        "--record to lint check, scan skill or scan plugin. "
        "Apart from the background sync that install and agent run may start where the company "
        "settings of a marketplace turn sync.auto_update on, the experimental hook collector "
        "(yakiire telemetry init, enable, disable, hooks, status) is the only part that writes "
        "without being asked, and only to its own state folder (~/.yakiire by default)."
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


def _can_load_the_pipeline() -> bool:
    """The pipeline and dashboard modules use a POSIX file call when imported (Windows has none)."""
    return hasattr(os, "O_NOFOLLOW")


class _TelemetryCommands(MutableMapping[str, Any]):
    """The shipped `telemetry` commands, and the added ones, built when one is looked for.

    A name of the shipped app is answered from its own table, so `telemetry status` and
    `telemetry disable` import no pipeline module: an import fault there cannot stop anyone from
    turning collection off. Any other name, listing and counting build the added commands, once.
    Writing and deleting go to the shipped table.
    """

    def __init__(
        self, shipped: MutableMapping[str, Any], build: Callable[[], Mapping[str, Any]]
    ) -> None:
        self._shipped = shipped
        self._build = build

    @functools.cached_property
    def _added(self) -> Mapping[str, Any]:
        return self._build()

    def __getitem__(self, name: str) -> Any:
        if name in self._shipped:
            return self._shipped[name]
        return self._added[name]

    def __setitem__(self, name: str, command: Any) -> None:
        self._shipped[name] = command

    def __delitem__(self, name: str) -> None:
        del self._shipped[name]

    def __iter__(self) -> Iterator[str]:
        yield from self._shipped
        yield from (name for name in self._added if name not in self._shipped)

    def __len__(self) -> int:
        return len(self._shipped.keys() | self._added.keys())


class _TelemetryGroup(TyperGroup):
    """The `telemetry` group: the shipped app, with the pipeline commands and `serve` added."""

    @property
    def commands(self) -> MutableMapping[str, Any]:
        return self._table

    @commands.setter
    def commands(self, value: MutableMapping[str, Any]) -> None:
        self._table = _TelemetryCommands(value, self._added_commands)

    def _added_commands(self) -> Mapping[str, Any]:
        if not _can_load_the_pipeline():
            return {}
        from yakiire.telemetry.cli_pipeline import register_pipeline_commands
        from yakiire.telemetry.cli_serve import register_serve_command

        holder = typer.Typer(
            rich_markup_mode=self.rich_markup_mode, suggest_commands=self.suggest_commands
        )
        register_pipeline_commands(holder)
        register_serve_command(holder)
        return typer.main.get_group(holder).commands


app.add_typer(telemetry_app, name="telemetry", cls=_TelemetryGroup)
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


class _DeferredGroup(TyperGroup):
    """A mounted group that imports its commands only when it is run or looked into.

    Typer builds every mounted app each time it builds the command tree, so the root mounts this
    placeholder instead. A parent's `--help` reads only its name and its `short_help`; running
    the group (`make_context`) or reading anything else of it builds the real app once and
    answers from it, as an eager mount would have. `import yakiire.cli` and every other command
    therefore load no module behind the group (IC-13, and no `yakiire.supplychain` module
    outside `scan`). The setters drop what Typer writes into the empty placeholder.
    """

    def _build(self) -> typer.Typer:
        raise NotImplementedError

    @functools.cached_property
    def _real(self) -> TyperGroup:
        holder = typer.Typer(
            rich_markup_mode=self.rich_markup_mode, suggest_commands=self.suggest_commands
        )
        holder.add_typer(self._build(), name=self.name)
        real = typer.main.get_group(holder).commands[str(self.name)]
        assert isinstance(real, TyperGroup)
        return real

    @property
    def commands(self) -> MutableMapping[str, Any]:
        return self._real.commands

    @commands.setter
    def commands(self, value: object) -> None:
        pass

    @property
    def help(self) -> str | None:
        return self._real.help

    @help.setter
    def help(self, value: object) -> None:
        pass

    @property
    def callback(self) -> Callable[..., Any] | None:
        return self._real.callback

    @callback.setter
    def callback(self, value: object) -> None:
        pass

    @property
    def context_settings(self) -> MutableMapping[str, Any]:
        return self._real.context_settings

    @context_settings.setter
    def context_settings(self, value: object) -> None:
        pass

    @property
    def no_args_is_help(self) -> bool:
        return self._real.no_args_is_help

    @no_args_is_help.setter
    def no_args_is_help(self, value: object) -> None:
        pass

    @property
    def invoke_without_command(self) -> bool:
        return self._real.invoke_without_command

    @invoke_without_command.setter
    def invoke_without_command(self, value: object) -> None:
        pass

    def get_short_help_str(self, limit: int = 45) -> str:
        # cut the one line as an eager group cuts the first paragraph of its help
        return TyperCommand(str(self.name), help=self.short_help).get_short_help_str(limit)

    def make_context(
        self, info_name: str | None, args: list[str], parent: Any = None, **extra: Any
    ) -> Any:
        return self._real.make_context(info_name, args, parent=parent, **extra)


# --- wave 2 lane markers (plan rule R-1) -------------------------------------------------------
# Four lanes each add one registration block here. Every lane has its own section, so that no two
# merges edit the same lines. A lane edits ONLY its own section, ONLY in its docs-queue step, in
# the one commit that also carries its README row. Imports in a section stay lazy (IC-13):
# `import yakiire.cli` must load no heavy module (tests/test_cli_registration.py pins it). Where
# two merges touch the same section, the integration lane resolves by union.
#
# [wave 2 market (S02)] begin


class _DeferredMarket(_DeferredGroup):
    """The `market` group, built from `yakiire.marketcli.app` when it is first needed."""

    def _build(self) -> typer.Typer:
        from yakiire.marketcli.app import market_app

        return market_app


# The one line the group shows in the root `--help`. A copy of `marketcli.app.MARKET_HELP`, because
# reading that one would import the package; a test keeps the copy equal to the original.
_MARKET_SUMMARY: Final = (
    "Manage a skills marketplace repository: scaffold, check, graduate and release plugins."
)

app.add_typer(typer.Typer(cls=_DeferredMarket, short_help=_MARKET_SUMMARY), name="market")

# [wave 2 market (S02)] end
#
# [wave 2 install (S03)] begin
# The installer commands are mounted over the composition root, `yakiire.wiring`. The process is
# read (`wiring.ambient.read_ambient`) when a command is first looked into, never when this module
# is imported. What a command holds open is entered on one `ExitStack`, closed with its context.
# A command line that asks for `--help` or `-h` is answered over members that read nothing, so the
# help text never depends on the home folder, the working folder or the environment. Where such a
# flag is taken as the value of an option instead, the members refuse the command.


def _asks_for_help(args: list[str]) -> bool:
    """Whether yakiire is asked for help: what follows `--` belongs to the agent."""
    own = args[: args.index("--")] if "--" in args else args
    return "--help" in own or "-h" in own


def _only_for_help(*args: Any, **kwargs: Any) -> Any:
    raise typer.BadParameter("--help and -h cannot be the value of an option")


def _start_sync_in_safe_home(request: "SyncSpawnRequest") -> int | None:
    """Start the background sync of `request` where the yakiire home of its log,
    `<home>/state/sync.log`, is safe."""
    from yakiire.install.auto_sync import proc_spawn
    from yakiire.supplychain.homecheck import require_safe_home

    if request.log_path is not None:  # proc_spawn refuses a request without a log
        require_safe_home(request.log_path.parent.parent)
    return proc_spawn(request)


def _wired_installer_apps(resources: ExitStack, *, help_only: bool) -> "InstallApps":
    if help_only:
        from dataclasses import replace

        from yakiire.install.cli import build_install_apps
        from yakiire.install.cli_deps import default_deps

        return build_install_apps(
            replace(
                default_deps(),
                environ=_only_for_help,
                roots_for=_only_for_help,
                config_for=_only_for_help,
                engine_for=_only_for_help,
                runner_for=_only_for_help,
            )
        )
    from yakiire.wiring.ambient import read_ambient
    from yakiire.wiring.apps import wired_apps

    return wired_apps(read_ambient(), resources=resources, start_sync=_start_sync_in_safe_home)


def _wired_sync_app(resources: ExitStack) -> typer.Typer:
    """The `sync` group over the wired members; the database of a run is closed with
    `resources`."""
    from yakiire.core import proc
    from yakiire.install.cli_sync import build_sync_app
    from yakiire.wiring.ambient import read_ambient
    from yakiire.wiring.sync import _sync_environ, sync_deps_factory

    ambient = read_ambient()
    factory = sync_deps_factory(ambient)

    def build(options: "SyncOptions") -> "SyncDeps":
        deps = factory(options)
        resources.callback(deps.store._conn.close)
        return deps

    return build_sync_app(build, proc.spawn_detached, env=_sync_environ(ambient))


class _DeferredInstaller(_DeferredGroup):
    """One of `plugin`, `skill`, `agent`, `config` and `persona`, built when it is first needed."""

    _help_only = False

    @functools.cached_property
    def _resources(self) -> ExitStack:
        return ExitStack()

    def _build(self) -> typer.Typer:
        apps = _wired_installer_apps(self._resources, help_only=self._help_only)
        group: typer.Typer = getattr(apps, str(self.name))
        return group

    def make_context(
        self, info_name: str | None, args: list[str], parent: Any = None, **extra: Any
    ) -> Any:
        self._help_only = _asks_for_help(args)
        context = super().make_context(info_name, args, parent=parent, **extra)
        context.call_on_close(self._resources.close)
        return context


class _DeferredSync(_DeferredGroup):
    """The `sync` group, built over `yakiire.wiring.sync` when it is first needed."""

    _help_only = False

    @functools.cached_property
    def _resources(self) -> ExitStack:
        return ExitStack()

    def _build(self) -> typer.Typer:
        if self._help_only:
            from yakiire.install.cli_sync import build_sync_app

            return build_sync_app(_only_for_help, _only_for_help)
        return _wired_sync_app(self._resources)

    def make_context(
        self, info_name: str | None, args: list[str], parent: Any = None, **extra: Any
    ) -> Any:
        self._help_only = _asks_for_help(args)
        context = super().make_context(info_name, args, parent=parent, **extra)
        context.call_on_close(self._resources.close)
        return context

    @property
    def params(self) -> list[Any]:
        # `sync` has options of its own, unlike the other groups: show those of the real one
        return self._real.params

    @params.setter
    def params(self, value: object) -> None:
        pass


class _DeferredMcp(_DeferredGroup):
    """The `mcp` group of `yakiire.install.mcp.cli_mcp` over the wired members."""

    def _build(self) -> typer.Typer:
        from dataclasses import replace

        from yakiire.install.mcp.cli_mcp import build_mcp_app, default_deps
        from yakiire.wiring.ambient import read_ambient
        from yakiire.wiring.mcp import mcp_members

        # the process is read when a command asks for a member, so `--help` reads nothing of it
        members = functools.cache(lambda: mcp_members(read_ambient()))
        return build_mcp_app(
            replace(
                default_deps(),
                load_settings=lambda: members()["load_settings"](),
                env=lambda: members()["env"](),
                roots=lambda: members()["roots"](),
                runner=lambda: members()["runner"](),
                command_env=lambda: members()["command_env"](),
            )
        )


# The one line each shows in the root `--help`: copies of the help of the commands, because reading
# those would import the installer; a test keeps the copies equal to the originals.
_INSTALL_SUMMARY: Final = (
    "Install the given references, or bring every detected agent in line with the "
    "configuration when none is given."
)
_GROUP_SUMMARIES: Final = (
    ("plugin", "Add, remove, list and inspect plugins."),
    ("skill", "Add, remove, list and inspect skills."),
    (
        "agent",
        "List the known agents, detect the installed ones, or bring one up to date.",
    ),
    ("config", "Show, check and locate the effective configuration."),
    ("persona", "List, show, set and unset the persona."),
)
_SYNC_SUMMARY: Final = "Refresh the marketplaces: fetch the release, read the feed, apply updates."
_MCP_SUMMARY: Final = (
    "Call, list and search the tools of the MCP gateway, or register it with an agent."
)


class _DeferredInstall(TyperCommand):
    """The `install` command, built over `yakiire.wiring` when it is run or looked into."""

    _help_only = False

    @functools.cached_property
    def _resources(self) -> ExitStack:
        return ExitStack()

    @functools.cached_property
    def _real(self) -> TyperCommand:
        apps = _wired_installer_apps(self._resources, help_only=self._help_only)
        real = typer.main.get_command(apps.install)
        assert isinstance(real, TyperCommand)
        return real

    @property
    def params(self) -> list[Any]:
        return self._real.params

    @params.setter
    def params(self, value: object) -> None:
        pass

    def make_context(
        self, info_name: str | None, args: list[str], parent: Any = None, **extra: Any
    ) -> Any:
        self._help_only = _asks_for_help(args)
        context = self._real.make_context(info_name, args, parent=parent, **extra)
        context.call_on_close(self._resources.close)
        return context


def _install_placeholder() -> None:
    """Never called: `_DeferredInstall` answers with the real command."""


def register_install_commands(root: typer.Typer) -> None:
    """Add `install`, the five installer groups, `sync` and `mcp` to `root`, importing nothing."""
    root.command("install", cls=_DeferredInstall, help=_INSTALL_SUMMARY)(_install_placeholder)
    for name, summary in _GROUP_SUMMARIES:
        root.add_typer(typer.Typer(cls=_DeferredInstaller, short_help=summary), name=name)
    root.add_typer(typer.Typer(cls=_DeferredSync, short_help=_SYNC_SUMMARY), name="sync")
    root.add_typer(typer.Typer(cls=_DeferredMcp, short_help=_MCP_SUMMARY), name="mcp")


register_install_commands(app)

# [wave 2 install (S03)] end
#
# [wave 2 telemetry and dash (S05)] begin


class _DeferredDash(_DeferredGroup):
    """The `dash` group (`build` and `serve`), built when it is first needed."""

    def _build(self) -> typer.Typer:
        if not _can_load_the_pipeline():
            return typer.Typer(help=f"{_DASH_SUMMARY} It needs Linux or macOS.")
        from yakiire.telemetry.cli_dash_serve import build_dash_app

        return build_dash_app()


# The one line the group shows in the root `--help`. A copy of the help of `dash.cli.dash_app`,
# because reading that one would import the package; a test keeps the copy equal to the original.
_DASH_SUMMARY: Final = "A local dashboard over the telemetry pipeline."

app.add_typer(typer.Typer(cls=_DeferredDash, short_help=_DASH_SUMMARY), name="dash")

# [wave 2 telemetry and dash (S05)] end
#
# [wave 2 lock and scan baseline (S12)] begin


class _DeferredLock(_DeferredGroup):
    """The `lock` group, built from `yakiire.supplychain.cli_lock` when it is first needed."""

    def _build(self) -> typer.Typer:
        from yakiire.supplychain.cli_lock import build_lock_app

        return build_lock_app()


class _DeferredBaseline(_DeferredGroup):
    """The `scan baseline` group, built from `yakiire.supplychain.cli_baseline` when needed."""

    def _build(self) -> typer.Typer:
        from yakiire.supplychain.cli_baseline import build_baseline_app

        return build_baseline_app()


# The one line each group shows in its parent's `--help`. A copy of `lock_help.GROUP_HELP` and
# `lock_help.BASELINE_GROUP_HELP`, because reading those would import the package; a test keeps
# the copies equal to the originals.
_LOCK_SUMMARY: Final = (
    "Keep skills.lock, the record of the skills you reviewed and approved, and check what is "
    "installed against it. Each approval and each change is also written to an append-only "
    "ledger in the yakiire home. A lock entry records a review; it does not show that a "
    "skill is harmless, because the scan behind it is static: it reads files, runs nothing "
    "and calls no model."
)
_BASELINE_SUMMARY: Final = (
    "Approve a scan baseline: a file of findings you chose to live with. The file approves "
    "nothing by itself. scan --baseline honours it only when the ledger of the yakiire home "
    "holds a verified baseline event that names the hash of the file, the tier and the "
    "ruleset, and only the tiers domain and external honour a baseline at all."
)

app.add_typer(typer.Typer(cls=_DeferredLock, short_help=_LOCK_SUMMARY), name="lock")
scan_app.add_typer(
    typer.Typer(cls=_DeferredBaseline, short_help=_BASELINE_SUMMARY), name="baseline"
)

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
