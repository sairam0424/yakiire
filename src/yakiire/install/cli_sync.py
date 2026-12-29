"""`sync`: refresh the marketplaces of the install store (S03 5.8, W10-U10). Unregistered.

`sync_app` is a Typer group of its own. Its callback syncs every marketplace row of the store, one
`run_sync` each; `sync status` prints the last run of each and only reads. Nothing registers the
group in `yakiire.cli` (plan step 21 does that), and nothing here is imported by it.

The CLI is the one place that builds the engine's parts from the real world (`real_deps_factory`:
the database, the clock, `ProcGit` with the pinned git environment) and the one place that reads
the environment: the home folder and the local-marketplace switch come from `proc.pick_env` over an
injected mapping, so a test never touches the real process state. `build_sync_app` takes the factory
and the spawner, so a test injects a fake remote, a fixed clock and a recording spawner.

Exit status: ok and skipped 0; failed with an E_ code that code's status in `exitmap` (a bad
URL or ref is 2); failed without a code 1; partial (the updater reported failures) 4; usage 2. With
several marketplaces the highest status wins (PROPOSAL, the spec has one marketplace per run).

`--background` first checks the home folder (`ensure_safe_home`): a missing one is made private
when its parent folder exists, and one that is not safe is a usage error (2) with nothing created
in it. It then makes the log private, starts `python -I -m yakiire sync --trigger T -q` detached,
prints the pid and returns; it never builds the engine and never waits for the child. That
command line has no room for `--no-apply` or `--force`, so they are refused together with
`--background` (usage error, 2) instead of being lost; the home folder travels to the child as
`YAKIIRE_HOME`, so the child syncs the folder whose log was prepared.
An option written before the subcommand (`sync --json status`) is a usage error too: the
subcommand reads only its own options, so the group's copy would be silently dropped.

Import-light: heavy modules (the engine, the store, sqlite3, the catalog) load inside the command
that needs them. PROPOSALS (also in the notes of the unit): the real factory leaves the updater
unset, because the apply context, host detection and layer configuration it needs are built by the
step-21 wiring; `real_deps_factory` is the seam where that wiring plugs in.
"""

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Final, cast

import typer

from yakiire.cli_common import JsonOption
from yakiire.core import proc
from yakiire.core.config import db_path, home_dir
from yakiire.install.errors import InstallError
from yakiire.install.exitmap import EXIT_FAILURE, EXIT_PARTIAL, exit_status

if TYPE_CHECKING:
    from yakiire.install.sync.engine import SyncDeps, SyncOutcome, SyncTrigger

__all__ = [
    "ALLOW_LOCAL_SWITCH",
    "SyncOptions",
    "build_sync_app",
    "exit_status_of",
    "real_deps_factory",
    "render_json",
    "sync_app",
]

ALLOW_LOCAL_SWITCH: Final = "YAKIIRE_ALLOW_LOCAL_MARKETPLACE"
HOME_VARIABLE: Final = "YAKIIRE_HOME"
TRIGGERS: Final = ("manual", "opportunistic", "schedule")
SWITCH_ON_VALUES: Final = ("1", "true", "yes")
BACKGROUND_LOG: Final = "sync"
BACKGROUND_JAIL_NAME: Final = "background"
SHORT_SHA: Final = 12
EXIT_OK: Final = 0
TRANSPORT_NOT_ALLOWED_NOTE: Final = "git:transport_not_allowed"
BACKGROUND_REFUSAL: Final = (
    "--background cannot carry --no-apply or --force: "
    "the detached command line has no room for them"
)
DEFAULT_SOURCE_NAME: Final = "DEFAULT"
LOCAL_UNSUPPORTED_LINE: Final = (
    "local marketplaces cannot be fetched on this build: git is limited to https and ssh here"
)
STATUS_SQL: Final = (
    "SELECT m.name, m.current_sha, m.last_ok_at, r.trigger, r.status, r.started_at, r.finished_at,"
    " r.from_sha, r.to_sha, r.items_updated, r.error_code"
    " FROM ins_marketplace AS m"
    " LEFT JOIN ins_sync_run AS r ON r.id = ("
    "SELECT id FROM ins_sync_run WHERE marketplace_id = m.id ORDER BY started_at DESC, id DESC"
    " LIMIT 1) ORDER BY m.name"
)
STATUS_FIELDS: Final = (
    "marketplace",
    "current_sha",
    "last_ok_at",
    "trigger",
    "status",
    "started_at",
    "finished_at",
    "from_sha",
    "to_sha",
    "items_updated",
    "error_code",
)

HomeOption = Annotated[
    Path | None,
    typer.Option(
        "--home",
        metavar="PATH",
        help="The state folder, an absolute path (default: $YAKIIRE_HOME, else the user default).",
    ),
]
QuietOption = Annotated[
    bool, typer.Option("--quiet", "-q", help="Print only failures; the exit status says the rest.")
]
TriggerOption = Annotated[
    str,
    typer.Option(
        "--trigger", metavar="WORD", help="Why this run happens: manual, opportunistic or schedule."
    ),
]
NoApplyOption = Annotated[
    bool, typer.Option("--no-apply", help="Sync the releases and the feed, apply no update.")
]
ForceOption = Annotated[
    bool, typer.Option("--force", help="Run even when the last sync is still fresh.")
]
BackgroundOption = Annotated[
    bool,
    typer.Option("--background", help="Start the sync detached, print its pid and return."),
]


@dataclass(frozen=True, slots=True)
class SyncOptions:
    """What the command line said; the factory builds the engine's parts from it."""

    home: Path
    json: bool
    quiet: bool
    trigger: str
    no_apply: bool
    force: bool
    background: bool


def exit_status_of(outcome: "SyncOutcome") -> int:
    """The exit status of one sync outcome (see the module text)."""
    if outcome.status == "failed":
        if outcome.error_code is None:
            return EXIT_FAILURE
        try:
            return exit_status(outcome.error_code)
        except ValueError:
            return EXIT_FAILURE
    return EXIT_PARTIAL if outcome.partial else EXIT_OK


def render_json(
    results: Sequence[tuple[str, "SyncOutcome"]],
    refused: Sequence[tuple[str, int, str]] = (),
) -> str:
    """The outcomes as one JSON document; free text is scrubbed again, no raw user_ref in it.

    `refused` lists the marketplaces the engine turned away by raising (a bad name or ref), as
    (name, exit status, E_ code); without it a JSON consumer would see no entry for them."""
    from yakiire.install.sync.urls import scrub_detail

    runs = [_json_of(name, outcome, scrub_detail) for name, outcome in results]
    turned_away = [
        {"marketplace": name, "error_code": code, "exit_status": status}
        for name, status, code in refused
    ]
    return json.dumps({"syncs": runs, "refused": turned_away}, sort_keys=True)


def _json_of(name: str, outcome: "SyncOutcome", scrub: Callable[[str], str]) -> dict[str, object]:
    detail = None if outcome.error_detail is None else scrub(outcome.error_detail)
    return {
        "marketplace": name,
        "run_id": outcome.run_id,
        "status": outcome.status,
        "from_sha": outcome.from_sha,
        "to_sha": outcome.to_sha,
        "items_updated": outcome.items_updated,
        "arms": [arm.as_mapping() for arm in outcome.arms],
        "notes": list(outcome.notes),
        "hints": [
            {"agent": hint.agent, "kind": hint.kind, "message": hint.message}
            for hint in outcome.hints
        ],
        "error_code": outcome.error_code,
        "error_detail": detail,
        "partial": outcome.partial,
        "exit_status": exit_status_of(outcome),
    }


def _short(sha: str | None) -> str:
    return "none" if sha is None else sha[:SHORT_SHA]


def _human_lines(name: str, outcome: "SyncOutcome") -> list[str]:
    if outcome.status == "failed":
        code = outcome.error_code or "no code"
        return [f"{name}: failed ({code}): {outcome.error_detail or 'see the notes'}"]
    head = f"{name}: {outcome.status}"
    if outcome.status == "ok":
        head += (
            f", {_short(outcome.from_sha)} -> {_short(outcome.to_sha)},"
            f" {outcome.items_updated} updated"
        )
    lines = [head + (", partial" if outcome.partial else "")]
    lines.extend(f"  note: {note}" for note in outcome.notes)
    lines.extend(f"  reload {hint.agent}: {hint.message}" for hint in outcome.hints)
    return lines


def _is_local_refusal(outcome: "SyncOutcome") -> bool:
    return TRANSPORT_NOT_ALLOWED_NOTE in outcome.notes


# --- the environment: the home folder and the local-marketplace switch --------------------------


def _resolve_home(home: Path | None, env: Mapping[str, str] | None) -> Path:
    """`--home`, else `$YAKIIRE_HOME` from `env`, else the user default; always an absolute path.

    A variable that is set is used as it is (a relative one is a usage error: it would depend on
    the working folder); only the default asks `core.config` for the real home folder."""
    if home is not None:
        if not home.is_absolute():
            raise typer.BadParameter("--home must be an absolute path")
        return home
    picked = proc.pick_env((HOME_VARIABLE,), source=env)
    value = next(iter(picked.values()), "")
    if not value:
        return home_dir(picked)
    path = Path(value)
    if not path.is_absolute():
        raise typer.BadParameter(f"{HOME_VARIABLE} must be an absolute path")
    return path


def _allow_local(env: Mapping[str, str] | None) -> bool:
    """The switch, read once from `env` (the real environment when None)."""
    picked = proc.pick_env((ALLOW_LOCAL_SWITCH,), source=env)
    return any(value.strip().lower() in SWITCH_ON_VALUES for value in picked.values())


def _check_trigger(trigger: str) -> str:
    if trigger not in TRIGGERS:
        raise typer.BadParameter(f"--trigger is one of {', '.join(TRIGGERS)}")
    return trigger


# --- the real world ---------------------------------------------------------------------------


def real_deps_factory(
    env: Mapping[str, str] | None = None,
) -> Callable[[SyncOptions], "SyncDeps"]:
    """The factory of the real command: database, clock and git built from `options.home`."""

    def build(options: SyncOptions) -> "SyncDeps":
        return _real_deps(options.home, env)

    return build


def _real_deps(home: Path, env: Mapping[str, str] | None) -> "SyncDeps":
    from yakiire.core.clock import SystemClock
    from yakiire.core.db import open_db
    from yakiire.core.ids import UlidGenerator
    from yakiire.install.events import EventWriter
    from yakiire.install.gate import ScanGate
    from yakiire.install.state_file import StateFiles
    from yakiire.install.store import InstallRecorder, InstallStore
    from yakiire.install.sync.engine import SyncDeps
    from yakiire.install.sync.gitrun import ProcGit, sync_git_env
    from yakiire.install.sync.release import SyncLayout

    layout = SyncLayout(home)
    clock = SystemClock()
    ulids = UlidGenerator(clock)
    conn = open_db(db_path(home))
    store = InstallStore(conn, clock, ulids)
    events = EventWriter(conn, clock, ulids)
    recorder = InstallRecorder(store, events, StateFiles(home))
    return SyncDeps(
        transport=ProcGit(sync_git_env(cwd=layout.root, source=env)),
        layout=layout,
        store=store,
        events=events,
        refresh_state=recorder.refresh_state,
        gate=ScanGate(),
        clock=clock,
    )


# --- the commands -----------------------------------------------------------------------------


def _foreground(
    options: SyncOptions,
    deps_factory: Callable[[SyncOptions], "SyncDeps"],
    env: Mapping[str, str] | None,
) -> int:
    from yakiire.install.sync.engine import SyncRequest, run_sync

    allow_local = _allow_local(env)
    deps = deps_factory(options)
    results: list[tuple[str, SyncOutcome]] = []
    refused: list[tuple[str, int, str]] = []
    for record in deps.store.marketplaces():
        request = SyncRequest(
            name=record.name,
            url=record.url,
            ref=record.ref,
            trigger=cast("SyncTrigger", options.trigger),
            no_apply=options.no_apply,
            force=options.force,
            allow_local=allow_local,
        )
        try:
            results.append((record.name, run_sync(request, deps)))
        except InstallError as error:
            refused.append((record.name, exit_status(error.code), error.code))
    _print_results(options, results, refused)
    return max(
        [exit_status_of(outcome) for _, outcome in results] + [s for _, s, _ in refused] + [0]
    )


def _print_results(
    options: SyncOptions,
    results: Sequence[tuple[str, "SyncOutcome"]],
    refused: Sequence[tuple[str, int, str]],
) -> None:
    if options.json:
        typer.echo(render_json(results, refused))
    elif not options.quiet and not results and not refused:
        typer.echo("no marketplaces recorded")
    for name, outcome in results:
        failed = outcome.status == "failed"
        if not options.json and (failed or not options.quiet):
            for line in _human_lines(name, outcome):
                typer.echo(line, err=failed and line.startswith(f"{name}: failed"))
        if _is_local_refusal(outcome):
            typer.echo(LOCAL_UNSUPPORTED_LINE, err=True)
    for name, _, code in refused:
        typer.echo(f"{name}: refused ({code})", err=True)


def _background(
    options: SyncOptions, spawner: Callable[..., int], env: Mapping[str, str] | None
) -> int:
    from yakiire.install.sync import spawn
    from yakiire.install.sync.release import SyncLayout, sync_jail
    from yakiire.supplychain.homecheck import HomeUnsafe, ensure_safe_home

    try:
        ensure_safe_home(options.home)
    except HomeUnsafe as error:
        raise typer.BadParameter(str(error)) from error
    layout = SyncLayout(options.home)
    try:
        jail = sync_jail(layout, BACKGROUND_JAIL_NAME)
        pid = spawn.spawn_background(
            spawn.background_sync_argv(options.trigger),
            jail=jail,
            log_name=BACKGROUND_LOG,
            env={**spawn.background_env(env), HOME_VARIABLE: str(options.home)},
            cwd=layout.root,
            spawner=spawner,
        )
    except (proc.LogUnavailable, proc.ProcRefused, InstallError, OSError) as error:
        typer.echo(f"error: the background sync did not start: {error}", err=True)
        return EXIT_FAILURE
    typer.echo(json.dumps({"pid": pid}) if options.json else f"started background sync, pid {pid}")
    return EXIT_OK


def _read_status(home: Path) -> list[dict[str, Any]]:
    """The last run of each marketplace, from a read-only handle; no database means no rows.

    The database is in WAL mode (`core/store_schema.sql` sets it), so a plain `mode=ro` open
    would create `-shm` and `-wal` files beside it; the snapshot test pins that. With no `-wal`
    file beside it the database is read as `immutable`: SQLite then takes no lock and makes no
    file, so the folder stays byte for byte as it was. While a `-wal` file exists (a run is
    writing) the normal read-only open is used, which reads the log as well."""
    import sqlite3

    path = db_path(home)
    if not path.is_file():
        return []
    mode = "mode=ro" if path.with_name(f"{path.name}-wal").exists() else "mode=ro&immutable=1"
    conn = sqlite3.connect(f"{path.as_uri()}?{mode}", uri=True)
    try:
        return [dict(zip(STATUS_FIELDS, row, strict=True)) for row in conn.execute(STATUS_SQL)]
    finally:
        conn.close()


def _was_given(ctx: typer.Context, name: str) -> bool:
    source = ctx.get_parameter_source(name)
    return source is not None and source.name != DEFAULT_SOURCE_NAME


def _refuse_options_before_subcommand(ctx: typer.Context) -> None:
    """The group callback sees an option written before the subcommand, but the subcommand does
    not: refuse it (usage error) instead of running `status` on another home or format."""
    given = [
        param.opts[0]
        for param in ctx.command.params
        if param.name is not None and param.opts and _was_given(ctx, param.name)
    ]
    if given:
        raise typer.BadParameter(
            f"{', '.join(given)} written before the subcommand would be ignored: "
            "write the option after it, as in `sync status --json`"
        )


def _status(options: SyncOptions) -> int:
    import sqlite3

    try:
        rows = _read_status(options.home)
    except sqlite3.Error as error:
        typer.echo(f"error: the sync history cannot be read: {error}", err=True)
        return EXIT_FAILURE
    if options.json:
        typer.echo(json.dumps({"marketplaces": rows}, sort_keys=True))
    elif not options.quiet:
        typer.echo("\n".join(_status_line(row) for row in rows) or "no marketplaces recorded")
    return EXIT_OK


def _status_line(row: Mapping[str, Any]) -> str:
    if row["status"] is None:
        return f"{row['marketplace']}: never synced"
    code = f" ({row['error_code']})" if row["error_code"] else ""
    return (
        f"{row['marketplace']}: {row['status']}{code} at {row['started_at']}, "
        f"{_short(row['from_sha'])} -> {_short(row['to_sha'])}, {row['items_updated']} updated"
    )


def build_sync_app(
    deps_factory: Callable[[SyncOptions], "SyncDeps"],
    spawner: Callable[..., int] = proc.spawn_detached,
    *,
    env: Mapping[str, str] | None = None,
) -> typer.Typer:
    """The `sync` group over `deps_factory` and `spawner`; `env` stands in for the process
    environment (the home folder and the local-marketplace switch), None meaning the real one."""
    app = typer.Typer(
        help="Refresh the marketplaces: fetch the release, read the feed, apply updates.",
        invoke_without_command=True,
        no_args_is_help=False,
    )

    @app.callback()
    def sync(
        ctx: typer.Context,
        home: HomeOption = None,
        as_json: JsonOption = False,
        quiet: QuietOption = False,
        trigger: TriggerOption = "manual",
        no_apply: NoApplyOption = False,
        force: ForceOption = False,
        background: BackgroundOption = False,
    ) -> None:
        """Sync every marketplace of the store, or start that detached with --background."""
        if ctx.invoked_subcommand is not None:
            _refuse_options_before_subcommand(ctx)
            return
        if background and (no_apply or force):
            raise typer.BadParameter(BACKGROUND_REFUSAL)
        options = SyncOptions(
            _resolve_home(home, env),
            as_json,
            quiet,
            _check_trigger(trigger),
            no_apply,
            force,
            background,
        )
        if background:
            raise typer.Exit(_background(options, spawner, env))
        raise typer.Exit(_foreground(options, deps_factory, env))

    @app.command("status")
    def status(
        home: HomeOption = None, as_json: JsonOption = False, quiet: QuietOption = False
    ) -> None:
        """Print the last sync of each marketplace. Reads only; nothing is created or changed."""
        options = SyncOptions(
            _resolve_home(home, env), as_json, quiet, "manual", False, False, False
        )
        raise typer.Exit(_status(options))

    return app


sync_app: Final = build_sync_app(real_deps_factory())
