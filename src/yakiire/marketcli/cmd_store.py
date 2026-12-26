"""`market status`, `sync` and `score`: the commands over the stored releases.

The database is `yakiire.db` in the state folder: `--home`, else `$YAKIIRE_HOME`, else
`~/.yakiire`. Only `sync` creates it; `status` and `score` refuse when it is missing and create
nothing. A usage error and a missing capability are refused before the database is opened and
before a process starts.

`sync` reads the release branch of a checkout (`--path`) or fetches it from a remote (`--remote`)
into a temporary repository that is removed afterwards. `score` has the signals file as its only
evidence, and a file speaks for one plugin: the newest release must hold exactly that plugin.

Exit codes: 0 done, 2 a usage error or a refusal. `status` reports the budget and judges nothing.

Nothing of `yakiire.market` is imported at module level, so loading the command group stays cheap.
"""

import os
import re
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import date, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

import typer

from yakiire.marketcli import common, inputs, ports

if TYPE_CHECKING:
    import sqlite3

    from yakiire.market.config_model import MarketConfig
    from yakiire.market.gate_models import QualityScore
    from yakiire.market.gitexec import GitExec
    from yakiire.market.gitrunner import SubprocessGit
    from yakiire.market.remote_port import GitRun, RemoteGit
    from yakiire.market.sync import SyncResult

DAY_FORMAT: Final = "%Y-%m-%d"
FIRST_RUN: Final = "run market sync first"

Root = Annotated[Path, typer.Option("--root", help="The folder of the marketplace repository.")]
Home = Annotated[
    Path | None,
    typer.Option(
        "--home",
        metavar="DIR",
        help="The state folder, an absolute path (default: $YAKIIRE_HOME, else ~/.yakiire).",
    ),
]

# a partial clone fetches what it lacks while it is read, and an include can say it is one
_PROGRAM_CONFIG: Final = re.compile(
    r"\[\s*include(?:if)?\b|\bpartialclone|\bpromisor\b", re.IGNORECASE
)
_CONFIG_MAX_BYTES: Final = 1 << 20


def _database(home: Path | None) -> Path:
    """The database file of the state folder."""
    from yakiire.core.config import db_path, home_dir

    if home is not None and not home.is_absolute():
        common.usage("--home must be an absolute path")
    return db_path(home_dir() if home is None else home)


def _stored(home: Path | None) -> Path:
    """The database of a command that reads releases: it has to be there already."""
    database = _database(home)
    if not database.is_file():
        common.usage(FIRST_RUN)
    return database


@contextmanager
def _open(database: Path) -> Iterator["sqlite3.Connection"]:
    """The database, closed on exit; a folder or a file that cannot be used is a refusal."""
    import sqlite3

    from yakiire.core.db import open_db

    try:
        with closing(open_db(database)) as conn:
            yield conn
    except (sqlite3.Error, OSError) as error:
        common.usage(f"the state folder or its database cannot be used: {error}")


@common.guard
def status(
    tier: Annotated[
        str | None, typer.Option("--tier", metavar="TIER", help="Show one tier only.")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the report as JSON.")] = False,
    root: Root = Path("."),
    home: Home = None,
) -> None:
    """Print the tier table and the always-on budget of the newest synced release."""
    from yakiire.market.index import TIER_NAMES

    if tier is not None and tier not in TIER_NAMES:
        common.usage("--tier must be " + " or ".join(TIER_NAMES))
    database = _stored(home)
    cfg = common.load(root)

    from yakiire.market.status import build_status, render_status

    with _open(database) as conn:
        report = build_status(conn, cfg, tier=tier)
    show = common.echo_json if as_json else common.echo
    show(render_status(report, as_json=as_json))


def _remote(run: "GitRun") -> "RemoteGit":
    """The remote of a sync, over git."""
    from yakiire.market.gitremote import GitRemote

    return GitRemote(run)


def _temporary_repository(folder: Path) -> tuple["SubprocessGit", "GitExec"]:
    from yakiire.market.gitexec import GitExec
    from yakiire.market.gitrunner import SubprocessGit

    return SubprocessGit(folder), GitExec(folder)


def _read_small(path: Path) -> str:
    """The text of the regular file `path`, refused when it is not one or is too large."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                common.usage("the git configuration of this repository cannot be read")
            data = stream.read(_CONFIG_MAX_BYTES + 1)
    except OSError:
        common.usage("the git configuration of this repository cannot be read")
    if len(data) > _CONFIG_MAX_BYTES:
        common.usage("the git configuration of this repository cannot be read")
    return data.decode("utf-8", errors="replace")


def _config_files(root: Path) -> tuple[Path, ...]:
    """The configuration files git reads for a checkout, a bare repository or a linked worktree."""
    git_dir = root / ".git"
    if git_dir.is_file():
        git_dir = root / _read_small(git_dir).removeprefix("gitdir:").strip()
    elif not git_dir.is_dir():
        git_dir = root
    shared = git_dir
    if (git_dir / "commondir").is_file():
        shared = git_dir / _read_small(git_dir / "commondir").strip()
    return (shared / "config", git_dir / "config.worktree")


def _refuse_config_that_runs_programs(root: Path) -> None:
    """Refuse, before git is started, a repository that can start a program while it is read.

    In a partial clone a missing object is fetched when it is read, and the fetch runs the
    programs the configuration names. An include can bring those settings in from another file.
    """
    for path in _config_files(root):
        if path.exists() and _PROGRAM_CONFIG.search(_read_small(path)):
            common.usage(
                "this repository is a partial clone or includes other configuration, which can "
                "start a program when it is read; use a full clone, or --remote"
            )


def _from_path(database: Path, root: Path, ref: str, now: str) -> tuple["SyncResult", ...]:
    from yakiire.core.ids import new_ulid
    from yakiire.market.gitexec import GitExec
    from yakiire.market.sync_source import sync_releases

    _refuse_config_that_runs_programs(root)
    git = ports.open_git(root)
    # Asked before the database is opened: a folder without the release creates none.
    git.rev_parse(ref)
    top = root.absolute()
    git_dir = top / ".git"
    # In a linked worktree `.git` is a file, which cannot be the working folder of a program.
    run = GitExec(git_dir, cwd=None if git_dir.is_dir() else top)
    with _open(database) as conn:
        return sync_releases(conn, git, run, ref=ref, now=now, new_id=new_ulid)


def _from_remote(database: Path, url: str, ref: str, now: str) -> tuple["SyncResult", ...]:
    from yakiire.core.ids import new_ulid
    from yakiire.market.remote_port import validate_fetch_refspec, validate_remote
    from yakiire.market.sync_source import sync_from_remote

    # Both are refused here, before the database is made and before a process starts.
    validate_remote(url)
    validate_fetch_refspec(f"{ref}:{ref}")
    with _open(database) as conn:
        return sync_from_remote(
            conn,
            url,
            make_repo=_temporary_repository,
            remote_factory=_remote,
            ref=ref,
            now=now,
            new_id=new_ulid,
        )


def _summary(results: tuple["SyncResult", ...]) -> str:
    lines = [
        "release already stored"
        if result.skipped
        else f"synced release {result.release_id}: {result.versions_added} new versions, "
        f"{result.transitions} tier changes"
        for result in results
    ]
    return "\n".join(lines) or "nothing to sync"


@common.guard
def sync(
    path: Annotated[
        Path | None,
        typer.Option("--path", metavar="DIR", help="A checkout that holds the release branch."),
    ] = None,
    remote: Annotated[
        str | None,
        typer.Option("--remote", metavar="URL", help="A remote to fetch the release branch from."),
    ] = None,
    ref: Annotated[
        str | None,
        typer.Option("--ref", metavar="REF", help="The release ref (default: refs/heads/release)."),
    ] = None,
    home: Home = None,
) -> None:
    """Store the releases of a marketplace that are not in the database yet."""
    from yakiire.market.index import TIMESTAMP_FORMAT
    from yakiire.market.remote_port import RELEASE_REF

    release_ref = RELEASE_REF if ref is None else ref
    now = ports.build_ports(None).clock().strftime(TIMESTAMP_FORMAT)
    if path is not None and remote is None:
        results = _from_path(_database(home), path, release_ref, now)
    elif remote is not None and path is None:
        results = _from_remote(_database(home), remote, release_ref, now)
    else:
        common.usage("give --path or --remote, exactly one of the two")
    common.echo(_summary(results))


def _day(text: str | None) -> date | None:
    if text is None:
        return None
    try:
        return datetime.strptime(text, DAY_FORMAT).date()
    except ValueError:
        common.usage("--week must be a date like 2026-12-21")


def _require_only(conn: "sqlite3.Connection", cfg: "MarketConfig", covered: str) -> None:
    """Refuse, before anything is stored, a release that is not the one plugin `covered`."""
    from yakiire.market.store_timeline import current_plugins

    held = tuple(current.plugin for current in current_plugins(conn, cfg.marketplace.name))
    if not held:
        common.usage(FIRST_RUN)
    if held != (covered,):
        raise common.Unavailable(
            "scoring a release that holds other plugins than the one of the signals file"
        )


def _score_lines(plugin: str, week: date, score: "QualityScore") -> str:
    def shown(value: float | None) -> str:
        return "unknown" if value is None else f"{value:.4f}"

    mark = " (provisional)" if score.provisional else ""
    head = f"{plugin}  week {week.isoformat()}  composite {shown(score.composite)}{mark}"
    parts = [f"  {name}  {shown(value)}" for name, value in score.components.items()]
    return "\n".join([head, *parts])


@common.guard
def score(
    week: Annotated[
        str | None,
        typer.Option(
            "--week", metavar="YYYY-MM-DD", help="A day of the week to score (default: today)."
        ),
    ] = None,
    plugin: Annotated[
        str | None,
        typer.Option("--plugin", metavar="P", help="Score one plugin; not in this build."),
    ] = None,
    signals_file: Annotated[
        Path | None,
        typer.Option("--signals-file", metavar="FILE", help="The evidence, as a JSON file."),
    ] = None,
    root: Root = Path("."),
    home: Home = None,
) -> None:
    """Compute and store the weekly quality of a release of one plugin, from its signals file."""
    day = _day(week)
    if plugin is not None:
        raise common.Unavailable("scoring one plugin")
    if signals_file is None:
        raise common.Unavailable("live signals")
    database = _stored(home)

    from yakiire.core.ids import new_ulid
    from yakiire.market.score_run import score_week
    from yakiire.market.store import monday_of

    cfg = common.load(root)
    evidence = inputs.read_signals(signals_file)
    moment = ports.build_ports(None).clock()
    monday = monday_of(day or moment.date())
    with _open(database) as conn:
        _require_only(conn, cfg, evidence.plugin)
        # `score_week` never commits: the transaction is this command's.
        with conn:
            (scored,) = score_week(
                conn,
                cfg,
                inputs.FileSignalSource(evidence),
                week_start=monday,
                now=moment,
                new_id=new_ulid,
            )
    common.echo(_score_lines(evidence.plugin, monday, scored))


def register(app: typer.Typer) -> None:
    """Add `status`, `sync` and `score` to the `market` group."""
    app.command("status")(status)
    app.command("sync")(sync)
    app.command("score")(score)
