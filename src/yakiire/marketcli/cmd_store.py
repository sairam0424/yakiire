"""`market status`, `sync` and `score`: the commands over the stored releases.

The database is `yakiire.db` in the state folder: `--home`, else `$YAKIIRE_HOME`, else
`~/.yakiire`. Only `sync` creates it; `status` and `score` refuse when it is missing and create
nothing. A usage error and a missing capability are refused before the database is opened and
before a process starts, except what `score` can only learn from the database: that it holds no
release, or other plugins than the one of the signals file.

`sync` reads the release branch of a checkout (`--path`) or fetches it from a remote (`--remote`)
into a temporary repository that is removed afterwards. `score` has the signals file as its only
evidence, and a file speaks for one plugin: the newest release must hold exactly that plugin.

Exit codes: 0 done, 2 a usage error or a refusal. `status` reports the budget and judges nothing.

Nothing of `yakiire.market` is imported at module level, so loading the command group stays cheap.
"""

import os
import re
import stat
import tempfile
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

_OBJECT_ID: Final = re.compile(r"[0-9a-f]{40}")
# a commit id as a person may type one, whole or abbreviated: git reads either case
_TYPED_ID: Final = re.compile(r"[0-9a-fA-F]{4,40}")
# git's syntax of a root ref: such a name, like the namespaces below, belongs to one worktree
_ROOT_REF: Final = re.compile(r"[A-Z_-]+")
_PER_WORKTREE: Final = ("refs/worktree/", "refs/bisect/", "refs/rewritten/")
# git keeps these two as files in a reftable repository too
_FILE_REFS: Final = ("FETCH_HEAD", "MERGE_HEAD")
# what `HEAD` holds in a reftable repository; a `reftable` folder beside another `HEAD` is unused
_REFTABLE_HEAD: Final = "ref: refs/heads/.invalid"
# git compacts a reftable as it grows, so a repository holds few tables
_TABLES_MAX: Final = 64
_TABLES_MAX_BYTES: Final = 1 << 26
_SYMREF: Final = "ref:"
# git follows a chain of at most four symbolic refs
_SYMREF_HOPS: Final = 4
# packed-refs of a large repository is a few mebibytes
_REF_FILE_MAX_BYTES: Final = 1 << 24
_UNREADABLE: Final = "the refs or objects of this repository cannot be read"


def _database(home: Path | None) -> Path:
    """The database file of the state folder."""
    from yakiire.core.config import db_path, home_dir

    if home is not None and not home.is_absolute():
        common.usage("--home must be an absolute path")
    try:
        return db_path(home_dir() if home is None else home)
    except RuntimeError as error:  # `~name` of a user that does not exist
        common.usage(f"the state folder cannot be found: {error}")


def _stored(home: Path | None) -> Path:
    """The database of a command that reads releases: it has to be there already."""
    database = _database(home)
    try:
        found = database.is_file()
    except OSError:
        common.usage("the state folder or its database cannot be used")
    if not found:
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


def _read_bytes(path: Path) -> bytes | None:
    """The bytes of the file `path`, None when no file is there (git passes over a folder too).

    A link is followed, as git does. Anything else that cannot be read safely is a refusal: a
    pipe, a file over the cap, a path that cannot be searched or that holds a NUL byte.
    """
    from yakiire.market.safe_io import read_regular_file

    try:
        if stat.S_ISDIR(os.stat(path).st_mode):
            return None
        return read_regular_file(os.path.realpath(path), max_bytes=_REF_FILE_MAX_BYTES)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except (OSError, ValueError):
        # `UnsafeFile` is a `ValueError`
        common.usage(_UNREADABLE)


def _read_file(path: Path) -> str | None:
    data = _read_bytes(path)
    return None if data is None else data.decode("utf-8", errors="replace")


def _git_folders(root: Path) -> tuple[Path, Path]:
    """The git folder of `root` and the folder it shares with other worktrees.

    Only files are read here and no git runs there, so a wrong answer can only make the sync fail.
    """
    git_dir = root / ".git"
    pointer = _read_file(git_dir) if os.path.isfile(git_dir) else None
    if pointer is not None:
        git_dir = root / pointer.removeprefix("gitdir: ").rstrip("\r\n")
    elif not os.path.isdir(git_dir):
        git_dir = root
    shared = _read_file(git_dir / "commondir")
    return git_dir, git_dir if shared is None else git_dir / shared.rstrip("\r\n")


def _per_worktree(name: str) -> bool:
    """Whether the ref `name` belongs to one worktree and is not shared."""
    return _ROOT_REF.fullmatch(name) is not None or name.startswith(_PER_WORKTREE)


def _ref_value(folders: tuple[Path, Path], name: str) -> str | None:
    """What the ref `name` holds: its loose file, else its line of `packed-refs`."""
    path = folders[0 if _per_worktree(name) else 1] / name
    # a link whose text names a ref is how old repositories wrote a symbolic ref
    if os.path.islink(path) and (link := os.readlink(path)).startswith("refs/"):
        return f"{_SYMREF} {link}"
    text = _read_file(path)
    if text is not None:
        value = text.strip()
        # the first word is the id: `FETCH_HEAD` says more after it
        return value if value.startswith(_SYMREF) else next(iter(value.split()), "")
    if _ROOT_REF.fullmatch(name):  # never packed
        return None
    for line in (_read_file(folders[1] / "packed-refs") or "").splitlines():
        oid, _, found = line.partition(" ")
        if found == name:
            return oid
    return None


def _symref_target(value: str) -> str:
    """The ref a symbolic ref points at, checked for what matters once it is a path."""
    target = value.removeprefix(_SYMREF).strip()
    parts = target.split("/")
    if parts[0] != "refs" or any(part in ("", ".", "..") for part in parts):
        common.usage(_UNREADABLE)
    if not target.isprintable() or "\\" in target:
        common.usage(_UNREADABLE)
    return target


def _resolve_ref(folders: tuple[Path, Path], ref: str) -> str:
    """The object id `ref` names, looked for in the order git uses.

    An abbreviated id that names no ref is returned as it is, for git to find among the objects.
    """
    typed = _TYPED_ID.fullmatch(ref) is not None
    if typed and len(ref) == 40:
        return ref
    direct = (ref,) if _per_worktree(ref) or ref.startswith("refs/") else ()
    # git reads a file of that very name before any of these; it is not guessed at
    itself = "" if direct else _ref_value(folders, ref) or ""
    if itself.startswith(_SYMREF) or _OBJECT_ID.fullmatch(itself):
        common.usage(f"{ref} is also a file of the git folder: give --ref its full name (refs/...)")
    under = (f"refs/{ref}", f"refs/tags/{ref}", f"refs/heads/{ref}", f"refs/remotes/{ref}")
    for name in (*direct, *under, f"refs/remotes/{ref}/HEAD"):
        value = _ref_value(folders, name)
        for _ in range(_SYMREF_HOPS):
            if value is None or not value.startswith(_SYMREF):
                break
            value = _ref_value(folders, _symref_target(value))
        if value is not None:
            if _OBJECT_ID.fullmatch(value):
                return value
            common.usage(_UNREADABLE)
    if typed:
        return ref
    common.usage(f"no release ref {ref} in this folder")


def _configure(scratch: Path, reftable: bool) -> None:
    """Give our repository in `scratch` its formats; the user's defaults for `init` do not count.

    A configuration that names no object format means SHA-1.
    """
    version = 1 if reftable else 0
    lines = ["[core]", f"\trepositoryformatversion = {version}", "\tbare = true"]
    if reftable:
        lines += ["[extensions]", "\trefStorage = reftable"]
    (scratch / "config").write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")


def _borrow_objects(scratch: Path, objects: str) -> None:
    """Let the repository in `scratch` read the objects folder `objects`."""
    # bytes: a folder name of a POSIX system need not be UTF-8
    (scratch / "objects" / "info" / "alternates").write_bytes(os.fsencode(objects) + b"\n")


def _borrow_tables(tables: Path, scratch: Path) -> None:
    """Copy the reftable `tables` into the repository in `scratch`: git parses it, runs nothing."""
    listed = _read_file(tables / "tables.list")
    if listed is None:
        common.usage(_UNREADABLE)
    names = tuple(dict.fromkeys(listed.split()))
    if len(names) > _TABLES_MAX:
        common.usage(_UNREADABLE)
    copied = scratch / "reftable"
    total = 0
    try:
        copied.mkdir(exist_ok=True)
        for name in names:
            data = _read_bytes(tables / name) if os.path.basename(name) == name else None
            if data is None or not name.endswith(".ref"):
                common.usage(_UNREADABLE)
            total += len(data)
            if total > _TABLES_MAX_BYTES:
                common.usage(_UNREADABLE)
            (copied / name).write_bytes(data)
        lines = "".join(f"{name}\n" for name in names)
        (copied / "tables.list").write_text(lines, encoding="utf-8")
    except OSError as error:
        common.usage(f"the ref tables cannot be copied: {error.strerror}")


def _from_path(database: Path, root: Path, ref: str, now: str) -> tuple["SyncResult", ...]:
    """Sync from the repository in `root` without running git in it.

    In a partial clone, reading an object can fetch it, and the fetch runs the programs that the
    configuration of that repository names. So a bare repository of our own borrows the objects
    and gets the ref: read from its file, or from a copy of the reftable. Nothing of the
    configuration there is read, and its replace refs are not applied: a release is what its ref
    and objects hold. With a reftable, a shared symbolic ref that points at a ref of one worktree
    is read as the main worktree has it.
    """
    from yakiire.core.ids import new_ulid
    from yakiire.market.errors import GitError
    from yakiire.market.git_port import validate_ref
    from yakiire.market.sync_source import sync_releases

    validate_ref(ref)  # refused before a file is read or a process starts
    folders = _git_folders(root)
    tables = folders[1] / "reftable"
    reftable = os.path.isfile(tables / "tables.list") and (
        (_read_file(folders[0] / "HEAD") or "").strip() == _REFTABLE_HEAD
    )
    from_tables = reftable and ref not in _FILE_REFS
    # only the shared tables are copied, so a ref of this worktree would be the main one's
    own = _per_worktree(ref) or _per_worktree(f"refs/{ref}")
    if from_tables and folders[0] != folders[1] and own:
        common.usage(
            f"{ref} of a linked worktree is not read: give a full name (refs/...) or an id"
        )
    wanted = ref if from_tables else _resolve_ref(folders, ref)
    shared_objects = folders[1] / "objects"
    # asked first: `realpath` raises for a NUL byte, `isdir` answers False
    if not os.path.isdir(shared_objects):
        common.usage(_UNREADABLE)
    objects = os.path.realpath(shared_objects)
    # the file of the alternates holds one path a line
    if "\n" in objects:
        common.usage("the path of the objects folder of this repository holds a newline")
    with tempfile.TemporaryDirectory(prefix="yakiire-sync-") as scratch:
        git, run = _temporary_repository(Path(scratch))
        run.run(["init", "--bare", "--quiet"])
        _configure(Path(scratch), reftable)
        _borrow_objects(Path(scratch), objects)
        if reftable:
            _borrow_tables(tables, Path(scratch))
        # Asked before the database is opened: a folder without the release creates none.
        try:
            tip = git.rev_parse(wanted)
        except GitError:
            common.usage(f"no commit for {ref} in this folder: the ref or its objects are missing")
        with _open(database) as conn:
            try:
                return sync_releases(conn, git, run, ref=tip, now=now, new_id=new_ulid)
            except GitError:
                if os.path.isfile(folders[1] / "shallow"):
                    common.usage("this checkout is shallow and lacks history that the sync reads")
                raise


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
