"""The telemetry pipeline commands (S05 M3, plan steps 11-12).

`yakiire.cli` adds these commands to its `telemetry` group with `register_pipeline_commands`, which
refuses to replace a command that already exists. `pipeline_app` is the same set as an app of its
own, which the root CLI does not mount. `import yakiire.cli` and `import yakiire.telemetry.hook`
do not load this module.

This part holds the plumbing every command shares, `ingest` (a replay of one OTLP/JSON file, or
a drain of the hook spool), `rollup` (rebuild the invocations and the stored measures), `prune`
(delete database rows past retention; the spool day files are never deleted, OD-W2-26 option A)
`measures` and `leaders` (reads of the stored data), `doctor` (health checks, `dash.doctor`) and
the two commands that ship before the network gate (S05-15): `otel-env` and `token create`.
The command table is frozen by the M3 contract; `_register` binds these commands, and
`cli_serve.register_serve_command` adds `serve`.

Exit codes (R10): 0 ok; 1 runtime failure (an operating system error as `cannot <action>:
<reason> (<file>)`, a busy database, an undecodable file); 2 usage or environment refusal (Typer
usage errors, a missing database or identity, a deferred or unsafe value, a refused existing file,
an unusable folder or file, `ingest` under an opt-out switch). On a non-zero exit stdout is empty
and the message goes to stderr. Any other exception propagates to `main()`.

No token value is ever printed, logged or kept in an exception text: `token create` prints the
file path only, and `otel-env` writes a shell REFERENCE to the token variable, never its value.
No network or process module is imported here (R5).
"""

from __future__ import annotations

import errno
import json
import os
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Annotated, Any, Final, NoReturn

import typer
import typer.main
from typer.models import TyperInfo

from yakiire.cli_common import JsonOption
from yakiire.core.clock import SystemClock, format_utc_ms, parse_utc
from yakiire.core.config import db_path, home_dir
from yakiire.core.errors import ConfigError
from yakiire.core.exitcodes import ExitCode
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes, write_private_file
from yakiire.core.terminal import printable
from yakiire.dash import doctor
from yakiire.dash.read import LEADER_KEYS, WINDOW_DAYS, leader_rows, read_windows
from yakiire.telemetry import otel_env, otlp, otlp_value, privacy
from yakiire.telemetry.drain import _DEFAULT_MAX_BATCH as DRAIN_DEFAULT_MAX_BATCH
from yakiire.telemetry.drain import STATE_FILE_NAME, drain_spool
from yakiire.telemetry.inv_write import PruneSummary, read_install_identity
from yakiire.telemetry.inv_write import prune as prune_rows
from yakiire.telemetry.invocations import DeriveConfig
from yakiire.telemetry.measure_display import NOT_AVAILABLE, present, render_text
from yakiire.telemetry.measures import ANY, RETENTION_WINDOW, compute_measures, make_window
from yakiire.telemetry.options import HomeOption
from yakiire.telemetry.pipeline_types import (
    DecodeResult,
    OtlpDecodeError,
    PayloadRejected,
    StoreBusy,
    TelemetryError,
)
from yakiire.telemetry.pseudonym import key_path, load_or_create_key
from yakiire.telemetry.rollup import RollupSummary
from yakiire.telemetry.rollup import rollup as run_rollup
from yakiire.telemetry.store import TelemetryStore, open_store, open_store_readonly

TELEMETRY_DIR_NAME: Final[str] = "telemetry"
SPOOL_DIR_NAME: Final[str] = "spool"
#: PROPOSAL: the spec says only "collector token file"; this is the default file name.
TOKEN_FILE_NAME: Final[str] = "collector.token"
TELEMETRY_DIR_MODE: Final[int] = 0o700
TOKEN_FILE_MODE: Final[int] = 0o600
#: `secrets.token_urlsafe` draws this many random bytes (43 URL-safe characters).
TOKEN_BYTES: Final[int] = 32
JSON_INDENT: Final[int] = 2
#: `ingest --json` carries this schema number, as every JSON document of the pipeline does.
INGEST_JSON_SCHEMA: Final[int] = 1
GZIP_MAGIC: Final[bytes] = b"\x1f\x8b"
GZIP_ENCODING: Final[str] = "gzip"
REPLAY_CHANNEL: Final[str] = "replay"
INGEST_USAGE: Final[str] = "give an OTLP/JSON FILE or --spool"
DATE_LENGTH: Final[int] = len("YYYY-MM-DD")
_EXCLUSIVE_FLAGS: Final[int] = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

#: The commands and groups the pipeline binds; a target that holds one of them is refused.
PIPELINE_COMMAND_NAMES: Final[tuple[str, ...]] = (
    "ingest",
    "rollup",
    "measures",
    "leaders",
    "doctor",
    "prune",
    "otel-env",
    "token",
)

DaysOption = Annotated[
    int,
    typer.Option("--days", min=1, help="Window length in days; the stored windows are 28 and 7."),
]
AsOfOption = Annotated[
    str | None,
    typer.Option("--as-of", help="UTC day (YYYY-MM-DD) the window ends on (default: today)."),
]
AgentOption = Annotated[str | None, typer.Option("--agent", help="Only this agent.")]
TeamOption = Annotated[str | None, typer.Option("--team", help="Only this team.")]


# --- plumbing ---------------------------------------------------


@dataclass(frozen=True, slots=True)
class PipelinePaths:
    """Every path the pipeline commands use, derived from one state folder."""

    home: Path
    db: Path
    telemetry_dir: Path
    spool_dir: Path
    drain_state: Path
    token_file: Path
    key_file: Path


def paths(home: Path | None) -> PipelinePaths:
    """The layout under `home` (default: `$YAKIIRE_HOME` or `~/.yakiire`); nothing is created."""
    root = home if home is not None else home_dir()
    telemetry_dir = root / TELEMETRY_DIR_NAME
    return PipelinePaths(
        home=root,
        db=db_path(root),
        telemetry_dir=telemetry_dir,
        spool_dir=telemetry_dir / SPOOL_DIR_NAME,
        drain_state=telemetry_dir / STATE_FILE_NAME,
        token_file=telemetry_dir / TOKEN_FILE_NAME,
        key_file=key_path(telemetry_dir),
    )


def now_utc() -> str:
    """The current UTC time as `YYYY-MM-DDTHH:MM:SS.mmmZ` (tests patch this function)."""
    return format_utc_ms(SystemClock().now_ms())


def today_utc() -> str:
    """The current UTC day as `YYYY-MM-DD` (tests patch this function)."""
    return now_utc()[:DATE_LENGTH]


def emit_json(obj: Any) -> None:
    """Print `obj` as JSON: sorted keys, two-space indent, no NaN, one trailing newline."""
    typer.echo(json.dumps(obj, sort_keys=True, indent=JSON_INDENT, allow_nan=False))


def _fail(message: str, code: ExitCode) -> NoReturn:
    typer.echo(message, err=True)
    raise typer.Exit(int(code))


def _os_message(action: str, exc: OSError) -> str:
    reason = printable(exc.strerror or type(exc).__name__)
    name = exc.filename
    if isinstance(name, str | bytes | os.PathLike):
        return f"cannot {action}: {reason} ({printable(os.fsdecode(name))})"
    return f"cannot {action}: {reason}"


@contextmanager
def mapped_errors(action: str) -> Iterator[None]:
    """Turn the typed errors of a command body into the R10 exit codes.

    An `OSError` is exit 1 as `cannot <action>: <reason> (<file>)`; `StoreBusy`, any other
    telemetry error (an undecodable file included) is exit 1; `ConfigError` and `UnsafeFile` are
    exit 2. Everything else, and a `typer.Exit` raised inside, passes through unchanged.
    """
    try:
        yield
    except StoreBusy:
        _fail("the database is busy: retry in a moment", ExitCode.NEGATIVE)
    except TelemetryError as exc:
        _fail(printable(str(exc)), ExitCode.NEGATIVE)
    except UnsafeFile as exc:
        _fail(str(exc), ExitCode.USAGE)  # its label already shows the path escaped
    except ConfigError as exc:
        _fail(printable(str(exc)), ExitCode.USAGE)
    except OSError as exc:
        _fail(_os_message(action, exc), ExitCode.NEGATIVE)


def open_readonly(paths: PipelinePaths) -> sqlite3.Connection:
    """The database of `paths` opened for reading, or exit 2 when there is none (nothing made)."""
    if not paths.db.is_file():
        shown = printable(str(paths.db))
        _fail(f"no telemetry database at {shown} (nothing collected yet)", ExitCode.USAGE)
    try:
        return open_store_readonly(paths.db)
    except ConfigError as exc:
        _fail(printable(str(exc)), ExitCode.USAGE)


# --- ingest ---------------------------------------------------


def _decode_replay_file(file: Path) -> DecodeResult:
    """Read and decode one OTLP/JSON file (plain or gzip); nothing is written.

    A missing file is exit 2, an unsafe one (link, not a regular file, too large) is exit 2 through
    `mapped_errors`, and a body the decoder refuses is exit 1 as `cannot ingest <file>: <reason>`.
    """
    if not file.exists():
        _fail(f"no such file: {printable(str(file))}", ExitCode.USAGE)
    body = read_untrusted_bytes(file, max_bytes=otlp_value.MAX_BODY_BYTES)
    encoding = GZIP_ENCODING if body.startswith(GZIP_MAGIC) else None
    try:
        return otlp.decode_logs(body, otlp.JSON_TYPE, encoding, receive_ms=SystemClock().now_ms())
    except (OtlpDecodeError, PayloadRejected) as exc:
        _fail(f"cannot ingest {printable(str(file))}: {printable(str(exc))}", ExitCode.NEGATIVE)


@contextmanager
def _open_writer(where: PipelinePaths) -> Iterator[TelemetryStore]:
    """The store of `where`, made on first use; the pseudonym key is created here too (OD-W2-40)."""
    key = load_or_create_key(where.telemetry_dir)
    conn = open_store(where.db)
    try:
        yield TelemetryStore(conn, pseudonym_key=key, clock=SystemClock())
    finally:
        conn.close()


def _replay(file: Path, where: PipelinePaths) -> tuple[dict[str, str | int], str]:
    """Store the file as one batch of the `replay` channel; the JSON document and the text line."""
    result = _decode_replay_file(file)
    with _open_writer(where) as store:
        summary = store.ingest(result, channel=REPLAY_CHANNEL)
    counts = {
        "records_total": summary.records_total,
        "accepted": summary.accepted,
        "duplicate": summary.duplicate,
        "rejected": summary.rejected,
    }
    text = (
        f"ingested replay: records {summary.records_total}, accepted {summary.accepted}, "
        f"duplicate {summary.duplicate}, rejected {summary.rejected}"
    )
    return {"schema": INGEST_JSON_SCHEMA, "mode": REPLAY_CHANNEL, **counts}, text


def _drain(
    where: PipelinePaths, spool_dir: Path | None, max_batch: int
) -> tuple[dict[str, str | int], str]:
    """Drain every new complete spool line once (the files stay); the JSON document and the line."""
    folder = spool_dir if spool_dir is not None else where.spool_dir
    with _open_writer(where) as store:
        done = drain_spool(
            folder, where.drain_state, store, clock=SystemClock(), max_batch=max_batch
        )
    text = (
        f"drained spool: files {done.files}, lines {done.lines_read}, accepted {done.accepted}, "
        f"duplicate {done.duplicate}, rejected {done.rejected}, "
        f"pending partial bytes {done.pending_partial_bytes}"
    )
    return {"schema": INGEST_JSON_SCHEMA, "mode": "spool", **asdict(done)}, text


def ingest_command(
    file: Annotated[
        Path | None, typer.Argument(help="An OTLP/JSON body (plain or gzip) to replay.")
    ] = None,
    spool: Annotated[
        bool,
        typer.Option(
            "--spool",
            help="Drain the hook spool into the database instead (the spool files stay).",
        ),
    ] = False,
    spool_dir: Annotated[
        Path | None,
        typer.Option("--spool-dir", help="Spool folder to drain (default: the telemetry spool)."),
    ] = None,
    max_batch: Annotated[
        int,
        typer.Option(
            "--max-batch", min=1, help="Most spool lines stored in one batch (at least 1)."
        ),
    ] = DRAIN_DEFAULT_MAX_BATCH,
    home: HomeOption = None,
    as_json: JsonOption = False,
) -> None:
    """Store telemetry in the database: replay one OTLP/JSON FILE, or drain the hook spool."""
    if (file is not None) == spool:  # exactly one of FILE and --spool
        _fail(INGEST_USAGE, ExitCode.USAGE)
    if reason := privacy.opt_out_reason(os.environ):  # before anything is read or made
        _fail(f"nothing stored: {reason} is set", ExitCode.USAGE)
    where = paths(home)
    with mapped_errors("ingest telemetry"):
        document, text = (
            _replay(file, where) if file is not None else _drain(where, spool_dir, max_batch)
        )
    if as_json:
        emit_json(document)
    else:
        typer.echo(text)


# --- rollup ---------------------------------------------------

#: `rollup --json` and `prune --json` carry this schema number, as every JSON document does.
ROLLUP_JSON_SCHEMA: Final[int] = 1
PRUNE_JSON_SCHEMA: Final[int] = 1
#: (label, `PruneSummary` field) of the five text lines of `prune`, in the order of the rules.
PRUNE_LINES: Final[tuple[tuple[str, str], ...]] = (
    ("tool events", "events_tool"),
    ("api requests", "api_requests"),
    ("other events", "events_other"),
    ("batches", "batches"),
    ("invocations", "invocations"),
)


def _require_database(where: PipelinePaths, nothing_to: str) -> None:
    """Exit 2 as `no telemetry database at <path> (nothing to <x>)` when there is none.

    The check is a plain `is_file`, so a command that has nothing to work on creates nothing.
    """
    if not where.db.is_file():
        _fail(
            f"no telemetry database at {printable(str(where.db))} (nothing to {nothing_to})",
            ExitCode.USAGE,
        )


def _checked_since(since: str | None) -> str | None:
    """`--since` in the millisecond form, or exit 2 when it is not a UTC time ending in Z."""
    if since is None:
        return None
    try:
        return format_utc_ms(parse_utc(since))
    except ValueError:
        _fail(
            f"--since must be a UTC time such as 2026-12-01T00:00:00Z, not {printable(since)}",
            ExitCode.USAGE,
        )


def _run_rollup(where: PipelinePaths, since: str | None, full: bool) -> RollupSummary:
    """Run the rollup once; the pseudonym key is made here when it is missing (OD-W2-40).

    A failed or interrupted run keeps its `failed` row (the M2 behaviour). The typed errors of the
    store, the files and the config pass on to `mapped_errors`; any other failure is exit 1 with
    the class name only, because its message can carry a stored value.
    """
    key = load_or_create_key(where.telemetry_dir)
    conn = open_store(where.db)
    try:
        return run_rollup(
            conn,
            since=since,
            cfg=DeriveConfig(now=now_utc()),
            full=full,
            identity=read_install_identity(where.telemetry_dir),
            pseudonym_key=key,
        )
    except (TelemetryError, OSError, ConfigError, UnsafeFile):
        raise
    except Exception as exc:
        _fail(f"rollup failed: {type(exc).__name__}", ExitCode.NEGATIVE)
    finally:
        conn.close()


def rollup_command(
    since: Annotated[
        str | None,
        typer.Option(
            "--since",
            help="UTC time (YYYY-MM-DDTHH:MM:SSZ) to rebuild from (default: the last ok run).",
        ),
    ] = None,
    full: Annotated[
        bool, typer.Option("--full", help="Rebuild every session, not only the changed ones.")
    ] = False,
    home: HomeOption = None,
    as_json: JsonOption = False,
) -> None:
    """Rebuild the invocations and the stored measures from the stored telemetry."""
    where = paths(home)
    checked = _checked_since(since)
    _require_database(where, "roll up")
    with mapped_errors("roll up telemetry"):
        summary = _run_rollup(where, checked, full)
    if as_json:
        emit_json({"schema": ROLLUP_JSON_SCHEMA, **asdict(summary)})
        return
    typer.echo(
        f"rollup ok: sessions {summary.sessions_built}, installs {summary.installs_created}, "
        f"aliases {summary.aliases_merged}, skill versions {summary.skill_versions_added}, "
        f"windows {summary.windows}, daily {summary.daily} (run {printable(summary.run_id)})"
    )


# --- prune ---------------------------------------------------


def _run_prune(where: PipelinePaths, dry_run: bool) -> PruneSummary:
    """Count (read-only connection) or delete (read-write) the rows past retention.

    Only database rows are touched: the spool day files are never deleted (OD-W2-26 option A).
    """
    conn = open_readonly(where) if dry_run else open_store(where.db)
    try:
        return prune_rows(conn, now=now_utc(), dry_run=dry_run)
    finally:
        conn.close()


def prune_command(
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Count what would be deleted; delete nothing.")
    ] = False,
    home: HomeOption = None,
    as_json: JsonOption = False,
) -> None:
    """Delete the database rows that are past retention (the spool files are never touched)."""
    where = paths(home)
    _require_database(where, "prune")
    with mapped_errors("prune telemetry"):
        summary = _run_prune(where, dry_run)
    counts = asdict(summary)
    if as_json:
        emit_json({"schema": PRUNE_JSON_SCHEMA, **counts})
        return
    verb = "would delete" if summary.dry_run else "deleted"
    for label, field in PRUNE_LINES:
        typer.echo(f"{label}: {verb} {counts[field]}")
    typer.echo(f"wal truncated: {'yes' if summary.checkpointed else 'no'}")


# --- otel-env ---------------------------------------------------


def _resolve_identity(
    user_ref: str | None, team: str | None, telemetry_dir: Path
) -> tuple[str, str | None]:
    """The user ref and team to render.

    PROPOSAL: `--user-ref` and `--team` win, so a fleet admin can render the environment without
    an identity. With `--user-ref` the team is only `--team` (a different user's stored team is
    never mixed in); without it the enabled `identity.json` is required and `--team` still wins.
    """
    if user_ref is not None:
        return user_ref, team
    identity = read_install_identity(telemetry_dir)
    if identity is None:
        _fail(
            "no identity: run `yakiire telemetry init` and `enable`, or pass --user-ref",
            ExitCode.USAGE,
        )
    return identity.user_ref, team if team is not None else identity.team


def otel_env_command(
    fmt: Annotated[
        str,
        typer.Option(
            "--format", help="shell (default); settings-env and managed wait for the S05-13 probe."
        ),
    ] = otel_env.SHELL_FORMAT,
    endpoint: Annotated[
        str | None,
        typer.Option(
            "--endpoint", help=f"Collector endpoint (default {otel_env.DEFAULT_ENDPOINT})."
        ),
    ] = None,
    headless: Annotated[
        bool, typer.Option("--headless", help="Add the shutdown timeout a headless run needs.")
    ] = False,
    user_ref: Annotated[
        str | None,
        typer.Option(
            "--user-ref", help="User reference to render (default: the install identity)."
        ),
    ] = None,
    team: Annotated[
        str | None,
        typer.Option("--team", help="Team slug to render (default: the install identity's team)."),
    ] = None,
    home: HomeOption = None,
) -> None:
    """Print the shell environment that points Claude Code telemetry at the collector."""
    with mapped_errors("render the telemetry environment"):
        chosen_user, chosen_team = _resolve_identity(user_ref, team, paths(home).telemetry_dir)
        try:
            text = otel_env.render(
                fmt,
                endpoint=endpoint if endpoint is not None else otel_env.DEFAULT_ENDPOINT,
                user_ref=chosen_user,
                team=chosen_team,
                headless=headless,
            )
        except otel_env.FormatDeferred:
            _fail(
                f"format {printable(fmt)} is not available yet: it waits for the S05-13 probe",
                ExitCode.USAGE,
            )
        except otel_env.OtelEnvError as exc:
            _fail(str(exc), ExitCode.USAGE)  # the renderer's refusals are already safe to print
    typer.echo(text, nl=False)


# --- token create ---------------------------------------------------


def _ensure_telemetry_dir(telemetry_dir: Path) -> None:
    """Make the telemetry folder with mode 0700 when it is missing; an existing one is kept."""
    os.makedirs(telemetry_dir.parent, mode=TELEMETRY_DIR_MODE, exist_ok=True)
    try:
        os.mkdir(telemetry_dir, TELEMETRY_DIR_MODE)
    except FileExistsError:
        return
    os.chmod(telemetry_dir, TELEMETRY_DIR_MODE)  # the umask may have taken bits away


def _create_exclusive(target: Path, data: bytes) -> bool:
    """Create `target` (mode 0600) holding `data`; False when any entry is already there.

    The open is exclusive and refuses a link, so an existing file, folder or symbolic link (even a
    dangling one) is left untouched. A failed write removes the file it had just created.
    """
    try:
        fd = os.open(target, _EXCLUSIVE_FLAGS, TOKEN_FILE_MODE)
    except FileExistsError:
        return False
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return False
        raise
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), TOKEN_FILE_MODE)  # exactly 0600 whatever the umask
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        with suppress(FileNotFoundError):
            os.unlink(target)
        raise
    return True


def token_create(
    token_file: Annotated[
        Path | None,
        typer.Option(
            "--token-file", help="File to write (default: collector.token in the telemetry folder)."
        ),
    ] = None,
    rotate: Annotated[
        bool, typer.Option("--rotate", help="Replace an existing token file atomically.")
    ] = False,
    home: HomeOption = None,
) -> None:
    """Create the collector token file and print its path (the token itself is never printed)."""
    with mapped_errors("create the token file"):
        where = paths(home)
        target = token_file if token_file is not None else where.token_file
        if target.parent == where.telemetry_dir:
            _ensure_telemetry_dir(where.telemetry_dir)
        data = (secrets.token_urlsafe(TOKEN_BYTES) + "\n").encode("ascii")
        if rotate:
            write_private_file(target, data)
        elif not _create_exclusive(target, data):
            _fail(
                f"token file exists: {printable(str(target))} (pass --rotate to replace it)",
                ExitCode.USAGE,
            )
    typer.echo(printable(str(target)))


# --- measures and leaders ---------------------------------------------------

READ_JSON_SCHEMA: Final[int] = 1  # `measures --json` and `leaders --json`
LEADERS_MAX_LIMIT: Final[int] = 200
LEADERS_DAYS_REFUSED: Final[str] = (
    "stored windows exist for 28 and 7 days; use measures SKILL --days N"
)
NO_MEASURES_YET: Final[str] = "no stored measures yet (run `yakiire telemetry rollup`)"


def measures_command(
    skill: Annotated[str, typer.Argument(help="The skill to measure.")],
    days: DaysOption = RETENTION_WINDOW,
    as_of: AsOfOption = None,
    agent: AgentOption = None,
    team: TeamOption = None,
    home: HomeOption = None,
    as_json: JsonOption = False,
) -> None:
    """Measure one skill over any window, computed live from the stored invocations."""
    day = as_of if as_of is not None else today_utc()
    with mapped_errors("read the telemetry database"):
        conn = open_readonly(paths(home))
        try:
            found = compute_measures(conn, skill, day, days, agent or ANY, team or ANY)
        except (ValueError, OverflowError) as exc:  # an empty skill, a bad day or length
            _fail(f"cannot measure: {printable(str(exc))}", ExitCode.USAGE)
        finally:
            conn.close()
    if as_json:
        emit_json({"schema": READ_JSON_SCHEMA, **present(found, "owner")})
    else:
        typer.echo(render_text(found))  # prints the skill name through `printable` itself


def _cell_text(value: object) -> str:
    """A ranking cell as text: no data prints `n/a`, never 0; a float keeps two decimals."""
    return (
        NOT_AVAILABLE
        if value is None
        else f"{value:.2f}"
        if isinstance(value, float)
        else str(value)
    )


def leaders_command(
    by: Annotated[
        str, typer.Option("--by", help="Ranking: users, usage, cost, errors or retention.")
    ] = "users",
    days: DaysOption = RETENTION_WINDOW,
    limit: Annotated[
        int, typer.Option("--limit", min=1, max=LEADERS_MAX_LIMIT, help="Most skills listed.")
    ] = 20,
    agent: AgentOption = None,
    home: HomeOption = None,
    as_json: JsonOption = False,
) -> None:
    """Rank the skills of the newest stored window (owner view: exact counts, no floor)."""
    if days not in WINDOW_DAYS:
        _fail(LEADERS_DAYS_REFUSED, ExitCode.USAGE)
    if by not in LEADER_KEYS:
        _fail(f"--by must be one of {', '.join(LEADER_KEYS)}", ExitCode.USAGE)
    chosen = agent or ANY
    with mapped_errors("read the stored measures"):
        conn = open_readonly(paths(home))
        try:
            windows = read_windows(conn, window_days=days, agent=chosen)
        finally:
            conn.close()
    rows = leader_rows(windows, by=by, surface="owner", limit=limit)
    end = windows[0].window_end if windows else None
    if as_json:
        emit_json(
            {"schema": READ_JSON_SCHEMA, "by": by, "days": days, "window_end": end, "rows": rows}
        )
    elif end is None:
        typer.echo(NO_MEASURES_YET)
    else:
        first = make_window(end, days).start_day
        typer.echo(
            f"leaders by {by}  window {first}..{printable(end)} ({days}d)"
            f"  agent {printable(chosen)}"
        )
        for row in rows:
            value, invoked, users = (
                _cell_text(row[key]) for key in ("value", "invocations", "users")
            )
            typer.echo(
                f"{row['rank']:>3}  {printable(str(row['skill_key']))}  value {value}"
                f"  invocations {invoked}  users {users}"
            )


# --- doctor ---------------------------------------------------


def doctor_command(home: HomeOption = None, as_json: JsonOption = False) -> None:
    """Check the pipeline health: one line per check, exit 1 when a check failed."""
    where = paths(home)
    with mapped_errors("check the telemetry pipeline"):
        checks = doctor.run_checks(
            db=where.db, telemetry_dir=where.telemetry_dir, environ=os.environ, now=now_utc()
        )
    if as_json:
        emit_json(doctor.as_payload(checks))
    else:
        typer.echo(doctor.render_text(checks))
    if doctor.has_failure(checks):  # the report stays on stdout; only the exit code says failed
        raise typer.Exit(int(ExitCode.NEGATIVE))


# --- the app and its registration ---------------------------------------------------


def _build_token_app() -> typer.Typer:
    """A fresh `token` group: a group needs a callback or its one command would collapse into it."""
    token_app = typer.Typer(
        help="Create the collector token file.", no_args_is_help=True, add_completion=False
    )

    @token_app.callback()
    def _group() -> None:
        # No docstring on purpose: the help above is the group's help.
        return None

    token_app.command("create")(token_create)
    return token_app


def _register(app: typer.Typer) -> None:
    """Bind every pipeline command on `app`; later units add their commands here only."""
    app.command("ingest")(ingest_command)
    app.command("rollup")(rollup_command)
    app.command("measures")(measures_command)
    app.command("leaders")(leaders_command)
    app.command("doctor")(doctor_command)
    app.command("prune")(prune_command)
    app.command("otel-env")(otel_env_command)
    app.add_typer(_build_token_app(), name="token")


def _text_or_none(value: object) -> str | None:
    """`value` when it is a real string (Typer keeps a placeholder object for an unset name)."""
    return value if isinstance(value, str) else None


def _group_name(group: TyperInfo) -> str | None:
    named = _text_or_none(group.name)
    if named is not None:
        return named
    instance = group.typer_instance
    return None if instance is None else _text_or_none(instance.info.name)


def _existing_names(target: typer.Typer) -> set[str]:
    names: set[str] = set()
    for command in target.registered_commands:
        named = _text_or_none(command.name)
        if named is None and command.callback is not None:
            callback_name = getattr(command.callback, "__name__", None)
            named = typer.main.get_command_name(callback_name) if callback_name else None
        if named is not None:
            names.add(named)
    for group in target.registered_groups:
        group_name = _group_name(group)
        if group_name is not None:
            names.add(group_name)
    return names


def register_pipeline_commands(target: typer.Typer) -> None:
    """Register the pipeline commands on `target`, or raise `ValueError` and register nothing.

    A command or group of `target` that already has one of the names in `PIPELINE_COMMAND_NAMES`
    is never replaced: the whole call is refused before the first command is bound.
    """
    clash = sorted(set(PIPELINE_COMMAND_NAMES) & _existing_names(target))
    if clash:
        raise ValueError(
            "cannot register the pipeline commands, the target already has: " + ", ".join(clash)
        )
    _register(target)


pipeline_app = typer.Typer(
    help=(
        "The telemetry pipeline: ingest, rollup, measures, leaders, doctor, prune, "
        "token create and otel-env."
    ),
    no_args_is_help=True,
    add_completion=False,
)
_register(pipeline_app)
