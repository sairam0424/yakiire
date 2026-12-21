"""The telemetry pipeline commands as one UNREGISTERED Typer app (S05 M3, plan steps 11-12).

`pipeline_app` is not registered in the root CLI and nothing imports this module except tests and
the later docs-queue wave that registers it (`register_pipeline_commands`, which refuses to
replace a command that already exists). `import yakiire.cli` and `import yakiire.telemetry.hook`
never load it.

This part holds the plumbing every command shares and the two commands that ship before the
network gate (S05-15): `otel-env` and `token create`. The command table is frozen by the M3
contract; the commands of later units are bound in `_register` only.

Exit codes (R10): 0 ok; 1 runtime failure (an operating system error as `cannot <action>:
<reason> (<file>)`, a busy database, an undecodable file); 2 usage or environment refusal (Typer
usage errors, a missing database or identity, a deferred or unsafe value, a refused existing file,
an unusable folder or file). On a non-zero exit stdout is empty and the message goes to stderr.
Any other exception propagates to `main()`.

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
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Final, NoReturn

import typer
import typer.main
from typer.models import TyperInfo

from yakiire.core.clock import SystemClock, format_utc_ms
from yakiire.core.config import db_path, home_dir
from yakiire.core.errors import ConfigError
from yakiire.core.exitcodes import ExitCode
from yakiire.core.safeio import UnsafeFile, write_private_file
from yakiire.core.terminal import printable
from yakiire.telemetry import otel_env
from yakiire.telemetry.drain import STATE_FILE_NAME
from yakiire.telemetry.inv_write import read_install_identity
from yakiire.telemetry.options import HomeOption
from yakiire.telemetry.pipeline_types import StoreBusy, TelemetryError
from yakiire.telemetry.pseudonym import key_path
from yakiire.telemetry.store import open_store_readonly

TELEMETRY_DIR_NAME: Final[str] = "telemetry"
SPOOL_DIR_NAME: Final[str] = "spool"
#: PROPOSAL: the spec says only "collector token file"; this is the default file name.
TOKEN_FILE_NAME: Final[str] = "collector.token"
TELEMETRY_DIR_MODE: Final[int] = 0o700
TOKEN_FILE_MODE: Final[int] = 0o600
#: `secrets.token_urlsafe` draws this many random bytes (43 URL-safe characters).
TOKEN_BYTES: Final[int] = 32
JSON_INDENT: Final[int] = 2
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
        _fail(f"no telemetry database at {printable(str(paths.db))}", ExitCode.USAGE)
    try:
        return open_store_readonly(paths.db)
    except ConfigError as exc:
        _fail(printable(str(exc)), ExitCode.USAGE)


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
    os.makedirs(telemetry_dir.parent, exist_ok=True)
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
