"""`telemetry serve`: the receiver, the spool drain and the rollup as one command (S05 2.4).

`yakiire.cli` calls `register_serve_command` when it builds the commands it adds to its `telemetry`
group, next to the pipeline commands. The listening module is imported inside the command, so
importing this module loads no server library.

A start creates the token files it needs (mode 0600), prints shell lines that load the ingest token
from its file into a variable (never the token itself), and serves until Ctrl-C, SIGTERM or SIGHUP
(an ignored SIGHUP, as under `nohup`, stays ignored). Then it stops accepting, stops the writer and
exits 0. `--no-token` opens ingest only and warns on every start; the read API keeps its own token.

`--spool-dir` drains the hook spool at the start and then every `_DRAIN_EVERY_SECONDS`, and only
with consent: no opt-out in the environment and an `identity.json` with `enabled` true, asked again
before every drain. Nothing else of that file is read here; its endpoint in particular is not.
With an opt-out switch in the environment (asked once, at the start) the server starts all the
same, says that nothing will be stored, answers every ingest post 403 without reading or writing
it, and runs no rollup. The GET routes answer as before.
A stop asked for during a drain is acted on between two of its batches. A folder that is not there
yet is said once; a `--spool-dir` that is no folder is refused.

Exit codes are those of the pipeline commands: 2 for a host, port, token file, database, option or
folder that cannot be used, 1 for a failure while running, a busy database included.

PROPOSALS (spec silent): the drain interval, and `--rollup-every` as a whole number with s, m or h.

No network module is imported here and no process is started.
"""

from __future__ import annotations

import os
import re
import shlex
import signal
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from types import FrameType
from typing import TYPE_CHECKING, Annotated, Final

import typer

from yakiire.core.clock import SystemClock
from yakiire.core.errors import ConfigError
from yakiire.core.exitcodes import ExitCode
from yakiire.core.terminal import printable
from yakiire.telemetry.cli_pipeline import PipelinePaths, _existing_names, mapped_errors, paths
from yakiire.telemetry.drain import _DEFAULT_MAX_BATCH as DRAIN_MAX_BATCH
from yakiire.telemetry.drain import DrainSummary, drain_spool
from yakiire.telemetry.inv_write import read_install_identity
from yakiire.telemetry.options import HomeOption
from yakiire.telemetry.otel_env import _AUTH_SCHEME, _HEADERS_KEY, _TOKEN_REFERENCE
from yakiire.telemetry.pipeline_types import DecodeResult, IngestSummary, StoreBusy
from yakiire.telemetry.privacy import opt_out_reason
from yakiire.telemetry.pseudonym import load_or_create_key
from yakiire.telemetry.receiver_body import BodyStream
from yakiire.telemetry.receiver_guard import (
    API_TOKEN_NAME,
    BIND_ADDRESS,
    COLLECTOR_TOKEN_NAME,
    STATUS_FORBIDDEN,
    RequestHeaders,
    load_or_create_token,
    load_token,
    resolve_bind_host,
)
from yakiire.telemetry.receiver_routes import (
    _INGEST_ROUTES,
    ApiAccess,
    Reply,
    RouterConfig,
    _match,
    _refusal,
    handle,
)
from yakiire.telemetry.receiver_writer import ReceiverWriter
from yakiire.telemetry.rollup import ROLLUP_EVERY_HOURS
from yakiire.telemetry.store import TelemetryStore, open_store

if TYPE_CHECKING:
    from yakiire.telemetry.receiver import LocalServer

__all__ = ["SERVE_COMMAND_NAME", "register_serve_command", "serve_command"]

SERVE_COMMAND_NAME: Final[str] = "serve"
DEFAULT_PORT: Final[int] = 4318
_DEFAULT_ROLLUP_EVERY: Final[str] = f"{ROLLUP_EVERY_HOURS}h"
_INTERVAL: Final[re.Pattern[str]] = re.compile(r"([1-9][0-9]{0,5})([smh])")
_UNIT_MS: Final[dict[str, int]] = {"s": 1000, "m": 60_000, "h": 3_600_000}
_DRAIN_EVERY_SECONDS: Final[float] = 60.0
#: How often the main thread looks for a stop signal.
_POLL_SECONDS: Final[float] = 0.1
#: The variable `_TOKEN_REFERENCE` of `otel-env` expands.
_SHELL_VARIABLE: Final[str] = _TOKEN_REFERENCE.strip("${}")
_READY: Final[str] = "serving; stop with Ctrl-C or SIGTERM"
_PRIMARY_CODE_MASK: Final[int] = 0xFF
_BUSY_CODES: Final[frozenset[int]] = frozenset({sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED})


def _refused_post(method: str, target: str) -> Reply | None:
    """The answer to an ingest post when nothing may be stored; None for any other request.

    OTLP/HTTP tells a sender not to retry a 403. The body is left unread, so the answer closes
    the connection.
    """
    route, _ = _match(target.partition("?")[0], with_api=False)  # the router's own tables
    if method != "POST" or route not in _INGEST_ROUTES:
        return None
    return _refusal(STATUS_FORBIDDEN, "telemetry is switched off; nothing is stored", route)


def _interval_ms(text: str) -> int:
    match = _INTERVAL.fullmatch(text)
    if match is None:
        raise ConfigError("--rollup-every takes a whole number with s, m or h, for example 3h")
    return int(match[1]) * _UNIT_MS[match[2]]


@contextmanager
def _stop_requests() -> Iterator[list[int]]:
    """The stop signals received so far; the earlier handlers come back on the way out.

    A list and not an Event: setting an Event from a handler can deadlock with its own `wait`.
    """
    received: list[int] = []

    def note(number: int, frame: FrameType | None) -> None:
        received.append(number)

    numbers = [signal.SIGINT, signal.SIGTERM]
    if signal.getsignal(signal.SIGHUP) != signal.SIG_IGN:  # `nohup` keeps the server running
        numbers.append(signal.SIGHUP)
    earlier = {number: signal.signal(number, note) for number in numbers}
    try:
        yield received
    finally:
        for number, handler in earlier.items():
            signal.signal(number, handler)


def _ingest_token(
    telemetry_dir: Path, token_file: Path | None, no_token: bool
) -> tuple[bytes | None, Path | None]:
    """The ingest token and its file; neither with `--no-token`. Only the default file is made."""
    if no_token:
        return None, None
    if token_file is not None:
        return load_token(token_file), token_file
    token = load_or_create_token(telemetry_dir, COLLECTOR_TOKEN_NAME)
    return token, telemetry_dir / COLLECTOR_TOKEN_NAME


def _header_lines(token_file: Path) -> list[str]:
    """What to run in the shell of the agent. The token stays in its file: `sh` reads it there.

    A path with characters that drive a terminal is not printed as it is, so it gets no lines.
    """
    path = str(token_file.absolute())
    bare = path.replace("\\", "")  # printable doubles a backslash, which is harmless here
    if printable(bare) != bare:
        return [
            f"the token is in {printable(path)}; no shell lines for a path with control characters"
        ]
    header = f"Authorization={_AUTH_SCHEME} {_TOKEN_REFERENCE}"
    return [
        "to send with the token, run these lines in the shell of the agent:",
        f"read -r {_SHELL_VARIABLE} < {shlex.quote(path)}",
        f'export {_HEADERS_KEY}="{header}"',
    ]


class _DrainStopped(Exception):
    """A stop was asked for, so the drain takes no further batch."""


class _StoppableStore(TelemetryStore):
    """A store that takes no batch once a stop was asked for.

    The drain saves its offsets after each batch, so the next run goes on from there.
    """

    def __init__(self, conn: sqlite3.Connection, *, key: bytes, stop: list[int]) -> None:
        super().__init__(conn, pseudonym_key=key, clock=SystemClock())
        self._stop = stop

    def ingest(self, result: DecodeResult, *, channel: str) -> IngestSummary:
        if self._stop:
            raise _DrainStopped
        return super().ingest(result, channel=channel)


def _drain_until_stopped(where: PipelinePaths, folder: Path, stop: list[int]) -> DrainSummary:
    """What `telemetry ingest --spool` does, ending early when a stop is asked for."""
    key = load_or_create_key(where.telemetry_dir)
    with closing(open_store(where.db)) as conn:
        store = _StoppableStore(conn, key=key, stop=stop)
        return drain_spool(
            folder, where.drain_state, store, clock=SystemClock(), max_batch=DRAIN_MAX_BATCH
        )


class _SpoolDrain:
    """The drain of one spool folder; it asks for consent before every run."""

    def __init__(self, where: PipelinePaths, folder: Path, stop: list[int]) -> None:
        self._where = where
        self._folder = folder
        self._stop = stop
        self._said: str | None = None
        self._due = 0.0

    def run_when_due(self) -> None:
        if time.monotonic() < self._due:
            return
        self._due = time.monotonic() + _DRAIN_EVERY_SECONDS
        refusal = self._refusal()
        if refusal is not None:
            if refusal != self._said:  # one message, not one for every run
                typer.echo(f"spool not drained: {refusal}", err=True)
            self._said = refusal
            return
        self._said = None
        try:
            done = _drain_until_stopped(self._where, self._folder, self._stop)
        except _DrainStopped:
            return
        except Exception as exc:  # the server goes on; the next run tries again
            typer.echo(f"spool drain failed: {type(exc).__name__}", err=True)
            return
        if done.lines_read:
            typer.echo(
                f"drained spool: files {done.files}, lines {done.lines_read}, "
                f"accepted {done.accepted}, duplicate {done.duplicate}, "
                f"rejected {done.rejected}, pending partial bytes {done.pending_partial_bytes}"
            )

    def _refusal(self) -> str | None:
        reason = opt_out_reason(os.environ)
        if reason is not None:
            return f"{reason} is set"
        if read_install_identity(self._where.telemetry_dir) is None:
            return "identity.json does not enable telemetry"
        return None


def _check_spool_dir(folder: Path) -> None:
    """Refuse a folder that is none; say so when it is not there yet (the hook may make it)."""
    if not folder.exists():
        typer.echo(f"the spool folder does not exist yet: {printable(str(folder))}", err=True)
    elif not folder.is_dir():
        raise ConfigError(f"--spool-dir is not a directory: {folder}")


def _start(writer: ReceiverWriter) -> None:
    """Start the writer; a database it cannot open is a typed error and not a traceback."""
    try:
        writer.start()
    except sqlite3.Error as exc:
        code = getattr(exc, "sqlite_errorcode", None)  # not set on an error of the module itself
        if code is not None and code & _PRIMARY_CODE_MASK in _BUSY_CODES:
            raise StoreBusy("the telemetry database is busy") from exc
        raise ConfigError(f"cannot open the telemetry database: {type(exc).__name__}") from exc


def serve_command(
    host: Annotated[
        str, typer.Option("--host", help="127.0.0.1 or localhost; nothing else is served.")
    ] = BIND_ADDRESS,
    port: Annotated[
        int, typer.Option("--port", min=0, max=65535, help="Port to listen on; 0 takes a free one.")
    ] = DEFAULT_PORT,
    token_file: Annotated[
        Path | None,
        typer.Option(
            "--token-file", help="Ingest token file (default: collector.token, made when missing)."
        ),
    ] = None,
    no_token: Annotated[
        bool,
        typer.Option(
            "--no-token", help="Accept telemetry without a token (the API keeps its own)."
        ),
    ] = False,
    spool_dir: Annotated[
        Path | None,
        typer.Option("--spool-dir", help="Also drain this hook spool; needs telemetry enabled."),
    ] = None,
    rollup_every: Annotated[
        str, typer.Option("--rollup-every", help="Time between rollups, such as 3h or 30m.")
    ] = _DEFAULT_ROLLUP_EVERY,
    no_rollup: Annotated[bool, typer.Option("--no-rollup", help="Run no rollup.")] = False,
    api: Annotated[bool, typer.Option("--api", help="Also serve the read API.")] = False,
    home: HomeOption = None,
) -> None:
    """Receive OTLP/JSON on this machine and store it, until Ctrl-C or SIGTERM."""
    from yakiire.telemetry.receiver import LocalServer

    with mapped_errors("serve"), _stop_requests() as stop:
        resolve_bind_host(host)  # a bad host is refused before anything is made
        every_ms = None if no_rollup else _interval_ms(rollup_every)
        if spool_dir is not None:
            _check_spool_dir(spool_dir)
        where = paths(home)
        ingest, ingest_file = _ingest_token(where.telemetry_dir, token_file, no_token)
        access = (
            ApiAccess(load_or_create_token(where.telemetry_dir, API_TOKEN_NAME), where.db)
            if api
            else None
        )

        switched_off = opt_out_reason(os.environ)

        def route(method: str, target: str, headers: RequestHeaders, body: BodyStream) -> Reply:
            refused = None if switched_off is None else _refused_post(method, target)
            return handle(method, target, headers, body, config) if refused is None else refused

        server = LocalServer(route, port=port, host=host)  # no request before `serve_forever`
        server.reclaim_waiting = True  # at the limit a newcomer may take a slot outside the router
        try:
            writer = ReceiverWriter(
                where.db,
                where.telemetry_dir,
                rollup_every_ms=every_ms if switched_off is None else None,
            )
            config = RouterConfig(
                port=server.server_port, ingest_token=ingest, writer=writer, api=access
            )
            _run(
                server,
                writer,
                announce=lambda: _announce(
                    server.server_port, ingest_file, where, api, switched_off
                ),
                drain=None if spool_dir is None else _SpoolDrain(where, spool_dir, stop),
                stop=stop,
            )
        finally:
            server.server_close()


def _run(
    server: LocalServer,
    writer: ReceiverWriter,
    *,
    announce: Callable[[], None],
    drain: _SpoolDrain | None,
    stop: list[int],
) -> None:
    """Serve until a stop is asked for; then close the port first and the writer after it."""
    _start(writer)
    try:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            announce()
            _wait(thread, drain, stop)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()  # no new connection while the writer stops
    finally:
        writer.stop()


def _wait(thread: threading.Thread, drain: _SpoolDrain | None, stop: list[int]) -> None:
    """Drain when it is due until a stop signal; exit 1 when the server ends without one."""
    if drain is not None:
        drain.run_when_due()
    typer.echo(_READY)
    while not stop and thread.is_alive():
        time.sleep(_POLL_SECONDS)
        if drain is not None:
            drain.run_when_due()
    if not stop:
        typer.echo("the server stopped by itself", err=True)
        raise typer.Exit(int(ExitCode.NEGATIVE))


def _announce(
    port: int, ingest_file: Path | None, where: PipelinePaths, api: bool, switched_off: str | None
) -> None:
    base = f"http://{BIND_ADDRESS}:{port}"
    typer.echo(f"listening on {base}")
    if switched_off is not None:
        said = f"{switched_off} is set: nothing will be stored, every ingest post is refused"
        typer.echo(said, err=True)
    if ingest_file is None:
        typer.echo(
            "warning: --no-token: any program on this machine can send telemetry here", err=True
        )
    else:
        for line in _header_lines(ingest_file):
            typer.echo(line)
    if api:
        shown = printable(str(where.telemetry_dir / API_TOKEN_NAME))
        typer.echo(f"read API at {base}/api/v1 with the token in {shown}")


def register_serve_command(target: typer.Typer) -> None:
    """Register `serve` on `target`, or raise `ValueError` when it already has that name."""
    if SERVE_COMMAND_NAME in _existing_names(target):
        raise ValueError(
            f"cannot register the serve command, the target already has: {SERVE_COMMAND_NAME}"
        )
    target.command(SERVE_COMMAND_NAME)(serve_command)
