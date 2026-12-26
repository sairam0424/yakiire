"""`telemetry serve`: the command in its own module, run as a real process on 127.0.0.1.

The server, the writer thread, SQLite, the signals and `sh` are real. A test that serves starts a
fresh interpreter, because signals need a main thread. The only thing the driver changes is how
often the spool is drained.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import shlex
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest
import typer

from tests.telemetry.pipeline.otlp_fixtures import t2_body
from tests.telemetry.pipeline.test_drain import envelope, line_of
from yakiire.core.config import db_path
from yakiire.telemetry.drain import STATE_FILE_NAME

LOOPBACK = "127.0.0.1"
SCHEME = "Bear" + "er"
TIMEOUT = 20.0
READY = "serving; stop with Ctrl-C or SIGTERM"
VARIABLE = "YAKIIRE_TELEMETRY_TOKEN"
NOT_DRAINED = "spool not drained"
_DRIVER = """
import typer
from yakiire.telemetry import cli_serve

cli_serve._DRAIN_EVERY_SECONDS = 0.1
app = typer.Typer()


@app.callback()
def root() -> None:
    pass


cli_serve.register_serve_command(app)
app()
"""


def environment(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    kept = {
        key: value
        for key, value in os.environ.items()
        if key not in {"DO_NOT_TRACK", "YAKIIRE_TELEMETRY"}
    }
    return {**kept, **(extra or {})}


def command(home: Path | str, *options: str) -> list[str]:
    return [sys.executable, "-c", _DRIVER, "serve", "--port", "0", "--home", str(home), *options]


def run_serve(home: Path, *options: str) -> subprocess.CompletedProcess[str]:
    """A start that is expected to end by itself; a server that stays up fails on the timeout."""
    return subprocess.run(
        command(home, *options),
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        env=environment(),
        check=False,
    )


def wait_until(condition: Callable[[], bool]) -> None:
    end = time.monotonic() + TIMEOUT
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.02)


@dataclass(frozen=True)
class Served:
    process: subprocess.Popen[bytes]
    out_file: Path
    err_file: Path

    @property
    def out(self) -> str:
        return self.out_file.read_text(encoding="utf-8")

    @property
    def err(self) -> str:
        return self.err_file.read_text(encoding="utf-8")

    @property
    def port(self) -> int:
        found = re.search(r"listening on http://127\.0\.0\.1:(\d+)", self.out)
        assert found is not None, self.out
        return int(found.group(1))

    def stop(self, number: int = signal.SIGTERM) -> int:
        self.process.send_signal(number)
        return self.process.wait(TIMEOUT)


@contextmanager
def serving(
    logs: Path,
    home: Path | str,
    *options: str,
    env: Mapping[str, str] | None = None,
) -> Iterator[Served]:
    out_file, err_file = logs / "stdout.txt", logs / "stderr.txt"
    with out_file.open("wb") as out, err_file.open("wb") as err:
        process = subprocess.Popen(
            command(home, *options), stdout=out, stderr=err, env=environment(env), cwd=logs
        )
    served = Served(process, out_file, err_file)
    try:
        wait_until(lambda: READY in served.out or process.poll() is not None)
        assert process.poll() is None, served.err
        yield served
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(TIMEOUT)


def request(port: int, method: str, path: str, *, credential: bytes | None = None) -> int:
    headers = {"Content-Type": "application/json"} if method == "POST" else {}
    if credential is not None:
        headers["Authorization"] = f"{SCHEME} {credential.decode('ascii')}"
    body = json.dumps(t2_body()).encode() if method == "POST" else None
    with closing(http.client.HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)) as conn:
        conn.request(method, path, body=body, headers=headers)
        return conn.getresponse().status


def token_of(home: Path, name: str) -> bytes:
    return (home / "telemetry" / name).read_bytes().removesuffix(b"\n")


def batches(home: Path) -> int:
    with closing(sqlite3.connect(db_path(home))) as conn:
        return int(conn.execute("SELECT count(*) FROM tel_batch").fetchone()[0])


# --- refusals -----------------------------------------------------------------------------------


def assert_refused(done: subprocess.CompletedProcess[str], needle: str) -> None:
    assert done.returncode == 2, done.stderr
    assert needle in done.stderr
    assert done.stdout == ""
    assert "Traceback" not in done.stderr


@pytest.mark.parametrize("host", ["0.0.0.0", "::1", "example.com"])
def test_a_host_other_than_loopback_is_exit_2_and_makes_nothing(tmp_path: Path, host: str) -> None:
    home = tmp_path / "home"

    assert_refused(run_serve(home, "--host", host), "127.0.0.1 or localhost")

    assert not home.exists()


def test_a_busy_port_is_exit_2(tmp_path: Path) -> None:
    with closing(socket.socket()) as taken:
        taken.bind((LOOPBACK, 0))
        taken.listen()
        port = taken.getsockname()[1]

        done = run_serve(tmp_path / "home", "--port", str(port))

    assert_refused(done, "already in use")
    assert not db_path(tmp_path / "home").exists()


@pytest.mark.parametrize(
    ("content", "mode"),
    [(None, 0o600), ("x" * 40, 0o644), ("short", 0o600)],
    ids=["missing", "readable-by-others", "too-short"],
)
def test_a_bad_token_file_is_exit_2(tmp_path: Path, content: str | None, mode: int) -> None:
    target = tmp_path / "mine.token"
    if content is not None:
        target.write_text(content, encoding="ascii")
        target.chmod(mode)

    done = run_serve(tmp_path / "home", "--token-file", str(target))

    assert_refused(done, "mine.token")


@pytest.mark.parametrize("every", ["3", "0h", "1d", "h"])
def test_a_bad_rollup_interval_is_exit_2(tmp_path: Path, every: str) -> None:
    assert_refused(run_serve(tmp_path / "home", "--rollup-every", every), "--rollup-every")


# --- tokens and stopping ------------------------------------------------------------------------


def test_tokens_are_created_0600_required_and_never_printed(tmp_path: Path) -> None:
    home = tmp_path / "home"

    with serving(tmp_path, home, "--api") as served:
        ingest, read = token_of(home, "collector.token"), token_of(home, "api.token")
        statuses = [
            request(served.port, "POST", "/v1/logs"),
            request(served.port, "POST", "/v1/logs", credential=ingest),
            request(served.port, "GET", "/api/v1/health"),
            request(served.port, "GET", "/api/v1/health", credential=ingest),
            request(served.port, "GET", "/api/v1/health", credential=read),
        ]
        assert served.stop() == 0

    assert statuses == [401, 200, 401, 403, 200]
    for name in ("collector.token", "api.token"):
        assert stat.S_IMODE((home / "telemetry" / name).stat().st_mode) == 0o600
    printed = served.out + served.err
    assert ingest.decode() not in printed
    assert read.decode() not in printed
    assert "warning" not in served.err


def test_a_token_file_of_your_own_is_the_ingest_token(tmp_path: Path) -> None:
    own = tmp_path / "mine.token"
    value = os.urandom(24).hex().encode()
    own.write_bytes(value + b"\n")
    own.chmod(0o600)

    with serving(tmp_path, tmp_path / "home", "--token-file", str(own), "--no-rollup") as served:
        assert request(served.port, "POST", "/v1/logs", credential=value) == 200
        assert request(served.port, "GET", "/api/v1/health") == 404  # no --api
        assert str(own) in served.out

    assert not (tmp_path / "home" / "telemetry" / "collector.token").exists()


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT], ids=["term", "int"])
def test_a_signal_exits_0_after_an_accepted_request_is_committed(
    tmp_path: Path, number: int
) -> None:
    home = tmp_path / "home"

    with serving(tmp_path, home) as served:
        port = served.port
        assert (
            request(port, "POST", "/v1/logs", credential=token_of(home, "collector.token")) == 200
        )
        assert served.stop(number) == 0

    assert batches(home) == 1
    assert "Traceback" not in served.err
    with pytest.raises(OSError), contextlib.closing(socket.create_connection((LOOPBACK, port), 2)):
        pass  # the port is closed


def test_no_token_opens_ingest_only_and_warns_on_every_start(tmp_path: Path) -> None:
    home = tmp_path / "home"

    for _start in range(2):
        with serving(tmp_path, home, "--no-token", "--api") as served:
            assert request(served.port, "POST", "/v1/logs") == 200
            assert request(served.port, "GET", "/api/v1/health") == 401
            assert served.stop() == 0
        assert served.err.count("warning: --no-token") == 1
        assert "OTEL_EXPORTER_OTLP_HEADERS" not in served.out

    assert (home / "telemetry" / "api.token").is_file()


# --- the printed shell lines --------------------------------------------------------------------


def test_the_printed_lines_set_the_header_from_the_file_with_the_path_quoted(
    tmp_path: Path,
) -> None:
    name = 'a b\'c "d" $(touch pwned)'
    token_file = tmp_path / name / "telemetry" / "collector.token"

    with serving(tmp_path, name) as served:  # a relative --home
        lines = served.out.splitlines()
        secret = token_of(tmp_path / name, "collector.token").decode()

    load = next(line for line in lines if line.startswith("read "))
    export = next(line for line in lines if line.startswith("export "))
    assert shlex.split(load) == ["read", "-r", VARIABLE, "<", str(token_file)]
    assert export == f'export OTEL_EXPORTER_OTLP_HEADERS="Authorization={SCHEME} ${{{VARIABLE}}}"'
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    done = subprocess.run(
        ["sh", "-c", f'{load}\n{export}\nprintf %s "$OTEL_EXPORTER_OTLP_HEADERS"'],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        cwd=elsewhere,
        check=True,
    )
    assert done.stdout == f"Authorization={SCHEME} {secret}"
    assert list(tmp_path.rglob("pwned")) == []


def test_a_path_with_a_control_character_is_never_printed_raw(tmp_path: Path) -> None:
    with serving(tmp_path, tmp_path / "bad\x1b[31mhome") as served:
        printed = served.out + served.err

    assert "\x1b" not in printed
    assert "read -r" not in printed
    assert "bad\\x1b[31mhome" in printed


# --- the spool ----------------------------------------------------------------------------------


def spooled(home: Path, *, identity: bool | None) -> Path:
    """A home whose spool holds one line, with `identity.json` saying `identity` (None: none)."""
    telemetry = home / "telemetry"
    (telemetry / "spool").mkdir(parents=True)
    if identity is not None:
        write_identity(home, enabled=identity)
    spool = telemetry / "spool" / "day.jsonl"
    spool.write_bytes(line_of(envelope(1)))
    return spool


def write_identity(home: Path, *, enabled: bool) -> None:
    text = json.dumps({"enabled": enabled, "user_ref": "ur-3", "endpoint": "http://192.0.2.1"})
    (home / "telemetry" / "identity.json").write_text(text, encoding="utf-8")


def add_line(spool: Path, number: int) -> None:
    with spool.open("ab") as handle:
        handle.write(line_of(envelope(number)))


def test_with_consent_the_spool_is_drained_at_start_and_while_serving(tmp_path: Path) -> None:
    home = tmp_path / "home"
    spool = spooled(home, identity=True)
    state = home / "telemetry" / STATE_FILE_NAME

    with serving(tmp_path, home, "--spool-dir", str(spool.parent)) as served:
        assert batches(home) == 1  # drained before the ready line
        add_line(spool, 2)
        wait_until(lambda: batches(home) == 2)

        write_identity(home, enabled=False)  # consent withdrawn while serving
        wait_until(lambda: NOT_DRAINED in served.err)
        before = state.read_bytes()
        add_line(spool, 3)
        time.sleep(0.5)  # several drain ticks
        assert (batches(home), state.read_bytes()) == (2, before)
        assert served.err.count(NOT_DRAINED) == 1
        assert served.stop() == 0


@pytest.mark.parametrize(
    ("env", "identity"),
    [
        ({"DO_NOT_TRACK": "1"}, True),
        ({"YAKIIRE_TELEMETRY": "off"}, True),
        ({}, False),
        ({}, None),
    ],
    ids=["do-not-track", "telemetry-off", "enabled-false", "no-identity"],
)
def test_without_consent_the_spool_is_not_drained(
    tmp_path: Path, env: dict[str, str], identity: bool | None
) -> None:
    home = tmp_path / "home"
    spool = spooled(home, identity=identity)

    with serving(tmp_path, home, "--spool-dir", str(spool.parent), env=env) as served:
        time.sleep(0.5)
        assert served.stop() == 0

    assert not (home / "telemetry" / STATE_FILE_NAME).exists()
    assert batches(home) == 0
    assert served.err.count(NOT_DRAINED) == 1


# --- import and registration --------------------------------------------------------------------


def test_importing_the_module_loads_no_server_library() -> None:
    probe = (
        "import sys, yakiire.telemetry.cli_serve\n"
        "print(sorted({'http.server', 'socketserver', 'yakiire.telemetry.receiver'}"
        " & set(sys.modules)))"
    )

    done = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, timeout=TIMEOUT, check=True
    )

    assert done.stdout == "[]\n"


def mine() -> None:
    """A command that is already there."""


@pytest.mark.parametrize("kind", ["command", "group"])
def test_registration_refuses_a_name_clash_and_registers_nothing(kind: str) -> None:
    from yakiire.telemetry.cli_serve import register_serve_command

    target = typer.Typer()
    if kind == "command":
        target.command("serve")(mine)
    else:
        target.add_typer(typer.Typer(), name="serve")
    before = (list(target.registered_commands), list(target.registered_groups))

    with pytest.raises(ValueError, match="serve"):
        register_serve_command(target)

    assert (target.registered_commands, target.registered_groups) == before


def test_registration_binds_serve_once(tmp_path: Path) -> None:
    from yakiire.telemetry.cli_serve import register_serve_command

    target = typer.Typer()

    register_serve_command(target)

    assert [command.name for command in target.registered_commands] == ["serve"]
    with pytest.raises(ValueError, match="serve"):
        register_serve_command(target)


# --- stopping: during a drain, and with SIGHUP --------------------------------------------------


def driver(prelude: str) -> str:
    """The driver with `prelude` run before the command."""
    return _DRIVER.replace("\napp()\n", f"\n{prelude}\napp()\n")


def run_driver(prelude: str, home: Path, *options: str) -> subprocess.CompletedProcess[str]:
    """A start of the driver with `prelude` that is expected to end by itself."""
    return subprocess.run(
        [sys.executable, "-c", driver(prelude), "serve", "--home", str(home), *options],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        env=environment(),
        check=False,
    )


@contextmanager
def started(logs: Path, prelude: str, home: Path, *options: str) -> Iterator[Served]:
    """A server started with `prelude`; unlike `serving` it does not wait for the ready line."""
    out_file, err_file = logs / "stdout.txt", logs / "stderr.txt"
    with out_file.open("wb") as out, err_file.open("wb") as err:
        process = subprocess.Popen(
            [sys.executable, "-c", driver(prelude), "serve", "--home", str(home), *options],
            stdout=out,
            stderr=err,
            env=environment(),
            cwd=logs,
        )
    try:
        yield Served(process, out_file, err_file)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(TIMEOUT)


def test_a_stop_during_a_drain_is_acted_on_between_batches(tmp_path: Path) -> None:
    home = tmp_path / "home"
    spool = spooled(home, identity=True)
    lines = 3000
    with spool.open("ab") as handle:
        handle.writelines(line_of(envelope(number)) for number in range(2, lines + 1))
    state = home / "telemetry" / STATE_FILE_NAME
    one_line_batches = "cli_serve.DRAIN_MAX_BATCH = 1"

    with started(
        tmp_path, one_line_batches, home, "--port", "0", "--spool-dir", str(spool.parent)
    ) as served:
        wait_until(state.exists)  # the first drain has committed a batch
        assert served.stop() == 0

    assert 0 < batches(home) < lines
    assert "Traceback" not in served.err
    assert "spool drain failed" not in served.err


def test_sighup_stops_the_server_like_sigterm(tmp_path: Path) -> None:
    home = tmp_path / "home"

    with serving(tmp_path, home) as served:
        credential = token_of(home, "collector.token")
        assert request(served.port, "POST", "/v1/logs", credential=credential) == 200
        assert served.stop(signal.SIGHUP) == 0

    assert batches(home) == 1
    assert "Traceback" not in served.err


def test_an_ignored_sighup_stays_ignored(tmp_path: Path) -> None:
    ignore = "import signal\nsignal.signal(signal.SIGHUP, signal.SIG_IGN)"  # what nohup does

    with started(tmp_path, ignore, tmp_path / "home", "--port", "0") as served:
        wait_until(lambda: READY in served.out)
        served.process.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        assert served.process.poll() is None
        assert served.stop() == 0


# --- a start that cannot work -------------------------------------------------------------------


def test_a_spool_dir_that_is_a_file_is_exit_2_and_makes_nothing(tmp_path: Path) -> None:
    wrong = tmp_path / "day.jsonl"
    wrong.write_bytes(b"")
    home = tmp_path / "home"

    assert_refused(run_serve(home, "--spool-dir", str(wrong)), "--spool-dir is not a directory")

    assert not home.exists()


def test_a_spool_dir_that_is_not_there_yet_is_said_once(tmp_path: Path) -> None:
    home = tmp_path / "home"
    spool = spooled(home, identity=True)
    later = tmp_path / "later"

    with serving(tmp_path, home, "--spool-dir", str(later)) as served:
        time.sleep(0.5)  # several drain ticks
        assert served.err.count("the spool folder does not exist yet") == 1
        later.mkdir()
        (later / "day.jsonl").write_bytes(spool.read_bytes())
        wait_until(lambda: "drained spool" in served.out)
        assert served.stop() == 0

    assert batches(home) == 1


def test_a_file_that_is_no_database_is_exit_2_without_a_traceback(tmp_path: Path) -> None:
    home = tmp_path / "home"
    db_path(home).parent.mkdir(parents=True)
    db_path(home).write_bytes(b"this is not a database\n" * 100)

    done = run_serve(home)

    assert_refused(done, "cannot open the telemetry database: DatabaseError")


def test_a_locked_database_is_exit_1_without_a_traceback(tmp_path: Path) -> None:
    home = tmp_path / "home"
    db_path(home).parent.mkdir(parents=True)

    with closing(sqlite3.connect(db_path(home))) as holder:
        holder.execute("CREATE TABLE held (x)")
        holder.commit()
        holder.execute("BEGIN EXCLUSIVE")
        done = run_serve(home)

    assert done.returncode == 1, done.stderr
    assert "the database is busy" in done.stderr
    assert "Traceback" not in done.stderr


# --- what the options reach ---------------------------------------------------------------------

_SEE_INTERVAL = """
class Seen(cli_serve.ReceiverWriter):
    def __init__(self, db_path, telemetry_dir, *, rollup_every_ms):
        print("rollup_every_ms", rollup_every_ms, flush=True)
        super().__init__(db_path, telemetry_dir, rollup_every_ms=rollup_every_ms)


cli_serve.ReceiverWriter = Seen
"""
_SEE_PORT = """
from yakiire.telemetry import receiver


class Seen(receiver.LocalServer):
    def __init__(self, router, *, port, host):
        print("port asked", port, flush=True)
        super().__init__(router, port=0, host=host)  # the real default may be taken here


receiver.LocalServer = Seen
"""
_STOPS_BY_ITSELF = """
import threading
from yakiire.telemetry import receiver


class Stops(receiver.LocalServer):
    def serve_forever(self, poll_interval=0.5):
        threading.Timer(0.5, self.shutdown).start()
        super().serve_forever(0.05)


receiver.LocalServer = Stops
"""


@pytest.mark.parametrize(
    ("options", "interval"),
    [
        ((), "10800000"),
        (("--rollup-every", "30m"), "1800000"),
        (("--no-rollup",), "None"),
        (("--no-rollup", "--rollup-every", "30m"), "None"),
    ],
    ids=["default-3h", "30m", "no-rollup", "no-rollup-wins"],
)
def test_the_rollup_interval_reaches_the_writer(
    tmp_path: Path, options: tuple[str, ...], interval: str
) -> None:
    with started(tmp_path, _SEE_INTERVAL, tmp_path / "home", "--port", "0", *options) as served:
        wait_until(lambda: READY in served.out)
        assert served.stop() == 0

    assert f"rollup_every_ms {interval}\n" in served.out


def test_the_default_port_is_the_otlp_http_port(tmp_path: Path) -> None:
    with started(tmp_path, _SEE_PORT, tmp_path / "home") as served:
        wait_until(lambda: READY in served.out)
        assert served.stop() == 0

    assert "port asked 4318\n" in served.out


def test_a_server_that_stops_by_itself_is_exit_1(tmp_path: Path) -> None:
    done = run_driver(_STOPS_BY_ITSELF, tmp_path / "home", "--port", "0")

    assert done.returncode == 1, done.stderr
    assert "the server stopped by itself" in done.stderr
    assert "Traceback" not in done.stderr
