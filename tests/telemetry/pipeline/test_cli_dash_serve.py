"""`dash serve`: the command, its exit codes, what it prints and what importing it loads.

The running server is the real command in an interpreter of its own, stopped with Ctrl-C.
"""

from __future__ import annotations

import re
import signal
import socket
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final
from urllib.parse import urljoin, urlsplit

import pytest
import typer
from typer.testing import CliRunner

from tests.telemetry.pipeline.support import isolate
from yakiire.dash import cli as dash_cli
from yakiire.telemetry.cli_dash_serve import build_dash_app

LOOPBACK: Final = "127.0.0.1"
TIMEOUT: Final = 60.0
INDEX: Final = b'<a href="health.html">h</a>'
HEALTH: Final = b"<p>health</p>"
URL: Final = re.compile(rf"http://{re.escape(LOOPBACK)}:(\d+)/([A-Za-z0-9_-]+)(/?)")
LAUNCH: Final = (
    "import signal\n"
    "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
    "from yakiire.telemetry.cli_dash_serve import build_dash_app\n"
    "build_dash_app()()\n"
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    isolate(tmp_path, monkeypatch)


def write_site(root: Path) -> Path:
    site = root / "site"
    site.mkdir()
    (site / "index.html").write_bytes(INDEX)
    (site / "health.html").write_bytes(HEALTH)
    return site


@dataclass
class Running:
    url: str
    port: int
    prefix: str
    slash: str
    first_line: str
    output: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    code: list[int] = field(default_factory=list)


@contextmanager
def running(site: Path) -> Iterator[Running]:
    command = [sys.executable, "-I", "-c", LAUNCH, "serve", "--dir", str(site), "--port", "0"]
    child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    watchdog = threading.Timer(TIMEOUT, child.kill)  # a silent child must not hang the test
    watchdog.start()
    try:
        assert child.stdout is not None
        line = child.stdout.readline()
        found = URL.search(line)
        assert found is not None, (line, child.poll())
        run = Running(found[0], int(found[1]), found[2], found[3], line)
        yield run
        child.send_signal(signal.SIGINT)
        output, errors = child.communicate(timeout=TIMEOUT)
        run.output.append(line + output)
        run.errors.append(errors)
        run.code.append(child.returncode)
    finally:
        watchdog.cancel()
        if child.poll() is None:
            child.kill()
            child.communicate()


def fetch(port: int, target: str, method: str = "GET") -> tuple[int, bytes]:
    head = f"{method} {target} HTTP/1.1\r\nHost: {LOOPBACK}:{port}\r\n\r\n"
    data = bytearray()
    with socket.create_connection((LOOPBACK, port), timeout=5) as conn:
        conn.sendall(head.encode("ascii"))
        while chunk := conn.recv(65536):
            data += chunk
    top, _, body = bytes(data).partition(b"\r\n\r\n")
    return int(top.split(b" ")[1]), body


def test_the_printed_url_serves_the_site_and_the_prefix_is_printed_once(tmp_path: Path) -> None:
    with running(write_site(tmp_path)) as run:
        assert run.slash == "/", "without the slash the relative links leave the prefix"
        assert fetch(run.port, urlsplit(run.url).path) == (200, INDEX)
        linked = urlsplit(urljoin(run.url, "health.html")).path
        assert fetch(run.port, linked) == (200, HEALTH)
        assert fetch(run.port, "/")[0] == 404
        assert fetch(run.port, f"/{run.prefix}")[0] == 404
        assert fetch(run.port, urlsplit(run.url).path, "POST")[0] == 405
        assert fetch(run.port, f"/{run.prefix}/../secret")[0] == 404
    output, errors = run.output[0], run.errors[0]
    assert run.code == [0], errors
    assert output == run.first_line, "nothing but the startup line goes to standard output"
    assert (output + errors).count(run.prefix) == 1
    assert "yakiire dash: GET dash 200" in errors
    assert "yakiire dash: POST dash 405" in errors
    assert "Traceback" not in errors


def test_two_runs_use_two_prefixes(tmp_path: Path) -> None:
    site = write_site(tmp_path)
    with running(site) as first:
        pass
    with running(site) as second:
        pass
    assert first.prefix != second.prefix


def serve(*args: str) -> object:
    return CliRunner().invoke(build_dash_app(), ["serve", *args])


def test_a_busy_port_is_a_usage_error_and_prints_no_url(tmp_path: Path) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as holder:
        holder.bind((LOOPBACK, 0))
        holder.listen()
        port = holder.getsockname()[1]
        result = CliRunner().invoke(
            build_dash_app(), ["serve", "--dir", str(write_site(tmp_path)), "--port", str(port)]
        )
    assert result.exit_code == 2, result.output
    assert "already in use" in result.stderr
    assert result.stdout == ""


@pytest.mark.parametrize("name", ["missing", "empty"])
def test_a_folder_without_an_index_is_a_usage_error(tmp_path: Path, name: str) -> None:
    (tmp_path / "empty").mkdir()
    result = CliRunner().invoke(
        build_dash_app(), ["serve", "--dir", str(tmp_path / name), "--port", "0"]
    )
    assert result.exit_code == 2, result.output
    assert result.stdout == ""
    assert result.stderr.strip() != ""
    assert "Traceback" not in result.stderr


def test_the_new_group_holds_build_and_serve_and_the_old_one_only_build() -> None:
    group = typer.main.get_command(build_dash_app())
    commands = getattr(group, "commands", {})
    assert set(commands) == {"build", "serve"}
    options = {name: {o for p in c.params for o in p.opts} for name, c in commands.items()}
    assert options == {"build": {"--out", "--home"}, "serve": {"--dir", "--port"}}
    defaults = {p.name: p.default for p in commands["serve"].params}
    assert defaults["port"] == 8767
    old = typer.main.get_command(dash_cli.dash_app)
    assert set(getattr(old, "commands", {})) == {"build"}


def test_build_in_the_new_group_is_the_build_of_the_dashboard(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        build_dash_app(), ["build", "--out", str(tmp_path / "out"), "--home", str(tmp_path)]
    )
    assert result.exit_code == 2
    assert "no telemetry database" in result.stderr


def _loaded(code: str) -> set[str]:
    script = f"import sys\n{code}\nprint('\\n'.join(sorted(sys.modules)))"
    done = subprocess.run(
        [sys.executable, "-I", "-c", script],
        capture_output=True,
        text=True,
        check=True,
        timeout=TIMEOUT,
    )
    return set(done.stdout.split())


def test_importing_the_command_loads_no_server_module() -> None:
    servers = {"http.server", "socketserver"}
    assert servers <= _loaded("import yakiire.telemetry.receiver"), "the probe sees nothing"
    added = _loaded("import yakiire.telemetry.cli_dash_serve") - _loaded("import typer")
    assert "yakiire.telemetry.cli_dash_serve" in added
    assert added & servers == set()
    assert "yakiire.telemetry.receiver" not in added
    assert "yakiire.cli" not in added
