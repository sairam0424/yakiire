"""`dash serve` still serves a visitor when silent connections take every slot.

The command is real, in an interpreter of its own, and so is the client: the binding of this
package forbids a connect in the test process.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

import pytest

from tests.dash import support
from tests.telemetry.pipeline.test_cli_dash_serve import running, write_site
from yakiire.telemetry.receiver import MAX_IN_FLIGHT

TIMEOUT: Final = 60.0
#: Fills every slot with a silent connection, visits, dials one silent connection again, and so on;
#: it prints each status and whether the oldest connection was closed by the server.
CLIENT: Final = r"""
import socket, sys

port, path, count = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])


def dial():
    return socket.create_connection(("127.0.0.1", port), timeout=4)


silent = [dial() for _ in range(count)]
for _ in range(3):
    with dial() as visit:
        head = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        visit.sendall(head.encode("ascii"))
        answer = b""
        while chunk := visit.recv(65536):
            answer += chunk
    print(answer.split()[1].decode("ascii"), flush=True)
    silent.append(dial())
print(silent[0].recv(1) == b"")
"""


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


def test_dash_serve_gives_a_visitor_a_slot_over_silent_connections(tmp_path: Path) -> None:
    with running(write_site(tmp_path)) as run:
        arguments = [str(run.port), urlsplit(run.url).path, str(MAX_IN_FLIGHT)]
        done = subprocess.run(
            [sys.executable, "-I", "-c", CLIENT, *arguments],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )

    assert done.stdout.split() == ["200", "200", "200", "True"], done.stderr
    assert run.code == [0], run.errors
    assert "connection failed" not in run.errors[0]
    assert "Traceback" not in run.errors[0]
