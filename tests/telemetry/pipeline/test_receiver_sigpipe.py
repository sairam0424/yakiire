"""A write to a closed pipe or socket must not end a server, whatever SIGPIPE was set to before.

`yakiire.cli.main` sets SIGPIPE back to the system default so that `yakiire ... | head` ends
quietly. Under that setting a write to a closed socket kills the whole process. Each case runs in
an interpreter of its own, so a failure is the death of that interpreter and not of the test run.
"""

from __future__ import annotations

import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no SIGPIPE")

_SERVER = """
import os, signal, socket, struct, sys, threading, time
from yakiire.telemetry.receiver import LocalServer
from yakiire.telemetry.receiver_routes import ROUTE_UNKNOWN, Reply

signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # what `yakiire.cli.main` does first
answered = threading.Event()

def router(method, target, headers, body):
    time.sleep(0.2)
    answered.set()
    return Reply(200, (), b"x" * 200_000, ROUTE_UNKNOWN)

server = LocalServer(router, port=0)
threading.Thread(target=server.serve_forever, daemon=True).start()

def ask():
    client = socket.create_connection(("127.0.0.1", server.server_port))
    client.sendall(b"GET /healthz HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n")
    return client
"""

_CLIENT_LEAVES = (
    _SERVER
    + """
client = ask()
client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
client.close()  # gone before the answer is written
assert answered.wait(30)
time.sleep(0.5)
print("survived")
"""
)

_LOG_PIPE_CLOSED = (
    _SERVER
    + """
reading, writing = os.pipe()
os.close(reading)
os.dup2(writing, 2)  # whoever read the server's stderr is gone
client = ask()
assert client.recv(12) == b"HTTP/1.1 200"
time.sleep(0.5)
# the interpreter's own flush at exit would end it 120: not what is under test
os.dup2(os.open(os.devnull, os.O_WRONLY), 2)
print("survived")
"""
)


@pytest.mark.parametrize("program", [_CLIENT_LEAVES, _LOG_PIPE_CLOSED], ids=["client", "log-pipe"])
def test_a_closed_other_end_does_not_end_the_server(program: str) -> None:
    done = subprocess.run(
        [sys.executable, "-c", program], capture_output=True, text=True, timeout=60, check=False
    )
    assert (done.returncode, done.stdout) == (0, "survived\n"), done.stderr
