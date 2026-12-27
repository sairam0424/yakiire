"""The listening module over real sockets on 127.0.0.1: the server, its limits and what it logs.

The server, the router, the writer thread and SQLite are real. Where a test needs a router of its
own (a slow one, a broken one) it is a plain function, the thing the server takes.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import secrets
import socket
import socketserver
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.pipeline.otlp_fixtures import t2_body
from yakiire.core.errors import ConfigError
from yakiire.telemetry.receiver import LocalServer, Router
from yakiire.telemetry.receiver_routes import Reply, RouterConfig, handle
from yakiire.telemetry.receiver_writer import ReceiverWriter

LOOPBACK = "127.0.0.1"
SCHEME = "Bear" + "er"
TIMEOUT = 5.0


def reply(status: int = 200, *extra: tuple[str, str], route: str = "healthz") -> Reply:
    return Reply(status, (("Content-Length", "2"), *extra), b"{}", route)


class Recorder:
    """A router that answers 200 and remembers what it was asked."""

    def __init__(self) -> None:
        self.seen: list[str] = []

    def __call__(self, method: str, target: str, headers: Any, stream: Any) -> Reply:
        self.seen.append(target)
        return reply()


@contextmanager
def serving(router: Router, **options: Any) -> Iterator[LocalServer]:
    server = LocalServer(router, port=0, **options)
    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(TIMEOUT)


def connect(server: LocalServer) -> socket.socket:
    return socket.create_connection((LOOPBACK, server.server_port), timeout=TIMEOUT)


def read_all(conn: socket.socket) -> bytes:
    """Everything up to the server's close; a reset is an error."""
    data = bytearray()
    while chunk := conn.recv(65536):
        data += chunk
    return bytes(data)


def exchange(server: LocalServer, payload: bytes) -> bytes:
    with connect(server) as conn:
        conn.sendall(payload)
        return read_all(conn)


def request(
    server: LocalServer,
    method: str,
    path: str,
    *headers: str,
    body: bytes = b"",
    close: bool = True,
) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {LOOPBACK}:{server.server_port}", *headers]
    if body:
        lines += ["Content-Type: application/json", f"Content-Length: {len(body)}"]
    if close:
        lines.append("Connection: close")
    return "\r\n".join([*lines, "", ""]).encode("latin-1") + body


def drip(conn: socket.socket, seconds: float = 3.0) -> bytes:
    """Send one byte at a time, each well inside any per-read timeout, until the server closes."""
    conn.settimeout(0.05)
    answer = bytearray()
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            chunk = conn.recv(4096)
        except TimeoutError:
            with contextlib.suppress(OSError):
                conn.sendall(b"a")
            continue
        if not chunk:
            return bytes(answer)
        answer += chunk
    raise AssertionError("the server did not close")


@dataclass
class Stack:
    server: LocalServer
    db_path: Path
    ingest: bytes

    def batches(self) -> int:
        with closing(sqlite3.connect(self.db_path)) as conn:
            return int(conn.execute("SELECT count(*) FROM tel_batch").fetchone()[0])

    def post(self, body: bytes, *, authorised: bool) -> tuple[int, bytes]:
        headers = {"Content-Type": "application/json"}
        if authorised:
            headers["Authorization"] = f"{SCHEME} {self.ingest.decode('ascii')}"
        conn = http.client.HTTPConnection(LOOPBACK, self.server.server_port, timeout=TIMEOUT)
        with closing(conn):
            conn.request("POST", "/v1/logs", body=body, headers=headers)
            answer = conn.getresponse()
            return answer.status, answer.read()


@contextmanager
def receiving(tmp_path: Path, **options: Any) -> Iterator[Stack]:
    db_path = tmp_path / "yakiire.db"
    writer = ReceiverWriter(db_path, tmp_path / "telemetry", rollup_every_ms=None)
    writer.start()
    ingest = secrets.token_urlsafe(32).encode("ascii")

    def router(method: str, target: str, headers: Any, stream: Any) -> Reply:
        config = RouterConfig(port=server.server_port, ingest_token=ingest, writer=writer)
        return handle(method, target, headers, stream, config)

    try:
        with serving(router, **options) as server:
            yield Stack(server, db_path, ingest)
    finally:
        writer.stop()


def test_t2_is_stored_with_the_token_and_refused_without_it(tmp_path: Path) -> None:
    body = json.dumps(t2_body()).encode()
    with receiving(tmp_path) as stack:
        status, _ = stack.post(body, authorised=False)
        assert (status, stack.batches()) == (401, 0)
        status, answer = stack.post(body, authorised=True)
        assert (status, answer, stack.batches()) == (200, b"{}", 1)


def test_a_refusal_before_the_body_is_read_still_reaches_the_sender(tmp_path: Path) -> None:
    with receiving(tmp_path) as stack:
        sent = request(stack.server, "POST", "/v1/logs", body=b"x" * 1_000_000)
        answer = exchange(stack.server, sent)
    assert answer.startswith(b"HTTP/1.1 401 ")


def test_a_second_server_on_the_same_port_is_refused() -> None:
    with serving(Recorder()) as server:
        with pytest.raises(ConfigError, match="EADDRINUSE") as caught:
            LocalServer(Recorder(), port=server.server_port)
        assert str(server.server_port) in str(caught.value)
    assert caught.value.exit_code == 2


def test_the_listening_socket_is_ipv4_on_loopback_and_shares_its_port_with_nobody() -> None:
    with serving(Recorder()) as server:
        listening = server.socket
        assert listening.family == socket.AF_INET
        assert listening.getsockname()[0] == LOOPBACK
        assert listening.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT) == 0
        assert listening.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) != 0


def test_binding_makes_no_name_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    def lookup(name: str = "") -> str:
        raise AssertionError("a name lookup")

    monkeypatch.setattr(socket, "getfqdn", lookup)
    with serving(Recorder()) as server:
        assert server.server_name == LOOPBACK


def test_only_a_loopback_host_can_be_bound() -> None:
    with pytest.raises(ConfigError):
        LocalServer(Recorder(), port=0, host="0.0.0.0")


def test_a_connection_over_the_limit_reads_503_and_the_slot_comes_back() -> None:
    inside, leave = threading.Event(), threading.Event()

    def slow(method: str, target: str, headers: Any, stream: Any) -> Reply:
        inside.set()
        leave.wait(TIMEOUT)
        return reply()

    with serving(slow, max_in_flight=1) as server:
        assert server.request_queue_size > 1
        with connect(server) as first:
            first.sendall(request(server, "GET", "/healthz"))
            assert inside.wait(TIMEOUT)
            # The server never reads this body: closing on it unread would reset the sender.
            sent = request(server, "POST", "/v1/logs", body=b"x" * 200_000)
            refused = exchange(server, sent)
            leave.set()
            assert read_all(first).startswith(b"HTTP/1.1 200 ")
        assert refused.startswith(b"HTTP/1.1 503 ")
        assert b"\r\nRetry-After: " in refused
        assert b"\r\nConnection: close\r\n" in refused
        end = time.monotonic() + TIMEOUT
        while not exchange(server, request(server, "GET", "/")).startswith(b"HTTP/1.1 200 "):
            assert time.monotonic() < end
            time.sleep(0.02)


def test_a_thread_that_cannot_start_gives_its_slot_back(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(self: object, sock: object, address: object) -> None:
        raise RuntimeError("no thread")

    server = LocalServer(Recorder(), port=0, max_in_flight=1)
    try:
        monkeypatch.setattr(socketserver.ThreadingMixIn, "process_request", refuse)
        with socket.socket() as unused:
            for _ in range(2):
                with pytest.raises(RuntimeError):
                    server.process_request(unused, (LOOPBACK, 0))
    finally:
        server.server_close()


@pytest.mark.parametrize("start", [b"GET /", b"GET /healthz HTTP/1.1\r\nX-Slow: "])
def test_the_head_has_one_total_deadline(start: bytes) -> None:
    recorder = Recorder()
    with serving(recorder, header_seconds=0.4) as server, connect(server) as conn:
        conn.sendall(start)
        assert drip(conn) == b""
    assert recorder.seen == []


def test_the_body_has_one_total_deadline(tmp_path: Path) -> None:
    with receiving(tmp_path, body_seconds=0.4) as stack, connect(stack.server) as conn:
        conn.sendall(
            request(
                stack.server,
                "POST",
                "/v1/logs",
                f"Authorization: {SCHEME} {stack.ingest.decode('ascii')}",
                "Content-Type: application/json",
                "Content-Length: 1000",
            )
        )
        answer = drip(conn)
        assert stack.batches() == 0
    assert answer.startswith(b"HTTP/1.1 408 ")
    assert b"\r\nConnection: close\r\n" in answer


@pytest.mark.parametrize(
    ("path", "headers"),
    [
        ("/", [f"X-H{number}: 1" for number in range(90)]),
        ("/", ["X-Big: " + "a" * 20_000]),
        ("/" + "a" * 20_000, []),
    ],
    ids=["count", "size", "request line"],
)
def test_a_head_over_the_caps_is_431(path: str, headers: list[str]) -> None:
    recorder = Recorder()
    with serving(recorder) as server:
        answer = exchange(server, request(server, "GET", path, *headers))
        fits = [f"X-H{number}: 1" for number in range(40)]
        assert exchange(server, request(server, "GET", "/", *fits)).startswith(b"HTTP/1.1 200 ")
    assert answer.startswith(b"HTTP/1.1 431 ")
    assert recorder.seen == ["/"]


def test_a_malformed_header_line_is_400_before_the_router_sees_anything() -> None:
    recorder = Recorder()
    with serving(recorder) as server:
        # The bad line hides the Origin header after it from every guard.
        sent = request(server, "GET", "/healthz", "this is no header", "Origin: https://x.example")
        answer = exchange(server, sent)
    assert answer.startswith(b"HTTP/1.1 400 ")
    assert b"\r\nConnection: close\r\n" in answer
    assert recorder.seen == []


@pytest.mark.parametrize(
    "line",
    ["GET /{0} HTTP/{0}", "{0}", "BREW /{0}"],
    ids=["version", "one word", "two words"],
)
def test_a_request_line_the_library_refuses_is_answered_without_its_text(
    line: str, capsys: pytest.CaptureFixture[str]
) -> None:
    canary = "canary-" + secrets.token_hex(8)
    recorder = Recorder()
    with serving(recorder) as server:
        answer = exchange(server, f"{line.format(canary)}\r\n\r\n".encode("ascii"))
    assert answer.startswith(b"HTTP/1.1 400 ")
    assert canary.encode() not in answer
    assert canary not in capsys.readouterr().err
    assert recorder.seen == []


@pytest.mark.parametrize(
    ("sent", "logged"), [("GET", "GET"), ("DELETE", "DELETE"), ("BREW", "OTHER")]
)
def test_a_log_line_holds_the_method_the_label_and_the_status(
    sent: str, logged: str, capsys: pytest.CaptureFixture[str]
) -> None:
    canary = "canary-" + secrets.token_hex(8)
    with serving(Recorder()) as server:
        head = request(server, sent, f"/{canary}?q={canary}", f"X-Note: {canary}")
        exchange(server, head)
    assert capsys.readouterr().err == f"yakiire receiver: {logged} healthz 200\n"


def test_a_fault_of_the_router_is_500_and_names_only_its_class(
    capsys: pytest.CaptureFixture[str],
) -> None:
    canary = "canary-" + secrets.token_hex(8)
    lines: list[str] = []

    def broken(method: str, target: str, headers: Any, stream: Any) -> Reply:
        raise RuntimeError(canary)

    with serving(broken, report=lines.append) as server:
        answer = exchange(server, request(server, "GET", f"/{canary}", close=False))
    assert answer.startswith(b"HTTP/1.1 500 ")
    assert canary.encode() not in answer
    assert lines == ["handler failed: RuntimeError", "GET unknown 500"]
    assert capsys.readouterr().err == ""


def test_a_fault_outside_the_router_prints_no_traceback(
    capsys: pytest.CaptureFixture[str],
) -> None:
    lines: list[str] = []

    def unsendable(method: str, target: str, headers: Any, stream: Any) -> Reply:
        return reply(200, ("X-Bad", "\u0100"))

    with serving(unsendable, report=lines.append) as server:
        exchange(server, request(server, "GET", "/"))
    assert lines == ["connection failed: UnicodeEncodeError"]
    assert capsys.readouterr().err == ""


def test_a_reply_that_says_connection_close_closes_the_connection() -> None:
    def refusing(method: str, target: str, headers: Any, stream: Any) -> Reply:
        return reply(404, ("Connection", "close"))

    with serving(refusing) as server:
        started = time.monotonic()
        answer = exchange(server, request(server, "GET", "/", close=False))
        assert time.monotonic() - started < 2
    assert answer.startswith(b"HTTP/1.1 404 ")
    assert b"\r\nServer:" not in answer


def test_a_connection_is_kept_and_each_request_has_its_own_deadline() -> None:
    with serving(Recorder(), header_seconds=0.6) as server:
        conn = http.client.HTTPConnection(LOOPBACK, server.server_port, timeout=TIMEOUT)
        with closing(conn):
            used = set()
            for _ in range(3):
                conn.request("GET", "/healthz")
                answer = conn.getresponse()
                assert (answer.status, answer.read()) == (200, b"{}")
                used.add(conn.sock.getsockname())
                time.sleep(0.35)
    assert len(used) == 1


def test_a_head_request_gets_the_headers_and_no_body() -> None:
    with serving(Recorder()) as server:
        answer = exchange(server, request(server, "HEAD", "/healthz"))
    assert b"\r\nContent-Length: 2\r\n" in answer
    assert answer.endswith(b"\r\n\r\n")
