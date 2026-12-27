"""The listener against a hostile local program: its limits, its deadlines and what it gives away.

The server, the router, the writer thread and SQLite are real, over real sockets on 127.0.0.1, with
a small limit and short deadlines injected. The sender misbehaves; nothing of the tool is replaced.
"""

from __future__ import annotations

import http.client
import json
import secrets
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.otlp_fixtures import SENTINEL, t2_body
from tests.telemetry.pipeline.test_receiver_http import (
    LOOPBACK,
    SCHEME,
    TIMEOUT,
    Recorder,
    Stack,
    connect,
    drip,
    exchange,
    read_all,
    receiving,
    reply,
    request,
    serving,
)
from yakiire.telemetry.receiver import MAX_IN_FLIGHT
from yakiire.telemetry.receiver_routes import Reply

#: More than the server holds: sixteen slots by default, two here.
FLOOD = 300


def auth_line(stack: Stack) -> str:
    return f"Authorization: {SCHEME} {stack.ingest.decode('ascii')}"


def post(stack: Stack) -> tuple[int, str | None]:
    """One valid POST of the T2 body: its status and its Retry-After."""
    token = stack.ingest.decode("ascii")
    headers = {"Authorization": f"{SCHEME} {token}", "Content-Type": "application/json"}
    conn = http.client.HTTPConnection(LOOPBACK, stack.server.server_port, timeout=TIMEOUT)
    with closing(conn):
        conn.request("POST", "/v1/logs", body=json.dumps(t2_body()).encode(), headers=headers)
        answer = conn.getresponse()
        answer.read()
        return answer.status, answer.getheader("Retry-After")


def post_until_served(stack: Stack) -> int:
    """The status of the first POST that is not turned away for lack of a slot."""
    end = time.monotonic() + TIMEOUT
    while (status := post(stack)[0]) == 503 and time.monotonic() < end:
        time.sleep(0.02)
    return status


@contextmanager
def room_for_sockets(count: int) -> Iterator[None]:
    """Raise the soft limit of open files for a while; macOS starts with 256."""
    try:
        import resource
    except ImportError:  # Windows has no such limit on sockets
        yield
        return
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = count if hard == resource.RLIM_INFINITY else min(count, hard)
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, wanted), hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def test_idle_sockets_fill_the_limit_until_the_head_deadline_frees_them(tmp_path: Path) -> None:
    with receiving(tmp_path, max_in_flight=2, header_seconds=1.5) as stack:
        with connect(stack.server) as first, connect(stack.server) as second:
            status, retry_after = post(stack)
            assert status == 503
            assert retry_after is not None
            assert int(retry_after) >= 1
            assert stack.batches() == 0
            # Neither idle sender closes: only the deadline of the server ends them.
            assert read_all(first) == b""
            assert read_all(second) == b""
            assert post_until_served(stack) == 200
        assert stack.batches() == 1


def test_a_body_sent_a_byte_at_a_time_is_cut_off_and_gives_its_slot_back(tmp_path: Path) -> None:
    with (
        receiving(tmp_path, max_in_flight=1, body_seconds=0.5) as stack,
        connect(stack.server) as conn,
    ):
        conn.sendall(
            request(
                stack.server,
                "POST",
                "/v1/logs",
                auth_line(stack),
                "Content-Type: application/json",
                "Content-Length: 1000",
            )
        )
        answer = drip(conn)  # fails when the server is still reading after three seconds
        assert answer.startswith(b"HTTP/1.1 408 ")
        assert stack.batches() == 0
        assert post_until_served(stack) == 200


def test_a_flood_of_idle_connections_neither_stalls_the_server_nor_piles_up_threads(
    tmp_path: Path,
) -> None:
    with (
        room_for_sockets(4 * FLOOD),
        receiving(tmp_path, max_in_flight=2, header_seconds=0.5) as stack,
    ):
        before = threading.active_count()
        idle: list[socket.socket] = []
        started = time.monotonic()
        try:
            for _ in range(FLOOD):
                idle.append(connect(stack.server))
            assert threading.active_count() - before < 64  # not one for each connection
            time.sleep(0.5)  # past the head deadline
            assert post_until_served(stack) == 200
            assert time.monotonic() - started < 20  # a wait for each refused sender is 75 s
        finally:
            for conn in idle:
                conn.close()
        assert stack.batches() == 1


@pytest.mark.parametrize("path", ["/v1/logs", "/v1/metrics"])
def test_json_nested_too_deep_is_400_and_the_server_lives(tmp_path: Path, path: str) -> None:
    with receiving(tmp_path) as stack:
        sent = request(stack.server, "POST", path, auth_line(stack), body=b"[" * 100_000)
        assert exchange(stack.server, sent).startswith(b"HTTP/1.1 400 ")
        assert stack.batches() == 0
        assert post(stack)[0] == 200
        assert stack.batches() == 1


HOST = "Host: 127.0.0.1:{port}"


@pytest.mark.parametrize(
    ("head", "status"),
    [
        (["GET /{canary} HTTP/{canary}"], 400),
        (["{canary}"], 400),
        (["{canary} /{canary}"], 400),
        (["GET /{canary} {canary} {canary}"], 400),
        (["{canary} /healthz HTTP/1.1", HOST], 405),
        (["{canary} /{canary} HTTP/1.1", HOST], 404),
        (["GET /healthz HTTP/1.1", HOST, "{canary} is no header"], 400),
    ],
    ids=["version", "one word", "two words", "four words", "method", "method and path", "header"],
)
def test_no_request_text_comes_back_or_is_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], head: list[str], status: int
) -> None:
    canary = "canary-" + secrets.token_hex(8)
    with receiving(tmp_path) as stack:
        lines = [line.format(canary=canary, port=stack.server.server_port) for line in head]
        answer = exchange(stack.server, "\r\n".join([*lines, "", ""]).encode("ascii"))
    out, err = capsys.readouterr()
    assert answer.startswith(f"HTTP/1.1 {status} ".encode("ascii"))
    assert canary.encode() not in answer
    assert f" {status}\n" in err  # the answer was logged, so there was a line to search
    assert canary not in out + err


def test_no_token_raw_id_or_body_text_reaches_the_output_or_a_file_of_the_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    resource_user, record_user, text, wrong = (
        f"{kind}-canary-{secrets.token_hex(8)}" for kind in ("ref", "user", "text", "token")
    )
    body = t2_body(resource_user_id=resource_user, record_user_id=record_user)
    logs = json.dumps(body).encode()
    metrics = json.dumps({"resourceMetrics": [], "note": text}).encode()
    with receiving(home) as stack:
        auth = auth_line(stack)
        secret = [stack.ingest.decode("ascii"), resource_user, record_user, text, wrong, SENTINEL]
        needles = [value.encode("ascii") for value in secret]
        sends: list[tuple[str, str, list[str], bytes, int]] = [
            ("POST", f"/v1/logs?q={text}", [auth, f"X-Note: {text}"], logs, 200),
            ("POST", "/v1/logs", [f"Authorization: {SCHEME} {wrong}"], logs, 401),
            ("POST", "/v1/logs", [auth], f"{{{text}".encode(), 400),
            ("POST", "/v1/metrics", [auth], metrics, 200),
            ("GET", f"/{text}", [auth], b"", 404),
        ]
        for method, path, headers, sent, status in sends:
            wire = request(stack.server, method, path, *headers, body=sent)
            answer = exchange(stack.server, wire)
            assert answer.startswith(f"HTTP/1.1 {status} ".encode("ascii"))
            assert not [needle for needle in needles if needle in answer]
        assert stack.batches() == 2  # the logs and the metrics were stored, so there are files
        assert scan_tree(home, needles) == []  # while the database still has its -wal file
    assert scan_tree(home, needles) == []  # and after the writer has closed it
    out, err = capsys.readouterr()
    assert err.count("yakiire receiver: ") == len(sends)
    assert not [value for value in secret if value in out + err]


@pytest.mark.parametrize(
    "hiding",
    ["X-A: 1\r\rOrigin: https://x.example", "Content-Type: message/rfc822\r\n\rOrigin: https://x"],
    ids=["text left over", "parts left over"],
)
def test_a_bare_cr_that_hides_the_rest_of_the_head_is_400(hiding: str) -> None:
    recorder = Recorder()
    with serving(recorder, header_seconds=1.0) as server:
        # The parser ends the head at the bare CR and records no defect: no guard sees Origin.
        answer = exchange(server, request(server, "GET", "/healthz", hiding))
    assert answer.startswith(b"HTTP/1.1 400 ")
    assert b"\r\nConnection: close\r\n" in answer
    assert recorder.seen == []


@pytest.mark.parametrize(
    "sent",
    [b"GET /healthz\r\n", b"GET /healthz\r\n\r\n"],
    ids=["line only", "line and blank line"],
)
def test_a_two_word_request_line_is_400(sent: bytes) -> None:
    recorder = Recorder()
    lines: list[str] = []
    with serving(recorder, header_seconds=1.0, report=lines.append) as server:
        answer = exchange(server, sent)
    assert answer.startswith(b"HTTP/1.1 400 ")
    assert recorder.seen == []
    assert lines == ["OTHER unknown 400"]


def closed_pipe(line: str) -> None:
    """A report to a standard error that nobody reads any more."""
    raise BrokenPipeError


def test_a_report_that_fails_neither_stops_the_server_nor_keeps_a_refused_socket() -> None:
    inside, leave = threading.Event(), threading.Event()

    def slow(method: str, target: str, headers: Any, stream: Any) -> Reply:
        inside.set()
        leave.wait(TIMEOUT)
        return reply()

    with (
        serving(slow, max_in_flight=1, report=closed_pipe) as server,
        connect(server) as first,
    ):
        first.sendall(request(server, "GET", "/healthz"))
        assert inside.wait(TIMEOUT)
        for _ in range(2):  # the second shows that the server still accepts
            # `exchange` reads to the close, so a socket that is kept open fails here.
            answer = exchange(server, request(server, "GET", "/healthz"))
            assert answer.startswith(b"HTTP/1.1 503 ")
        leave.set()
        assert read_all(first).startswith(b"HTTP/1.1 200 ")


def test_a_fault_of_the_router_is_answered_when_the_report_fails_too() -> None:
    def broken(method: str, target: str, headers: Any, stream: Any) -> Reply:
        raise RuntimeError

    with serving(broken, report=closed_pipe) as server:
        answer = exchange(server, request(server, "GET", "/healthz"))
    assert answer.startswith(b"HTTP/1.1 500 ")


def test_the_slots_that_drain_refused_connections_come_back() -> None:
    inside, leave = threading.Event(), threading.Event()

    def slow(method: str, target: str, headers: Any, stream: Any) -> Reply:
        inside.set()
        leave.wait(TIMEOUT)
        return reply()

    with serving(slow, max_in_flight=1) as server, connect(server) as first:
        first.sendall(request(server, "GET", "/healthz"))
        assert inside.wait(TIMEOUT)
        for _ in range(3):  # 24 refusals, more than the 16 that are drained at a time
            for _ in range(8):
                with connect(server) as conn:
                    assert read_all(conn).startswith(b"HTTP/1.1 503 ")
            time.sleep(0.4)  # longer than one drain takes
        # Never read by the server: closing on this body without a drain resets the sender.
        sent = request(server, "POST", "/v1/logs", body=b"x" * 1_000_000)
        refused = exchange(server, sent)
        leave.set()
    assert refused.startswith(b"HTTP/1.1 503 ")
    assert b"\r\nRetry-After: " in refused


def test_the_listen_queue_is_longer_than_the_default_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backlogs: list[int] = []
    listen = socket.socket.listen

    def recording(sock: socket.socket, backlog: int) -> None:
        backlogs.append(backlog)
        listen(sock, backlog)

    monkeypatch.setattr(socket.socket, "listen", recording)  # the number the system is given
    with serving(Recorder()) as server:
        assert server.request_queue_size > MAX_IN_FLIGHT
        [given] = backlogs

    assert given > MAX_IN_FLIGHT


def test_a_path_with_extra_leading_slashes_is_not_a_route(tmp_path: Path) -> None:
    logs = json.dumps(t2_body()).encode()
    with receiving(tmp_path) as stack:
        for path in ("//v1/logs", "///v1/logs"):
            sent = request(stack.server, "POST", path, auth_line(stack), body=logs)
            assert exchange(stack.server, sent).startswith(b"HTTP/1.1 404 ")
        assert stack.batches() == 0
