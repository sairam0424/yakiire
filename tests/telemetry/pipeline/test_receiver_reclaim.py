"""A full set of waiting connections gives a newcomer a slot, where the server is told to do so.

The server, its sockets and its threads are real, on 127.0.0.1, with a small limit. The senders
that hold the slots say nothing, keep a connection after an answer, stop in the middle of a head or
never read what they asked for. A long head deadline keeps the server from ending them by itself
while a test looks.
"""

from __future__ import annotations

import http.client
import json
import socket
import socketserver
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.pipeline import test_cli_serve
from tests.telemetry.pipeline.otlp_fixtures import t2_body
from tests.telemetry.pipeline.support import isolate
from tests.telemetry.pipeline.test_receiver_http import (
    LOOPBACK,
    TIMEOUT,
    Recorder,
    connect,
    exchange,
    read_all,
    receiving,
    reply,
    request,
    serving,
)
from yakiire.telemetry.receiver import MAX_IN_FLIGHT, LocalServer, Router
from yakiire.telemetry.receiver_routes import Reply

#: No head deadline ends a holder while a test runs.
PATIENT = 30.0
#: More than the buffers of a loopback connection take, so the write of it blocks.
UNREAD_BYTES = 32 * 1024 * 1024
#: A write deadline far past every wait of a test.
WAIT_OUT = 120.0


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    isolate(tmp_path, monkeypatch)


@contextmanager
def reclaiming(router: Router, **options: Any) -> Iterator[LocalServer]:
    """A server with a long head deadline that reclaims, turned on as the commands turn it on."""
    with serving(router, **{"header_seconds": PATIENT, **options}) as server:
        server.reclaim_waiting = True
        yield server


@contextmanager
def connections() -> Iterator[Callable[[LocalServer], socket.socket]]:
    """Open connections that are all closed at the end."""
    opened: list[socket.socket] = []

    def open_one(server: LocalServer) -> socket.socket:
        opened.append(connect(server))
        return opened[-1]

    try:
        yield open_one
    finally:
        for conn in opened:
            conn.close()


def get(server: LocalServer, path: str = "/") -> bytes:
    """One whole request on a connection of its own, and its whole answer."""
    return exchange(server, request(server, "GET", path))


def answered(conn: socket.socket, server: LocalServer) -> None:
    """One request on a connection that stays open: it is read up to the end of its 200."""
    conn.sendall(request(server, "GET", "/", close=False))
    got = bytearray()
    while not got.endswith(b"\r\n\r\n{}"):
        chunk = conn.recv(65536)
        assert chunk, bytes(got)
        got += chunk
    assert got.startswith(b"HTTP/1.1 200 ")


def is_open(conn: socket.socket) -> bool:
    """Whether the server still says nothing and has not closed."""
    conn.settimeout(0.2)
    try:
        conn.recv(1)
    except TimeoutError:
        return True
    return False


def connection_threads() -> set[threading.Thread]:
    """The threads that serve a connection, of any server in this interpreter."""
    return {each for each in threading.enumerate() if "process_request_thread" in each.name}


def new_connection_threads_reach(count: int, before: set[threading.Thread]) -> None:
    """Wait until `count` connection threads are alive that were not in `before`."""
    end = time.monotonic() + TIMEOUT
    while len(connection_threads() - before) < count:
        assert time.monotonic() < end, "a connection was not taken"
        time.sleep(0.02)


def new_connection_threads_come_down_to(count: int, before: set[threading.Thread]) -> None:
    """Wait until no more than `count` connection threads are alive that were not in `before`."""
    end = time.monotonic() + TIMEOUT
    while len(connection_threads() - before) > count:
        assert time.monotonic() < end, "a connection thread did not end"
        time.sleep(0.02)


def test_it_is_off_until_it_is_turned_on() -> None:
    with (
        serving(Recorder(), max_in_flight=1, header_seconds=PATIENT) as server,
        connect(server) as idle,
    ):
        assert server.reclaim_waiting is False
        assert get(server).startswith(b"HTTP/1.1 503 ")
        server.reclaim_waiting = True
        assert get(server).startswith(b"HTTP/1.1 200 ")
        assert read_all(idle) == b""


def test_the_newcomer_takes_the_slot_of_the_oldest_silent_connection() -> None:
    with (
        reclaiming(Recorder(), max_in_flight=2) as server,
        connect(server) as oldest,
        connect(server) as younger,
    ):
        assert get(server).startswith(b"HTTP/1.1 200 ")
        assert read_all(oldest) == b""
        assert is_open(younger)


def test_kept_healthz_connections_do_not_keep_an_authorised_post_out(tmp_path: Path) -> None:
    with receiving(tmp_path, max_in_flight=2, header_seconds=PATIENT) as stack:
        stack.server.reclaim_waiting = True
        port = stack.server.server_port
        holders = [http.client.HTTPConnection(LOOPBACK, port, timeout=TIMEOUT) for _ in range(2)]
        with closing(holders[0]), closing(holders[1]):
            for holder in holders:  # no token, and the connection is kept after the answer
                holder.request("GET", "/healthz")
                answer = holder.getresponse()
                answer.read()
                assert (answer.status, answer.will_close) == (200, False)
            status, _ = stack.post(json.dumps(t2_body()).encode(), authorised=True)
            assert status == 200
        assert stack.batches() == 1


def test_a_connection_inside_the_router_keeps_its_slot() -> None:
    inside, leave = threading.Semaphore(0), threading.Event()

    def router(method: str, target: str, headers: Any, stream: Any) -> Reply:
        inside.release()
        leave.wait(WAIT_OUT)
        return reply()

    with reclaiming(router, max_in_flight=2) as server, connections() as opened:
        try:
            first = opened(server)
            first.sendall(request(server, "GET", "/"))
            assert inside.acquire(timeout=TIMEOUT)
            silent = opened(server)
            second = opened(server)  # takes the slot of the silent one, younger than `first`
            second.sendall(request(server, "GET", "/"))
            assert inside.acquire(timeout=TIMEOUT)
            assert read_all(silent) == b""
            refused = get(server)  # both slots are inside the router now
        finally:
            leave.set()
        assert read_all(first).startswith(b"HTTP/1.1 200 ")
        assert read_all(second).startswith(b"HTTP/1.1 200 ")
    assert refused.startswith(b"HTTP/1.1 503 ")
    assert b"\r\nRetry-After: " in refused


def test_a_client_that_never_reads_its_answer_gives_up_its_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # No write deadline ends the thread while the test looks: only the reclaim may wake the write.
    monkeypatch.setattr("yakiire.telemetry.receiver._WRITE_SECONDS", WAIT_OUT)
    large = b"x" * UNREAD_BYTES
    lines: list[str] = []

    def router(method: str, target: str, headers: Any, stream: Any) -> Reply:
        if target == "/large":
            return Reply(200, (("Content-Length", str(len(large))),), large, "healthz")
        return reply()

    before = connection_threads()
    with (
        reclaiming(router, max_in_flight=1, report=lines.append) as server,
        connect(server) as parked,
    ):
        parked.sendall(request(server, "GET", "/large", close=False))
        assert parked.recv(1) == b"H"  # the answer is being written: the router has returned
        assert get(server).startswith(b"HTTP/1.1 200 ")
        new_connection_threads_come_down_to(0, before)
    assert not [line for line in lines if line.startswith("connection failed")]


def test_an_answer_just_made_is_not_cut_while_an_older_sender_still_waits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("yakiire.telemetry.receiver._WRITE_SECONDS", WAIT_OUT)
    large = b"x" * UNREAD_BYTES
    inside, leave = threading.Event(), threading.Event()

    def router(method: str, target: str, headers: Any, stream: Any) -> Reply:
        if target != "/large":
            return reply()
        inside.set()
        leave.wait(WAIT_OUT)
        return Reply(200, (("Content-Length", str(len(large))),), large, "healthz")

    before = connection_threads()
    with reclaiming(router, max_in_flight=2) as server, connections() as opened:
        first = opened(server)
        first.sendall(request(server, "GET", "/large"))
        assert inside.wait(TIMEOUT)
        silent = opened(server)  # accepted after `first`, and before its router returns
        new_connection_threads_reach(2, before)
        leave.set()
        assert first.recv(1) == b"H"  # the answer is being written: the router has returned
        assert get(server).startswith(b"HTTP/1.1 200 ")
        body = read_all(first).partition(b"\r\n\r\n")[2]
        assert len(body) == len(large)
        assert read_all(silent) == b""


def test_a_connection_that_lost_its_slot_does_not_reach_the_router() -> None:
    recorder = Recorder()
    with reclaiming(recorder, max_in_flight=1) as server:
        before = connection_threads()
        with connect(server) as halfway:
            halfway.sendall(request(server, "GET", "/half")[:-2])  # the head is not closed yet
            time.sleep(0.2)  # let the server take the bytes
            assert get(server, "/whole").startswith(b"HTTP/1.1 200 ")
            assert read_all(halfway) == b""
            new_connection_threads_come_down_to(0, before)
    assert recorder.seen == ["/whole"]


def test_the_limit_is_the_same_after_many_slots_have_changed_hands() -> None:
    lines: list[str] = []
    with (
        reclaiming(Recorder(), max_in_flight=2, report=lines.append) as server,
        connections() as opened,
    ):
        before = connection_threads()
        held = [opened(server), opened(server)]
        for conn in held:
            answered(conn, server)
        for _ in range(6):
            held.append(opened(server))
            answered(held[-1], server)
            assert read_all(held[-3]) == b""
            new_connection_threads_come_down_to(2, before)

        server.reclaim_waiting = False  # now a free slot, if one had appeared, would be taken
        assert get(server).startswith(b"HTTP/1.1 503 ")
        assert is_open(held[-1])
        assert is_open(held[-2])

        for conn in held:
            conn.close()
        new_connection_threads_come_down_to(0, before)
        again = [opened(server), opened(server)]  # and none is lost
        for conn in again:
            answered(conn, server)
        assert get(server).startswith(b"HTTP/1.1 503 ")
    assert not [line for line in lines if line.startswith("connection failed")]


def test_no_more_reclaimed_connections_are_left_ending_than_the_limit() -> None:
    release = threading.Event()

    def stuck_report(line: str) -> None:
        if line.endswith(" 200"):  # never the 503, which the accepting thread reports
            release.wait(WAIT_OUT)

    with (
        reclaiming(Recorder(), max_in_flight=2, report=stuck_report) as server,
        connections() as opened,
    ):
        try:
            for _ in range(4):  # two take the slots, two more take them over from those
                answered(opened(server), server)
            refused = get(server)
        finally:
            release.set()
        end = time.monotonic() + TIMEOUT
        while not get(server).startswith(b"HTTP/1.1 200 "):
            assert time.monotonic() < end
            time.sleep(0.02)
    assert refused.startswith(b"HTTP/1.1 503 ")


def test_a_reclaimed_slot_comes_back_when_the_thread_of_the_newcomer_cannot_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(self: object, sock: object, address: object) -> None:
        raise RuntimeError("no thread")

    def start_nothing(self: object, sock: object, address: object) -> None:
        return None

    lines: list[str] = []
    server = LocalServer(Recorder(), port=0, max_in_flight=1, report=lines.append)
    server.reclaim_waiting = True
    try:
        with socket.socket() as holder, socket.socket() as unlucky, socket.socket() as later:
            monkeypatch.setattr(socketserver.ThreadingMixIn, "process_request", start_nothing)
            server.process_request(holder, (LOOPBACK, 0))
            monkeypatch.setattr(socketserver.ThreadingMixIn, "process_request", refuse)
            with pytest.raises(RuntimeError):
                server.process_request(unlucky, (LOOPBACK, 0))
            # The holder is still ending, so only a slot that came back can take this one.
            monkeypatch.setattr(socketserver.ThreadingMixIn, "process_request", start_nothing)
            server.process_request(later, (LOOPBACK, 0))
            # The one that got no thread is forgotten: kept, a later reclaim would hand on a slot
            # that is free already, and the limit would be passed.
            assert list(server._held) == [later]
    finally:
        server.server_close()
    assert lines == []  # no 503


def test_telemetry_serve_gives_a_sender_a_slot_over_silent_connections(tmp_path: Path) -> None:
    home = tmp_path / "home"
    with test_cli_serve.serving(tmp_path, home) as served:
        credential = test_cli_serve.token_of(home, "collector.token")
        silent = [
            socket.create_connection((LOOPBACK, served.port), timeout=TIMEOUT)
            for _ in range(MAX_IN_FLIGHT)
        ]
        try:
            status = test_cli_serve.request(served.port, "POST", "/v1/logs", credential=credential)
            assert status == 200
            assert silent[0].recv(1) == b""
        finally:
            for conn in silent:
                conn.close()
        assert served.stop() == 0
    assert test_cli_serve.batches(home) == 1
    assert "connection failed" not in served.err
    assert "Traceback" not in served.err
