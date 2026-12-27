"""The one module of yakiire that listens on a port (S05 2.4; S05-2, S05-3, S05-5).

HTTP glue only: a threading server on an IPv4 loopback address that hands each request to a
router, so another local server of the tool can reuse it with its own. It answers, and opens no
connection. It is the only module that may import a networking module:
`tests/contracts/test_docs_offline.py` names the three.

The bounds:

- a fixed number of connections at a time, the slot taken before a thread starts, else 503, and
  the accepting thread never waits for a refused sender;
- with `reclaim_waiting` on, as the commands that serve turn it on, a newcomer at that limit takes
  the slot of the oldest connection that is not inside the router, and that one is shut down. The
  newcomer is told 503 when there is none, or when as many reclaimed ones as the limit are still
  ending, so the threads stay bounded, and the accepting thread waits for none of them. Age counts
  from the accept, or from the last return of the router, so an answer just made goes to the back
  of that line;
- one total deadline for the head of a request and one for its body, on the monotonic clock, so a
  sender of one byte at a time cannot hold a slot;
- a cap on the lines and on the bytes of a head;
- a head with a malformed line, or with a bare CR that ends it early, is 400 before the router
  runs, because both hide the headers after them;
- a head whose Content-Type is message/* is 400 as well: the library's parser reads what follows
  as a message of its own, which looks the same as a head that ends early;
- a request line of two words (HTTP/0.9) is 400;
- a server made on the main thread leaves SIGPIPE ignored, so a sender that leaves before its
  answer, or a closed log pipe, cannot end the process.

The router gets the target exactly as the request line had it. The server's report may fail, as it
does on a closed standard error; the line is then lost and nothing else changes.

One limit of the bind: a port that a wildcard listener already holds is not detected where the
system lets a loopback bind succeed beside it (macOS does), because SO_REUSEADDR stays on.

Nothing from a request is printed or echoed: a log line holds the method (a known one, else OTHER),
the label the router chose and the status, and a fault is named by its class only. Nothing here is
loaded by `import yakiire`.
"""

from __future__ import annotations

import contextlib
import errno
import http.server
import io
import signal
import socket
import socketserver
import sys
import threading
import time
from collections.abc import Buffer, Callable
from typing import Final

from yakiire.core.errors import ConfigError
from yakiire.telemetry.receiver_body import MAX_WIRE_BYTES, BodyStream
from yakiire.telemetry.receiver_guard import (
    BIND_ADDRESS,
    RequestHeaders,
    RequestRefused,
    resolve_bind_host,
)
from yakiire.telemetry.receiver_routes import ROUTE_UNKNOWN, Reply

__all__ = ["LocalServer", "Router"]

#: `(method, target, headers, body)` to the answer: `receiver_routes.handle` without its config.
Router = Callable[[str, str, RequestHeaders, BodyStream], Reply]

MAX_IN_FLIGHT: Final[int] = 16
HEADER_SECONDS: Final[float] = 5.0
BODY_SECONDS: Final[float] = 15.0
_WRITE_SECONDS: Final[float] = 5.0
#: The caps of one head: its lines (request line and closing line included) and its bytes.
_MAX_HEAD_LINES: Final[int] = 66
_MAX_HEAD_BYTES: Final[int] = 16 * 1024
_BUSY_RETRY_SECONDS: Final[int] = 1
#: What is read and thrown away before a close, so that the sender gets the answer, not a reset.
_DRAIN_BYTES: Final[int] = MAX_WIRE_BYTES + _MAX_HEAD_BYTES
_DRAIN_SECONDS: Final[float] = 0.25
_DRAIN_CHUNK: Final[int] = 64 * 1024
#: The refused connections drained at a time, each on a thread of its own.
_MAX_CLOSERS: Final[int] = 16

_STATUS_BAD_REQUEST: Final[int] = 400
_STATUS_TIMEOUT: Final[int] = 408
_STATUS_HEAD_TOO_LARGE: Final[int] = 431
_STATUS_FAULT: Final[int] = 500
_STATUS_BUSY: Final[int] = 503

_KNOWN_METHODS: Final[frozenset[str]] = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
)


class _HeadTooLarge(Exception):
    """A head past a cap. No subclass of an error that the library catches."""


def _report_to_stderr(line: str) -> None:
    sys.stderr.write(f"yakiire receiver: {line}\n")


def _plain_reply(status: int, *extra: tuple[str, str]) -> Reply:
    """An answer of the server itself; it closes the connection and says nothing of the request."""
    body = b'{"message":"the request cannot be served"}'
    headers = (
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(body))),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("Connection", "close"),
        *extra,
    )
    return Reply(status, headers, body, ROUTE_UNKNOWN)


def _busy_wire() -> bytes:
    """The bytes of the 503 for a connection that gets no thread."""
    reply = _plain_reply(_STATUS_BUSY, ("Retry-After", str(_BUSY_RETRY_SECONDS)))
    fields = "".join(f"{name}: {value}\r\n" for name, value in reply.headers)
    return f"HTTP/1.1 {reply.status} Service Unavailable\r\n{fields}\r\n".encode() + reply.body


def _close_without_reset(sock: socket.socket) -> None:
    """End the answer, then discard what was sent to us, then close.

    Closing a socket with unread bytes resets the connection, and the sender may then lose the
    answer. The bytes and the time spent here are bounded.
    """
    with contextlib.suppress(OSError):  # the sender may be gone already
        sock.shutdown(socket.SHUT_WR)
        end = time.monotonic() + _DRAIN_SECONDS
        left = _DRAIN_BYTES
        while left > 0 and (wait := end - time.monotonic()) > 0:
            sock.settimeout(wait)
            chunk = sock.recv(_DRAIN_CHUNK)
            if not chunk:
                break
            left -= len(chunk)
    sock.close()


class _DeadlineSocket(io.RawIOBase):
    """The bytes of a socket until `deadline` on the monotonic clock; TimeoutError after it."""

    def __init__(self, sock: socket.socket) -> None:
        super().__init__()
        self._sock = sock
        self.deadline = 0.0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Buffer) -> int:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the deadline has passed")
        self._sock.settimeout(left)  # what is left of the whole, never a fresh allowance
        return self._sock.recv_into(buffer)


class _Reader(io.BufferedReader):
    """The `rfile` of one connection: total deadlines, and the caps of a head."""

    def __init__(self, source: _DeadlineSocket) -> None:
        super().__init__(source)
        self._source = source
        self._lines_left = 0
        self._bytes_left = 0

    def expect_head(self, seconds: float) -> None:
        self._source.deadline = time.monotonic() + seconds
        self._lines_left = _MAX_HEAD_LINES
        self._bytes_left = _MAX_HEAD_BYTES

    def expect_body(self, seconds: float) -> None:
        self._source.deadline = time.monotonic() + seconds

    def readline(self, size: int | None = -1, /) -> bytes:
        """One line of the head; only the request line and the header parser read lines."""
        line = super().readline(self._bytes_left + 1)  # one over, to tell "too long" from "full"
        self._lines_left -= 1
        self._bytes_left -= len(line)
        if self._lines_left < 0 or self._bytes_left < 0:
            raise _HeadTooLarge
        return line


class _Body:
    """The body as the router reads it: one socket read at a time, and 408 after the deadline."""

    def __init__(self, reader: _Reader) -> None:
        self._reader = reader

    def read(self, size: int, /) -> bytes:
        try:
            return self._reader.read1(size)
        except TimeoutError:
            raise RequestRefused(_STATUS_TIMEOUT, "the body took too long") from None


class _Handler(http.server.BaseHTTPRequestHandler):
    """One connection. Every method goes to the router; the library's replies are never used."""

    protocol_version = "HTTP/1.1"
    default_request_version = "HTTP/1.0"  # so a refused request line still gets a status line
    server: LocalServer
    _reader: _Reader

    def setup(self) -> None:
        super().setup()
        self.rfile.close()
        self._reader = _Reader(_DeadlineSocket(self.connection))
        self.rfile = self._reader

    def handle_one_request(self) -> None:
        self.command = ""  # both are read by a refusal made before the line is parsed
        self.request_version = self.default_request_version
        self._reader.expect_head(self.server.header_seconds)
        try:
            self.raw_requestline = self._reader.readline()
            if not self.raw_requestline:
                self.close_connection = True
            elif self.parse_request():
                self._serve()
        except _HeadTooLarge:
            self.send_error(_STATUS_HEAD_TOO_LARGE)
        except (TimeoutError, ConnectionError):  # the sender is too slow, or gone
            self.close_connection = True

    def parse_request(self) -> bool:
        words = str(self.raw_requestline, "iso-8859-1").split()  # as the library splits it
        if len(words) == 2:  # HTTP/0.9: on some versions the library makes no header list
            self.send_error(_STATUS_BAD_REQUEST)
            return False
        if not super().parse_request():
            return False
        # A malformed line hides every header after it, and so does a bare CR, which records no
        # defect: the rest of the head is then left as a payload.
        if self.headers.defects or self.headers.get_payload():
            self.send_error(_STATUS_BAD_REQUEST)
            return False
        self.path = words[1]  # as sent: the library folds leading slashes into one
        return True

    def _serve(self) -> None:
        if not self.server.enter_router(self.connection):  # its slot is gone: nothing to answer
            self.close_connection = True
            return
        self._reader.expect_body(self.server.body_seconds)
        body = _Body(self._reader)
        try:
            reply = self.server.router(self.command, self.path, self.headers, body)
        except Exception as exc:  # a fault of the router: only its class name is reported
            self.server.report(f"handler failed: {type(exc).__name__}")
            reply = _plain_reply(_STATUS_FAULT)
        finally:
            self.server.leave_router(self.connection)  # a sender that reads nothing keeps no slot
        self._answer(reply)

    def _answer(self, reply: Reply) -> None:
        self.connection.settimeout(_WRITE_SECONDS)  # what is left of a read deadline is not enough
        self.send_response_only(reply.status)
        for name, value in reply.headers:
            self.send_header(name, value)  # `Connection: close` here also closes the connection
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(reply.body)
        self.server.note(self.command, reply.route, reply.status)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """The library's refusals, without its text: both arguments may quote the request."""
        self.close_connection = True
        self._answer(_plain_reply(int(code)))

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        """Nothing: the library's line holds the request line."""

    def log_error(self, format: str, *args: object) -> None:
        """Nothing: the library's line may quote the request."""

    def log_message(self, format: str, *args: object) -> None:
        """Nothing: see `log_error`."""


def _ignore_broken_pipes() -> None:
    """A write to a closed socket or pipe is an error to handle, not a signal that ends us.

    The command line sets SIGPIPE back to the system default so that `yakiire ... | head` ends
    quietly; under it a sender that leaves before its answer kills the server. Only the main
    thread may change this, which is where the commands make their server. It stays ignored
    after the server closes: threads still answering would be killed while the writer drains.
    """
    if hasattr(signal, "SIGPIPE") and threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)


class LocalServer(http.server.ThreadingHTTPServer):
    """A bounded HTTP server on a loopback address; `router` answers each request.

    `port` 0 takes a free port, then read from `server_port`. Run it with `serve_forever`.
    """

    address_family = socket.AF_INET
    allow_reuse_port = False  # a second process must never share the port

    def __init__(
        self,
        router: Router,
        *,
        port: int,
        host: str = BIND_ADDRESS,
        max_in_flight: int = MAX_IN_FLIGHT,
        header_seconds: float = HEADER_SECONDS,
        body_seconds: float = BODY_SECONDS,
        report: Callable[[str], None] = _report_to_stderr,
    ) -> None:
        self.router = router
        self.header_seconds = header_seconds
        self.body_seconds = body_seconds
        self._report = report
        #: Set after construction by the commands that serve, so that a subclass with a signature
        #: of its own keeps working.
        self.reclaim_waiting = False
        self._max_in_flight = max_in_flight
        self._slots = threading.BoundedSemaphore(max_in_flight)
        self._lock = threading.Lock()  # over the three below, and the slots with them
        self._held: dict[socket.socket, None] = {}  # those with a slot, the oldest first
        self._routing: set[socket.socket] = set()  # inside the router: never reclaimed
        self._ending: set[socket.socket] = set()  # reclaimed, their threads not yet over
        self._closers = threading.BoundedSemaphore(_MAX_CLOSERS)
        # Above the limit, so a connection over it is accepted and told 503.
        self.request_queue_size = max_in_flight * 2 + 8
        address = resolve_bind_host(host)
        try:
            super().__init__((address, port), _Handler)
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
            raise ConfigError(f"port {port} on {address} is already in use (EADDRINUSE)") from None
        _ignore_broken_pipes()

    def server_bind(self) -> None:
        """Bind without the name lookup of `HTTPServer.server_bind` (`socket.getfqdn`)."""
        socketserver.TCPServer.server_bind(self)
        self.server_name = str(self.server_address[0])
        self.server_port = int(self.server_address[1])

    def report(self, line: str) -> None:
        """One line of the log. This runs on the accepting thread too, so it never raises."""
        with contextlib.suppress(Exception):  # a closed standard error must not stop the server
            self._report(line)

    def note(self, method: str, route: str, status: int) -> None:
        """The log line of one answer."""
        self.report(f"{method if method in _KNOWN_METHODS else 'OTHER'} {route} {status}")

    def process_request(
        self, request: socket.socket | tuple[bytes, socket.socket], client_address: object
    ) -> None:
        if not isinstance(request, socket.socket):  # a stream server: never
            return
        if not self._take_slot(request):
            self._turn_away(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._give_back(request)
            raise

    def process_request_thread(
        self, request: socket.socket | tuple[bytes, socket.socket], client_address: object
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            if isinstance(request, socket.socket):  # a stream server: always
                self._give_back(request)

    def _take_slot(self, request: socket.socket) -> bool:
        """A slot for `request`: a free one, else one reclaimed; False when there is neither."""
        with self._lock:
            if not self._slots.acquire(blocking=False) and not self._reclaim():
                return False
            self._held[request] = None
            return True

    def _reclaim(self) -> bool:
        """Shut down the oldest connection outside the router, whose slot passes to the caller.

        The caller holds the lock. Nothing waits here: the thread of that connection ends by
        itself, and until then it counts against the limit of those ending.
        """
        if not self.reclaim_waiting or len(self._ending) >= self._max_in_flight:
            return False
        oldest = next((held for held in self._held if held not in self._routing), None)
        if oldest is None:
            return False
        del self._held[oldest]
        self._ending.add(oldest)
        with contextlib.suppress(OSError):  # the sender may be gone already
            oldest.shutdown(socket.SHUT_RDWR)
        return True

    def _give_back(self, request: socket.socket) -> None:
        """The end of one connection: its slot is free, unless a newcomer already has it."""
        with self._lock:
            if request in self._ending:
                self._ending.remove(request)
                return
            del self._held[request]
            self._slots.release()

    def enter_router(self, request: socket.socket) -> bool:
        """Keep the slot of `request` while the router runs; False when it has lost it."""
        with self._lock:
            if request in self._ending:
                return False
            self._routing.add(request)
            return True

    def leave_router(self, request: socket.socket) -> None:
        """The router has returned: the slot of `request` may be reclaimed again, as the youngest.

        The answer is not written yet, so this one goes behind the connections that are waiting now.
        """
        with self._lock:
            self._routing.discard(request)
            del self._held[request]  # a dict keeps the order of insertion: this goes to the end
            self._held[request] = None

    def shutdown_request(self, request: socket.socket | tuple[bytes, socket.socket]) -> None:
        if isinstance(request, socket.socket):  # a stream server: always
            _close_without_reset(request)

    def handle_error(
        self, request: socket.socket | tuple[bytes, socket.socket], client_address: object
    ) -> None:
        """The library prints the traceback and the address; only the class name is reported."""
        self.report(f"connection failed: {type(sys.exception()).__name__}")

    def _turn_away(self, request: socket.socket | tuple[bytes, socket.socket]) -> None:
        """503 for a connection over the limit; this runs on the accepting thread, so no waiting.

        The drain before the close waits for the sender, so it runs on a thread of its own. With all
        of those busy the connection is closed at once, and its sender may see a reset.
        """
        if not isinstance(request, socket.socket):  # a stream server: never
            return
        with contextlib.suppress(OSError):
            request.settimeout(_DRAIN_SECONDS)  # the answer fits the send buffer of a new socket
            request.sendall(_busy_wire())
        self.note("", ROUTE_UNKNOWN, _STATUS_BUSY)
        if not self._closers.acquire(blocking=False):
            request.close()
            return
        try:
            threading.Thread(target=self._close_refused, args=(request,), daemon=True).start()
        except RuntimeError:  # no thread to be had
            self._closers.release()
            request.close()

    def _close_refused(self, request: socket.socket) -> None:
        try:
            _close_without_reset(request)
        finally:
            self._closers.release()
