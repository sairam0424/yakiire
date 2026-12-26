"""The routing of the OTLP receiver: one request in, status, headers, bytes and a label out.

The router, the guards, the decoder, the writer thread and SQLite are real; no socket is opened.
"""

from __future__ import annotations

import gzip
import io
import json
import secrets
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import closing
from dataclasses import dataclass, replace
from email.message import Message
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.pipeline.otlp_fixtures import (
    T2_SCOPE,
    body_of,
    log_record,
    t2_body,
)
from yakiire.telemetry.receiver_routes import (
    ROUTE_LABELS,
    ApiAccess,
    Reply,
    RouterConfig,
    handle,
)
from yakiire.telemetry.receiver_writer import ReceiverWriter

PORT = 4318
HOST = f"127.0.0.1:{PORT}"
SCHEME = "Bear" + "er"
JSON = "application/json"
BASE_HEADERS = {
    "Content-Type": JSON,
    "Content-Length": None,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}
#: path: (label, the one method served, the status of that method on an empty database)
PATHS = {
    "/v1/logs": ("logs", "POST", 200),
    "/v1/metrics": ("metrics", "POST", 200),
    "/v1/traces": ("traces", "POST", 200),
    "/healthz": ("healthz", "GET", 200),
    "/api/v1/skills": ("api_skills", "GET", 200),
    "/api/v1/skills/alpha/measures": ("api_measures", "GET", 404),
    "/api/v1/health": ("api_health", "GET", 200),
    "/": ("unknown", None, 404),
    "/v1/logs/": ("unknown", None, 404),
    "/api/v1/skills/a/b/measures": ("unknown", None, 404),
    "/api/v1/skills//measures": ("unknown", None, 404),
    "/api/v1/skills/measures": ("unknown", None, 404),
}
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


@dataclass
class Server:
    config: RouterConfig
    writer: ReceiverWriter
    db_path: Path
    ingest: bytes
    api: bytes
    reports: list[str]

    def rows(self, sql: str) -> list[tuple[Any, ...]]:
        with closing(sqlite3.connect(self.db_path)) as conn:
            return [tuple(row) for row in conn.execute(sql)]


@pytest.fixture
def server(tmp_path: Path) -> Iterator[Server]:
    db_path = tmp_path / "yakiire.db"
    writer = ReceiverWriter(db_path, tmp_path / "telemetry", rollup_every_ms=None)
    writer.start()
    ingest, api = (secrets.token_urlsafe(32).encode("ascii") for _ in range(2))
    reports: list[str] = []
    config = RouterConfig(
        port=PORT,
        ingest_token=ingest,
        writer=writer,
        api=ApiAccess(token=api, db_path=db_path),
        report=reports.append,
    )
    try:
        yield Server(config, writer, db_path, ingest, api, reports)
    finally:
        writer.stop()


def headers_of(values: Mapping[str, str | None]) -> Message:
    message = Message()
    for name, value in values.items():
        if value is not None:
            message[name] = value
    return message


def send(
    config: RouterConfig,
    method: str,
    path: str,
    body: bytes = b"",
    *,
    token: bytes | None = None,
    **changes: str | None,
) -> Reply:
    """One request; a keyword such as `content_type=None` changes or drops that header."""
    values: dict[str, str | None] = {"Host": HOST}
    if token is not None:
        values["Authorization"] = f"{SCHEME} {token.decode('ascii')}"
    if method == "POST":
        values |= {"Content-Type": JSON, "Content-Length": str(len(body))}
    for name, value in changes.items():
        values["-".join(part.capitalize() for part in name.split("_"))] = value
    return handle(method, path, headers_of(values), io.BytesIO(body), config)


def expected_headers(reply: Reply, **extra: str) -> dict[str, str | None]:
    wanted = BASE_HEADERS | {"Content-Length": str(len(reply.body))}
    return wanted | {name.replace("_", "-"): value for name, value in extra.items()}


@pytest.mark.parametrize("method", METHODS)
@pytest.mark.parametrize("path", PATHS)
def test_route_table(server: Server, path: str, method: str) -> None:
    label, served, ok = PATHS[path]
    token = server.api if path.startswith("/api/") else server.ingest
    body = b"{}" if method == "POST" else b""
    reply = send(server.config, method, path, body, token=token)

    extra: dict[str, str] = {}
    if served is None:
        status = 404
    elif method != served:
        status, extra = 405, {"Allow": served}
    else:
        status = ok
    if status >= 400:
        extra["Connection"] = "close"
    assert (reply.status, reply.route) == (status, label)
    assert label in ROUTE_LABELS
    assert dict(reply.headers) == expected_headers(reply, **extra)
    assert isinstance(json.loads(reply.body), dict)


def test_healthz_is_open_and_says_only_ok(server: Server) -> None:
    reply = send(server.config, "GET", "/healthz?db=1")
    assert (reply.status, json.loads(reply.body)) == (200, {"ok": True})


def test_nothing_of_the_request_is_echoed(server: Server) -> None:
    reply = send(server.config, "BREW", "/very-private-path?q=very-private-query")
    assert (reply.status, reply.route) == (404, "unknown")
    assert b"private" not in reply.body and "private" not in str(reply.headers)


@pytest.mark.parametrize("path", [p for p, (_, served, _) in PATHS.items() if served])
@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({"origin": "http://evil.example"}, 403),
        ({"origin": "null"}, 403),
        ({"sec_fetch_site": "cross-site"}, 403),
        ({"host": f"evil.example:{PORT}"}, 403),
        ({"host": "127.0.0.1:1"}, 403),
        ({"host": None}, 400),
    ],
)
def test_host_and_origin_are_always_checked(
    server: Server, path: str, changes: dict[str, str | None], status: int
) -> None:
    method = PATHS[path][1] or "GET"
    token = server.api if path.startswith("/api/") else server.ingest
    body = json.dumps(t2_body()).encode() if method == "POST" else b""
    for config in (server.config, replace(server.config, ingest_token=None)):
        for verb in (method, "OPTIONS"):
            reply = send(config, verb, path, body, token=token, **changes)
            assert reply.status == status
            assert not [n for n, _ in reply.headers if n.lower().startswith("access-control")]
    assert server.rows("SELECT count(*) FROM tel_batch") == [(0,)]


def test_t2_is_stored_then_replayed_then_partly_rejected(server: Server) -> None:
    body = json.dumps(t2_body()).encode()
    for _ in range(2):
        reply = send(server.config, "POST", "/v1/logs", body, token=server.ingest)
        assert (reply.status, reply.body) == (200, b"{}")
    columns = "SELECT records_accepted, records_duplicate FROM tel_batch ORDER BY rowid"
    assert server.rows(columns) == [(3, 0), (0, 3)]

    nameless = body_of([], T2_SCOPE, [log_record(None, [("session.id", "S1")])])
    reply = send(
        server.config, "POST", "/v1/logs", json.dumps(nameless).encode(), token=server.ingest
    )
    assert reply.status == 200
    partial = json.loads(reply.body)["partialSuccess"]
    assert partial["rejectedLogRecords"] == "1"
    assert partial["errorMessage"]


def test_a_gzip_body_is_stored(server: Server) -> None:
    body = gzip.compress(json.dumps(t2_body()).encode())
    reply = send(
        server.config, "POST", "/v1/logs", body, token=server.ingest, content_encoding="gzip"
    )
    assert (reply.status, reply.body) == (200, b"{}")
    assert server.rows("SELECT records_accepted FROM tel_batch") == [(3,)]


@pytest.mark.parametrize("zipped", [False, True])
def test_metrics_leave_one_batch_row_with_the_data_points(server: Server, zipped: bool) -> None:
    metrics = [
        {"name": "a", "sum": {"dataPoints": [{}, {}]}},
        {"name": "b", "histogram": {"dataPoints": [{}]}},
        {"name": "c", "gauge": {"dataPoints": "odd"}},
        "odd",
    ]
    body = json.dumps({"resourceMetrics": [{"scopeMetrics": [{"metrics": metrics}]}]}).encode()
    wire = gzip.compress(body) if zipped else body
    reply = send(
        server.config,
        "POST",
        "/v1/metrics",
        wire,
        token=server.ingest,
        content_encoding="gzip" if zipped else None,
    )
    assert (reply.status, reply.body) == (200, b"{}")
    assert server.rows("SELECT channel, records_total FROM tel_batch") == [("otlp-metrics", 3)]


def test_traces_store_nothing(server: Server) -> None:
    reply = send(server.config, "POST", "/v1/traces", b'{"resourceSpans":[]}', token=server.ingest)
    assert (reply.status, reply.body) == (200, b"{}")
    assert server.rows("SELECT count(*) FROM tel_batch") == [(0,)]


@pytest.mark.parametrize("path", ["/v1/logs", "/v1/metrics", "/v1/traces"])
def test_ingest_needs_the_ingest_token(server: Server, path: str) -> None:
    for token in (None, server.api):
        reply = send(server.config, "POST", path, b"{}", token=token)
        assert reply.status == 401
        assert dict(reply.headers)["WWW-Authenticate"] == SCHEME
    assert server.rows("SELECT count(*) FROM tel_batch") == [(0,)]


def test_no_token_opens_ingest_only(server: Server) -> None:
    config = replace(server.config, ingest_token=None)
    body = json.dumps(t2_body()).encode()
    assert send(config, "POST", "/v1/logs", body).status == 200
    assert server.rows("SELECT records_accepted FROM tel_batch") == [(3,)]
    for path in ("/api/v1/skills", "/api/v1/health", "/api/v1/skills/alpha/measures"):
        assert send(config, "GET", path).status == 401
    assert send(config, "GET", "/api/v1/skills", token=server.api).status == 200


@pytest.mark.parametrize("path", ["/v1/logs", "/v1/metrics"])
@pytest.mark.parametrize(
    ("body", "changes", "status"),
    [
        (b"{", {}, 400),
        (b"[]", {}, 400),
        (b"{}", {"content_type": "text/plain"}, 415),
        (b"{}", {"content_type": "application/x-protobuf"}, 415),
        (b"{}", {"content_encoding": "br"}, 415),
        (b"{}", {"content_length": None}, 411),
        (b"{}", {"content_length": "999999999"}, 413),
        (b"{}", {"content_encoding": "gzip"}, 400),
    ],
)
def test_a_bad_body_stores_nothing(
    server: Server, path: str, body: bytes, changes: dict[str, str | None], status: int
) -> None:
    reply = send(server.config, "POST", path, body, token=server.ingest, **changes)
    assert reply.status == status
    assert dict(reply.headers)["Connection"] == "close"
    assert server.rows("SELECT count(*) FROM tel_batch") == [(0,)]
    assert server.reports == []


def test_a_request_the_queue_can_never_hold_is_413(tmp_path: Path, server: Server) -> None:
    writer = ReceiverWriter(
        tmp_path / "small.db", tmp_path / "telemetry", queue_cap=2, rollup_every_ms=None
    )
    writer.start()
    try:
        config = replace(server.config, writer=writer)
        body = json.dumps(t2_body()).encode()
        reply = send(config, "POST", "/v1/logs", body, token=server.ingest)
    finally:
        writer.stop()
    assert reply.status == 413
    assert "Retry-After" not in dict(reply.headers)


@pytest.mark.parametrize("path", ["/v1/logs", "/v1/metrics"])
def test_a_writer_that_cannot_store_is_a_retryable_503(server: Server, path: str) -> None:
    server.writer.stop()
    reply = send(server.config, "POST", path, b"{}", token=server.ingest)
    assert (reply.status, dict(reply.headers)["Retry-After"]) == (503, "5")


class Broken(io.BytesIO):
    def read(self, size: int | None = -1, /) -> bytes:
        raise OSError("very-private-detail")


def test_an_unexpected_failure_reports_only_its_class(server: Server) -> None:
    headers = headers_of(
        {
            "Host": HOST,
            "Authorization": f"{SCHEME} {server.ingest.decode('ascii')}",
            "Content-Type": JSON,
            "Content-Length": "2",
        }
    )
    reply = handle("POST", "/v1/logs", headers, Broken(), server.config)
    assert (reply.status, reply.route) == (503, "logs")
    assert b"private" not in reply.body
    assert server.reports == ["logs failed: OSError"]


def test_a_report_that_raises_still_answers_503(server: Server) -> None:
    def report(what: str) -> None:
        raise OSError("very-private-detail")

    headers = headers_of(
        {
            "Host": HOST,
            "Authorization": f"{SCHEME} {server.ingest.decode('ascii')}",
            "Content-Type": JSON,
            "Content-Length": "2",
        }
    )
    reply = handle("POST", "/v1/logs", headers, Broken(), replace(server.config, report=report))
    assert (reply.status, dict(reply.headers)["Retry-After"]) == (503, "5")
    assert b"private" not in reply.body


GET_PATHS = ("/healthz", "/api/v1/skills", "/api/v1/health")


@pytest.mark.parametrize("path", GET_PATHS)
@pytest.mark.parametrize("changes", [{"content_length": "5"}, {"transfer_encoding": "chunked"}])
def test_a_get_that_declares_a_body_closes_the_connection(
    server: Server, path: str, changes: dict[str, str]
) -> None:
    reply = send(server.config, "GET", path, b"", token=server.api, **changes)
    assert reply.status == 200
    assert dict(reply.headers) == expected_headers(reply, Connection="close")


@pytest.mark.parametrize("path", GET_PATHS)
def test_a_get_with_a_length_of_zero_keeps_the_connection(server: Server, path: str) -> None:
    reply = send(server.config, "GET", path, token=server.api, content_length="0")
    assert dict(reply.headers) == expected_headers(reply)


class Counted(io.BytesIO):
    reads = 0

    def read(self, size: int | None = -1, /) -> bytes:
        self.reads += 1
        return super().read(size)


@pytest.mark.parametrize("path", ["/v1/logs", "/v1/metrics", "/v1/traces"])
@pytest.mark.parametrize(
    ("authorized", "content_type", "status"),
    [(False, JSON, 401), (False, "text/plain", 401), (True, "text/plain", 415)],
)
def test_a_refusal_on_the_headers_reads_no_byte(
    server: Server, path: str, authorized: bool, content_type: str, status: int
) -> None:
    values: dict[str, str | None] = {
        "Host": HOST,
        "Content-Type": content_type,
        "Content-Length": "2",
    }
    if authorized:
        values["Authorization"] = f"{SCHEME} {server.ingest.decode('ascii')}"
    stream = Counted(b"{}")
    reply = handle("POST", path, headers_of(values), stream, server.config)
    assert (reply.status, stream.reads) == (status, 0)


@pytest.mark.parametrize(("segment", "status"), [("al%70ha", 404), ("al%2570ha", 400)])
def test_the_skill_key_is_percent_decoded_once(server: Server, segment: str, status: int) -> None:
    reply = send(server.config, "GET", f"/api/v1/skills/{segment}/measures", token=server.api)
    assert reply.status == status
