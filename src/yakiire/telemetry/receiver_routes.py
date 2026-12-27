"""Request routing of the OTLP receiver as one function (S05 2.4).

`handle` takes a method, a request target, the headers and a body stream and returns the whole
answer: status, headers, body and a route label. The label comes from `ROUTE_LABELS` and is never
text of the request, so a server may log it. No answer holds text of the request either, and none
carries an Access-Control header.

Routes: `POST /v1/logs`, `/v1/metrics` (one `tel_batch` row with the number of data points) and
`/v1/traces` (nothing is stored); `GET /healthz`; and only with `RouterConfig.api`, the three
`GET /api/v1` routes of `receiver_api`. Another method is 405, another path 404.

The order is: Host and Origin (every request), route, method, token, media type, bounded body.
`ingest_token=None` (`--no-token`) switches the token off on `/v1/` only.

`handle` does not raise for a request: a server fault answers 503 and reports the error class name.
An answer of 400 or more says `Connection: close`, because its body may not have been read. So
does the answer to a GET that declares a body, which is never read.

No networking import and no socket, so a status code is a plain int. Nothing here is loaded by
`import yakiire`.
"""

from __future__ import annotations

import contextlib
import json
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Final, Protocol

from yakiire.core.clock import Clock, SystemClock, format_utc_ms
from yakiire.dash.api import healthz_payload
from yakiire.telemetry import receiver_body
from yakiire.telemetry.otlp import JSON_TYPE, decode_logs
from yakiire.telemetry.otlp_value import inflate_bounded
from yakiire.telemetry.pipeline_types import DecodeResult, OtlpDecodeError
from yakiire.telemetry.receiver_api import (
    STATUS_NOT_FOUND,
    ApiAccess,
    check_read_token,
    health_answer,
    measures_answer,
    skills_answer,
)
from yakiire.telemetry.receiver_guard import (
    STATUS_BAD_REQUEST,
    STATUS_UNAUTHORIZED,
    RequestHeaders,
    RequestRefused,
    check_bearer,
    check_caller,
    check_media_type,
    header_values,
)
from yakiire.telemetry.receiver_writer import FAULT_RETRY_SECONDS, WriteOutcome

__all__ = ["ROUTE_LABELS", "ApiAccess", "Reply", "RouterConfig", "Writer", "handle"]

STATUS_OK: Final[int] = 200
STATUS_METHOD_NOT_ALLOWED: Final[int] = 405
STATUS_TOO_LARGE: Final[int] = 413
STATUS_UNAVAILABLE: Final[int] = 503

ROUTE_LOGS: Final[str] = "logs"
ROUTE_METRICS: Final[str] = "metrics"
ROUTE_TRACES: Final[str] = "traces"
ROUTE_HEALTHZ: Final[str] = "healthz"
ROUTE_API_SKILLS: Final[str] = "api_skills"
ROUTE_API_MEASURES: Final[str] = "api_measures"
ROUTE_API_HEALTH: Final[str] = "api_health"
ROUTE_UNKNOWN: Final[str] = "unknown"

_OPEN_PATHS: Final[Mapping[str, str]] = {
    "/v1/logs": ROUTE_LOGS,
    "/v1/metrics": ROUTE_METRICS,
    "/v1/traces": ROUTE_TRACES,
    "/healthz": ROUTE_HEALTHZ,
}
_API_PATHS: Final[Mapping[str, str]] = {
    "/api/v1/skills": ROUTE_API_SKILLS,
    "/api/v1/health": ROUTE_API_HEALTH,
}
_KEY_PREFIX: Final[str] = "/api/v1/skills/"
_KEY_SUFFIX: Final[str] = "/measures"
_INGEST_ROUTES: Final[frozenset[str]] = frozenset({ROUTE_LOGS, ROUTE_METRICS, ROUTE_TRACES})
ROUTE_LABELS: Final[frozenset[str]] = frozenset(
    {*_OPEN_PATHS.values(), *_API_PATHS.values(), ROUTE_API_MEASURES, ROUTE_UNKNOWN}
)

_LOGS_CHANNEL: Final[str] = "otlp-logs"
_METRIC_KINDS: Final[tuple[str, ...]] = (
    "gauge",
    "sum",
    "histogram",
    "exponentialHistogram",
    "summary",
)


class Writer(Protocol):
    """What the router needs of `receiver_writer.ReceiverWriter`."""

    def submit(self, result: DecodeResult, *, channel: str) -> WriteOutcome:
        """Store one decoded request."""

    def submit_metrics(
        self, data_points: int, *, bytes_in: int, content_type: str | None
    ) -> WriteOutcome:
        """Store the batch row of one metrics request."""


def _report_to_stderr(what: str) -> None:
    sys.stderr.write(f"yakiire receiver: {what}\n")


@dataclass(frozen=True, slots=True)
class RouterConfig:
    """What one server answers with. `port` is the bound port the Host header has to name."""

    port: int
    ingest_token: bytes | None  # None: `--no-token`, for `/v1/` only
    writer: Writer
    api: ApiAccess | None = None  # None: no `--api`, so `/api/` does not exist
    clock: Clock = field(default_factory=SystemClock)
    report: Callable[[str], None] = _report_to_stderr


@dataclass(frozen=True, slots=True)
class Reply:
    """One answer. `route` is a member of `ROUTE_LABELS`."""

    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    route: str


def handle(
    method: str,
    target: str,
    headers: RequestHeaders,
    stream: receiver_body.BodyStream,
    config: RouterConfig,
) -> Reply:
    """The answer to one request; `target` is the path with its query, as sent."""
    path, _, query = target.partition("?")
    route, raw_key = _match(path, with_api=config.api is not None)
    try:
        check_caller(headers, config.port)
        if route == ROUTE_UNKNOWN:
            return _refusal(STATUS_NOT_FOUND, "not found", route)
        served = "POST" if route in _INGEST_ROUTES else "GET"
        if method != served:
            return _refusal(STATUS_METHOD_NOT_ALLOWED, "method not allowed", route, allow=served)
        if route in _INGEST_ROUTES:
            return _receive(route, headers, stream, config)
        if route == ROUTE_HEALTHZ:
            answer = _reply(STATUS_OK, healthz_payload(), route)
        else:
            answer = _read_api(route, raw_key, query, headers, config)
        return _closing_if_a_body_is_left(answer, headers)
    except (RequestRefused, OtlpDecodeError) as refused:
        return _refusal(refused.status, str(refused), route)
    except Exception as exc:  # a server fault: retryable, and only its class name is reported
        with contextlib.suppress(Exception):  # the answer matters more than the report
            config.report(f"{route} failed: {type(exc).__name__}")
        return _refusal(
            STATUS_UNAVAILABLE,
            "the server cannot answer now",
            route,
            retry_after=FAULT_RETRY_SECONDS,
        )


def _closing_if_a_body_is_left(answer: Reply, headers: RequestHeaders) -> Reply:
    """`answer` to a GET, which reads no body: a declared one must not stay on the connection."""
    lengths = header_values(headers, "Content-Length")
    declared = header_values(headers, "Transfer-Encoding") or any(v != "0" for v in lengths)
    if not declared or answer.status != STATUS_OK:  # a refusal closes already
        return answer
    return replace(answer, headers=(*answer.headers, ("Connection", "close")))


def _match(path: str, *, with_api: bool) -> tuple[str, str]:
    """The route label of `path` and, for the measures route, its key segment as sent."""
    if path in _OPEN_PATHS:
        return _OPEN_PATHS[path], ""
    if with_api:
        if path in _API_PATHS:
            return _API_PATHS[path], ""
        if path.startswith(_KEY_PREFIX) and path.endswith(_KEY_SUFFIX):
            raw_key = path[len(_KEY_PREFIX) : -len(_KEY_SUFFIX)]
            if raw_key and "/" not in raw_key:
                return ROUTE_API_MEASURES, raw_key
    return ROUTE_UNKNOWN, ""


def _read_api(
    route: str, raw_key: str, query: str, headers: RequestHeaders, config: RouterConfig
) -> Reply:
    api = config.api
    if api is None:  # `_match` gives no API route then; this keeps it closed all the same
        return _refusal(STATUS_NOT_FOUND, "not found", ROUTE_UNKNOWN)
    check_read_token(headers, api_token=api.token, ingest_token=config.ingest_token)
    if route == ROUTE_API_SKILLS:
        payload = skills_answer(api.db_path, query)
    elif route == ROUTE_API_MEASURES:
        payload = measures_answer(api.db_path, raw_key, query)
    else:
        payload = health_answer(api.db_path, query, now=format_utc_ms(config.clock.now_ms()))
    return _reply(STATUS_OK, payload, route)


def _receive(
    route: str, headers: RequestHeaders, stream: receiver_body.BodyStream, config: RouterConfig
) -> Reply:
    if config.ingest_token is not None:
        check_bearer(headers, config.ingest_token)
    check_media_type(headers)
    wire = receiver_body.read_body(headers, stream)
    if route == ROUTE_TRACES:
        return _reply(STATUS_OK, {}, route)
    encodings = header_values(headers, "Content-Encoding")
    encoding = encodings[0] if encodings else None
    if route == ROUTE_METRICS:
        outcome = config.writer.submit_metrics(
            _count_data_points(wire, encoding), bytes_in=len(wire), content_type=JSON_TYPE
        )
    else:
        result = decode_logs(
            wire,
            header_values(headers, "Content-Type")[0],
            encoding,
            receive_ms=config.clock.now_ms(),
        )
        outcome = config.writer.submit(result, channel=_LOGS_CHANNEL)
    return _written(outcome, route)


def _written(outcome: WriteOutcome, route: str) -> Reply:
    """The answer to a request the writer has taken; 200 only after its commit."""
    if outcome.status != STATUS_OK:
        message = (
            "too many records in one request"
            if outcome.status == STATUS_TOO_LARGE
            else "the server cannot store the request now"
        )
        return _refusal(outcome.status, message, route, retry_after=outcome.retry_after)
    if route != ROUTE_LOGS or not outcome.rejected:
        return _reply(STATUS_OK, {}, route)
    partial = {
        "rejectedLogRecords": str(outcome.rejected),
        "errorMessage": "some log records were not stored",
    }
    return _reply(STATUS_OK, {"partialSuccess": partial}, route)


def _count_data_points(wire: bytes, encoding: str | None) -> int:
    """The data points of a metrics body, which is otherwise discarded; 400 when it is not JSON."""
    gzipped = (encoding or "").lower() == "gzip"
    raw = inflate_bounded(wire, receiver_body.MAX_DECODED_BYTES) if gzipped else wire
    try:
        root = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise RequestRefused(STATUS_BAD_REQUEST, "body is not valid JSON") from None
    if not isinstance(root, dict):
        raise RequestRefused(STATUS_BAD_REQUEST, "body must be a JSON object")
    return sum(
        len(_objects(metric.get(kind), "dataPoints"))
        for resource in _objects(root, "resourceMetrics")
        for scope in _objects(resource, "scopeMetrics")
        for metric in _objects(scope, "metrics")
        for kind in _METRIC_KINDS
    )


def _objects(parent: object, key: str) -> list[dict[str, object]]:
    """The objects in the list `parent[key]`; anything else holds none."""
    value = parent.get(key) if isinstance(parent, dict) else None
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _reply(
    status: int,
    payload: Mapping[str, object],
    route: str,
    extra: tuple[tuple[str, str], ...] = (),
) -> Reply:
    body = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode("utf-8")
    headers = (
        ("Content-Type", JSON_TYPE),
        ("Content-Length", str(len(body))),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        *extra,
    )
    return Reply(status, headers, body, route)


def _refusal(
    status: int,
    message: str,
    route: str,
    *,
    retry_after: int | None = None,
    allow: str | None = None,
) -> Reply:
    """An answer of 400 or more: `{"message": ...}`, the Status shape of OTLP/HTTP."""
    extra: tuple[tuple[str, str | None], ...] = (
        ("Connection", "close"),
        ("WWW-Authenticate", "Bearer" if status == STATUS_UNAUTHORIZED else None),
        ("Allow", allow),
        ("Retry-After", None if retry_after is None else str(retry_after)),
    )
    present = tuple((name, value) for name, value in extra if value is not None)
    return _reply(status, {"message": message}, route, present)
