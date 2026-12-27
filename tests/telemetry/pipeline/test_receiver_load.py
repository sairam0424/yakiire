"""KU-S05-9: the receiver stores over 5,000 records a second, answers in time and refuses none.

The real `serve` command runs in a process of its own. Only its daily row quota is raised, so that
the quota cannot be what limits a run. 120 bodies of 500 records, every record new, are offered at
12 a second for ten seconds, which is 6,000 records a second. The sender is open loop: each body
leaves at its own time whether or not the earlier ones were answered, so a slow server cannot slow
down the load it is measured under.

Slow, so the default gate leaves it out. By hand, with `-s` to see the measured numbers.
"""

from __future__ import annotations

import http.client
import json
import math
import sqlite3
import time
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.telemetry.pipeline import support, test_cli_serve
from tests.telemetry.pipeline.otlp_fixtures import T2_SCOPE, body_of, log_record
from yakiire.core.clock import format_utc_ms
from yakiire.core.config import db_path

pytestmark = pytest.mark.slow

PER_SECOND = 12
SECONDS = 10
REQUESTS = PER_SECOND * SECONDS
RECORDS_PER_REQUEST = 500
FLOOR_RECORDS_PER_SECOND = 5_000.0
P99_CEILING_SECONDS = 2.0
_NO_ANSWER = 0

_DRIVER = """
import functools

import typer
from yakiire.telemetry import cli_serve

cli_serve.ReceiverWriter = functools.partial(cli_serve.ReceiverWriter, daily_row_quota=10**9)
app = typer.Typer()


@app.callback()
def root() -> None:
    pass


cli_serve.register_serve_command(app)
app()
"""


@dataclass(frozen=True)
class Answer:
    status: int
    sent: float
    answered: float


def load_body(number: int, now_ms: int) -> bytes:
    """One request of one session: the three events of T2 in turn, none of them seen before."""
    events: tuple[tuple[str, list[tuple[str, object]]], ...] = (
        ("skill_activated", [("skill.name", "alpha"), ("invocation_trigger", "user-slash")]),
        (
            "api_request",
            [
                ("model", "claude-haiku-5-5"),
                ("cost_usd_micros", 221),
                ("input_tokens", 4),
                ("output_tokens", 66),
                ("skill.name", "alpha"),
            ],
        ),
        ("user_prompt", [("prompt_length", 20), ("command_name", "alpha")]),
    )
    records = []
    for sequence in range(RECORDS_PER_REQUEST):
        name, fields = events[sequence % len(events)]
        common: list[tuple[str, object]] = [
            ("session.id", f"load-{number}"),
            ("prompt.id", f"load-{number}-{sequence // len(events)}"),
            ("event.sequence", sequence),
            ("user.id", f"load-user-{number % 20}"),
            ("request_id", f"req-{number}-{sequence}"),
        ]
        ts = format_utc_ms(now_ms + number * RECORDS_PER_REQUEST + sequence)
        records.append(log_record(name, common + fields, ts_iso=ts))
    resource = [("service.name", "claude-code"), ("service.version", "2.1.332")]
    return json.dumps(body_of(resource, T2_SCOPE, records)).encode()


def send(port: int, body: bytes, credential: bytes) -> Answer:
    headers = {
        "Authorization": f"{test_cli_serve.SCHEME} {credential.decode('ascii')}",
        "Content-Type": "application/json",
    }
    sent = time.monotonic()
    try:
        with closing(
            http.client.HTTPConnection(
                test_cli_serve.LOOPBACK, port, timeout=test_cli_serve.TIMEOUT
            )
        ) as conn:
            conn.request("POST", "/v1/logs", body=body, headers=headers)
            response = conn.getresponse()
            response.read()
            status = response.status
    except (OSError, http.client.HTTPException):
        status = _NO_ANSWER
    return Answer(status, sent, time.monotonic())


def offer(port: int, bodies: Sequence[bytes], credential: bytes) -> list[Answer]:
    """Send body `n` at `n / PER_SECOND` seconds, each on a thread of its own."""
    with ThreadPoolExecutor(max_workers=len(bodies)) as senders:
        start = time.monotonic()
        waiting: list[Future[Answer]] = []
        for number, body in enumerate(bodies):
            time.sleep(max(0.0, start + number / PER_SECOND - time.monotonic()))
            waiting.append(senders.submit(send, port, body, credential))
        return [future.result() for future in waiting]


def stored_records(home: Path) -> int:
    with closing(sqlite3.connect(db_path(home))) as conn:
        row = conn.execute("SELECT COALESCE(sum(records_accepted), 0) FROM tel_batch").fetchone()
        return int(row[0])


def test_the_receiver_holds_the_record_floor_and_answers_in_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    support.isolate(tmp_path, monkeypatch)
    monkeypatch.setattr(test_cli_serve, "_DRIVER", _DRIVER)
    home = tmp_path / "home"
    now_ms = int(time.time() * 1000) - REQUESTS * RECORDS_PER_REQUEST
    bodies = [load_body(number, now_ms) for number in range(REQUESTS)]

    with test_cli_serve.serving(tmp_path, home) as served:
        token = test_cli_serve.token_of(home, "collector.token")
        answers = offer(served.port, bodies, token)
        assert served.stop() == 0

    statuses = Counter(answer.status for answer in answers)
    span = max(a.answered for a in answers) - min(a.sent for a in answers)
    rate = statuses[200] * RECORDS_PER_REQUEST / span
    waits = sorted(a.answered - a.sent for a in answers)
    p50, p99 = (waits[math.ceil(share * len(waits)) - 1] for share in (0.5, 0.99))
    stored = stored_records(home)
    print(
        f"\nload: sent {len(answers)}/{REQUESTS} requests of {RECORDS_PER_REQUEST} records"
        f" ({sum(map(len, bodies)) // REQUESTS} bytes each); statuses {dict(statuses)};"
        f" stored {stored}; {rate:.0f} records/s over {span:.2f} s;"
        f" ack p50 {p50 * 1000:.0f} ms, p99 {p99 * 1000:.0f} ms, max {waits[-1] * 1000:.0f} ms"
    )

    assert len(answers) == REQUESTS > 0
    assert statuses[503] == 0, statuses
    assert statuses == {200: REQUESTS}, statuses
    assert stored == REQUESTS * RECORDS_PER_REQUEST
    assert rate >= FLOOR_RECORDS_PER_SECOND
    assert p99 < P99_CEILING_SECONDS
