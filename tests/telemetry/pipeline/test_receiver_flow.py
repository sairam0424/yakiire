"""The receiver end to end: serve, one posted body, a rollup, the built site and `dash serve`.

`serve` and `dash serve` each run in an interpreter of their own on a free port of 127.0.0.1;
`rollup` and `dash build` run beside the server that is still up, as an operator runs them. The
posted body is T2 with its events moved to two days ago, so they fall in the window the dashboard
shows. It carries a prompt sentinel and two raw user ids that exist nowhere else, so one of them in
a file, a log or a served page is a leak. The scans come with proof that they look in the right
place: the skill name of the same body is found in the database and the pages, and the log is
shown to be the server's by its `POST logs 200` line.
"""

from __future__ import annotations

import http.client
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import pytest

from tests.telemetry.pipeline import support
from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.flow_support import (
    NANOS_PER_MILLI,
    RECORD_ID,
    RESOURCE_ID,
    SKILL,
    dash_build,
    failed_steps,
    pipeline,
)
from tests.telemetry.pipeline.otlp_fixtures import SENTINEL, attr, t2_body
from tests.telemetry.pipeline.test_cli_dash_serve import fetch, running
from tests.telemetry.pipeline.test_cli_serve import LOOPBACK, SCHEME, TIMEOUT, serving, token_of
from yakiire.core.clock import format_utc_ms
from yakiire.core.config import db_path

PAGES = ("index.html", "health.html", f"skills/{SKILL}.html")
TWO_DAYS_MS = 2 * 24 * 3_600_000


def dated(record: dict[str, Any], ms: int) -> dict[str, Any]:
    """The record with `ms` in each of the two places that may carry its time."""
    attributes = [
        attr("event.timestamp", format_utc_ms(ms)) if item["key"] == "event.timestamp" else item
        for item in record["attributes"]
    ]
    nano = {"timeUnixNano": str(ms * NANOS_PER_MILLI)} if "timeUnixNano" in record else {}
    return {**record, "attributes": attributes, **nano}


def recent_t2() -> bytes:
    """T2 with the long raw ids, its three events one second apart and two days old."""
    body: Any = t2_body(resource_user_id=RESOURCE_ID, record_user_id=RECORD_ID)
    scope = body["resourceLogs"][0]["scopeLogs"][0]
    first = int(time.time() * 1000) - TWO_DAYS_MS
    scope["logRecords"] = [
        dated(record, first + second * 1000) for second, record in enumerate(scope["logRecords"])
    ]
    return json.dumps(body).encode()


def post_logs(port: int, body: bytes, credential: bytes) -> int:
    headers = {
        "Authorization": f"{SCHEME} {credential.decode('ascii')}",
        "Content-Type": "application/json",
    }
    with closing(http.client.HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)) as conn:
        conn.request("POST", "/v1/logs", body=body, headers=headers)
        return conn.getresponse().status


def accepted_records(home: Path) -> int:
    with closing(sqlite3.connect(db_path(home))) as conn:
        return int(conn.execute("SELECT sum(records_accepted) FROM tel_batch").fetchone()[0])


def test_a_posted_body_reaches_the_served_dashboard_and_its_secrets_reach_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    support.isolate(tmp_path, monkeypatch)
    home = support.make_home(tmp_path)
    logs, out = tmp_path / "logs", tmp_path / "site"
    logs.mkdir()
    posted = recent_t2()
    private = [SENTINEL.encode(), RESOURCE_ID.encode(), RECORD_ID.encode()]
    assert all(needle in posted for needle in private)

    with serving(logs, home) as served:
        token = token_of(home, "collector.token")
        assert post_logs(served.port, posted, token) == 200
        rolled = pipeline("rollup", "rollup", "--home", str(home), "--json")
        built = dash_build("dash-build", home, out)
        assert failed_steps((rolled, built)) == []
        assert scan_tree(home, private) == []  # while the database still has its -wal file
        assert served.stop() == 0

    assert accepted_records(home) == 3
    assert "POST logs 200" in served.err
    with running(out) as dash:
        assert fetch(dash.port, urlsplit(dash.url).path) == (200, (out / PAGES[0]).read_bytes())
        answers = [fetch(dash.port, urlsplit(urljoin(dash.url, name)).path) for name in PAGES]

    assert dash.code == [0]
    assert [status for status, _ in answers] == [200] * len(PAGES)
    assert [page for _, page in answers] == [(out / name).read_bytes() for name in PAGES]
    assert PAGES[2].encode() in answers[0][1], "the index links the posted skill"

    assert db_path(home) in scan_tree(home, [SKILL.encode()])
    assert out / PAGES[2] in scan_tree(out, [SKILL.encode()])
    assert scan_tree(tmp_path, private) == []
    assert scan_tree(out, [token]) == []
    assert scan_tree(logs, [token]) == []
    spoken = "".join([*dash.output, *dash.errors]).encode()
    shown = [spoken, *(page for _, page in answers)]
    assert not [needle for needle in [*private, token] for text in shown if needle in text]
