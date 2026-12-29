"""`DO_NOT_TRACK=1` and `YAKIIRE_TELEMETRY=off` stop `telemetry ingest` and `telemetry serve`.

`ingest` stores nothing, makes nothing and says why. `serve` still starts, says once that nothing
will be stored, answers every ingest post 403 without a write and answers its GET routes as
before. The server is a real process, driven as in `test_cli_serve`.
"""

from __future__ import annotations

import http.client
import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline.otlp_fixtures import t2_body
from tests.telemetry.pipeline.test_cli_serve import (
    LOOPBACK,
    SCHEME,
    TIMEOUT,
    batches,
    run_driver,
    serving,
    token_of,
)
from yakiire.core.config import db_path
from yakiire.telemetry import cli_serve, receiver_routes

SWITCHES = (("DO_NOT_TRACK", "1"), ("YAKIIRE_TELEMETRY", "off"))
NO_SWITCHES: dict[str, str | None] = {"DO_NOT_TRACK": None, "YAKIIRE_TELEMETRY": None}
ANNOUNCED = "nothing will be stored"
_SEE_INTERVAL = """
class Seen(cli_serve.ReceiverWriter):
    def __init__(self, db_path, telemetry_dir, *, rollup_every_ms):
        print("rollup_every_ms", rollup_every_ms, flush=True)
        super().__init__(db_path, telemetry_dir, rollup_every_ms=rollup_every_ms)


cli_serve.ReceiverWriter = Seen
from yakiire.telemetry import receiver
receiver.LocalServer.serve_forever = lambda self, poll_interval=0.5: None
receiver.LocalServer.shutdown = lambda self: None
"""


def ask(port: int, method: str, path: str, credential: bytes) -> tuple[int, str | None]:
    """The status and the `Retry-After` header of one request."""
    headers = {"Authorization": f"{SCHEME} {credential.decode('ascii')}"}
    body = None
    if method == "POST":
        headers["Content-Type"] = "application/json"
        body = json.dumps(t2_body()).encode("utf-8")
    with closing(http.client.HTTPConnection(LOOPBACK, port, timeout=TIMEOUT)) as conn:
        conn.request(method, path, body=body, headers=headers)
        answer = conn.getresponse()
        return answer.status, answer.getheader("Retry-After")


def stored_rows(home: Path) -> int:
    with closing(sqlite3.connect(db_path(home))) as conn:
        tables = ("tel_batch", "tel_event", "tel_session")
        return sum(int(conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0]) for t in tables)


@pytest.mark.parametrize("source", ["FILE", "--spool"])
@pytest.mark.parametrize(("name", "value"), SWITCHES)
def test_ingest_stores_nothing_and_says_why(
    tmp_path: Path, name: str, value: str, source: str
) -> None:
    home = tmp_path / "home"
    body = tmp_path / "body.json"
    body.write_text(json.dumps(t2_body()), encoding="utf-8")
    word = str(body) if source == "FILE" else source

    result = cs.run("ingest", word, "--home", str(home), "--json", env={**NO_SWITCHES, name: value})

    said = f"nothing stored: {name}={value} is set\n"
    assert (result.exit_code, result.stdout, result.stderr) == (2, "", said)
    assert not home.exists()


@pytest.mark.parametrize(("name", "value"), [("DO_NOT_TRACK", "0"), ("YAKIIRE_TELEMETRY", "on")])
def test_ingest_stores_when_a_switch_holds_another_value(
    tmp_path: Path, name: str, value: str
) -> None:
    body = tmp_path / "body.json"
    body.write_text(json.dumps(t2_body()), encoding="utf-8")

    result = cs.run(
        "ingest",
        str(body),
        "--home",
        str(tmp_path / "home"),
        "--json",
        env={**NO_SWITCHES, name: value},
    )

    assert result.exit_code == 0, result.stderr
    assert json.loads(result.stdout)["accepted"] > 0


@pytest.mark.parametrize(("name", "value"), SWITCHES)
def test_serve_starts_refuses_every_ingest_post_and_stores_nothing(
    tmp_path: Path, name: str, value: str
) -> None:
    home = tmp_path / "home"

    with serving(tmp_path, home, "--api", env={name: value}) as served:
        ingest, api = token_of(home, "collector.token"), token_of(home, "api.token")
        for path in ("/v1/logs", "/v1/metrics", "/v1/traces", "/v1/logs?again=1"):
            assert ask(served.port, "POST", path, ingest) == (403, None), path
        assert ask(served.port, "GET", "/healthz", ingest) == (200, None)
        assert ask(served.port, "GET", "/api/v1/health", api) == (200, None)
        assert ask(served.port, "GET", "/v1/logs", ingest) == (405, None)
        assert served.err.count(ANNOUNCED) == 1
        assert f"{name}={value} is set" in served.err
        assert served.stop() == 0

    assert batches(home) == 0
    assert stored_rows(home) == 0


def test_the_refused_posts_are_the_ingest_routes_of_the_router(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = {**receiver_routes._OPEN_PATHS, "/v1/profiles": receiver_routes.ROUTE_LOGS}
    monkeypatch.setattr(receiver_routes, "_OPEN_PATHS", paths)

    for path in paths:
        refused = cli_serve._refused_post("POST", f"{path}?again=1")
        ingests = paths[path] in receiver_routes._INGEST_ROUTES
        assert (None if refused is None else refused.status) == (403 if ingests else None), path
    assert cli_serve._refused_post("POST", "/nowhere") is None
    assert cli_serve._refused_post("GET", "/v1/logs") is None


@pytest.mark.parametrize(("name", "value"), SWITCHES)
def test_serve_runs_no_rollup_when_switched_off(tmp_path: Path, name: str, value: str) -> None:
    prelude = f"import os\nos.environ[{name!r}] = {value!r}\n{_SEE_INTERVAL}"

    done = run_driver(prelude, tmp_path / "home", "--port", "0")

    assert "rollup_every_ms None" in done.stdout, done.stderr
