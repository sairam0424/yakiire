"""The read API behind the router: the read token, the query rules and the public user counts.

The router, the payload functions and SQLite are real. The database holds one skill used by two
users, in a stored 7 day and a stored 28 day window.
"""

from __future__ import annotations

import io
import json
import secrets
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass, replace
from email.message import Message
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.pipeline.measure_support import insert_invocation, insert_session
from yakiire.telemetry.measures import compute_measures, store_measures
from yakiire.telemetry.receiver_routes import ApiAccess, Reply, RouterConfig, handle
from yakiire.telemetry.receiver_writer import ReceiverWriter
from yakiire.telemetry.store import open_store

PORT = 4318
SCHEME = "Bear" + "er"
DAY = "2026-12-20"
SKILLS = "/api/v1/skills"
MEASURES = "/api/v1/skills/alpha/measures"
HEALTH = "/api/v1/health"
API_PATHS = (SKILLS, MEASURES, HEALTH)


@dataclass
class Api:
    config: RouterConfig
    ingest: bytes
    api: bytes
    reports: list[str]

    def get(
        self, target: str, token: bytes | None = None, *, config: Any = None, method: str = "GET"
    ) -> Reply:
        headers = Message()
        headers["Host"] = f"localhost:{PORT}"
        if token is not None:
            headers["Authorization"] = f"{SCHEME} {token.decode('ascii')}"
        return handle(method, target, headers, io.BytesIO(), config or self.config)

    def read(self, target: str) -> dict[str, Any]:
        reply = self.get(target, self.api)
        assert reply.status == 200, reply.body
        payload: dict[str, Any] = json.loads(reply.body)
        return payload


def fill(db_path: Path) -> None:
    with closing(open_store(db_path)) as conn:
        for number, user in enumerate(("user-one", "user-two")):
            insert_session(conn, f"S{number}", user, DAY)
        for number in range(5):
            insert_invocation(
                conn,
                f"inv-{number}",
                skill_key="alpha",
                user_key="user-one" if number % 2 else "user-two",
                session_id=f"S{number % 2}",
                day=DAY,
            )
        for days in (7, 28):
            measures = compute_measures(conn, "alpha", DAY, days)
            assert measures.data["users"] == 2  # the exact count the API must not give away
            store_measures(conn, measures, now=f"{DAY}T12:00:00Z")
        conn.commit()


@pytest.fixture
def api(tmp_path: Path) -> Iterator[Api]:
    db_path = tmp_path / "yakiire.db"
    fill(db_path)
    ingest, read = (secrets.token_urlsafe(32).encode("ascii") for _ in range(2))
    reports: list[str] = []
    writer = ReceiverWriter(db_path, tmp_path / "telemetry", rollup_every_ms=None)
    config = RouterConfig(
        port=PORT,
        ingest_token=ingest,
        writer=writer,  # never started: a read needs no writer
        api=ApiAccess(token=read, db_path=db_path),
        report=reports.append,
    )
    yield Api(config, ingest, read, reports)


@pytest.mark.parametrize("path", API_PATHS)
def test_only_the_read_token_reads(api: Api, path: str) -> None:
    assert api.get(path).status == 401
    assert api.get(path, secrets.token_urlsafe(32).encode("ascii")).status == 401
    refused = api.get(path, api.ingest)
    assert refused.status == 403
    assert b"alpha" not in refused.body
    assert api.get(path, api.api).status == 200


@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("path", API_PATHS)
def test_without_the_api_flag_there_is_no_api(api: Api, path: str, method: str) -> None:
    config = replace(api.config, api=None)
    for token in (None, api.ingest, api.api):
        reply = api.get(path, token, config=config, method=method)
        assert (reply.status, reply.route) == (404, "unknown")


@pytest.mark.parametrize(
    "target",
    [
        f"{SKILLS}?days=0",
        f"{SKILLS}?days=1",
        f"{SKILLS}?days=30",
        f"{SKILLS}?days=-1",
        f"{SKILLS}?days=+7",
        f"{SKILLS}?days=",
        f"{SKILLS}?days={'7' * 5000}",
        f"{SKILLS}?days=7&days=28",
        f"{SKILLS}?by=;drop",
        f"{SKILLS}?by=",
        f"{SKILLS}?limit=0",
        f"{SKILLS}?limit=201",
        f"{SKILLS}?limit=ten",
        f"{SKILLS}?agent=nobody",
        f"{SKILLS}?team=core",
        f"{SKILLS}?days",
        f"{SKILLS}?&",
        f"{MEASURES}?days=30",
        f"{MEASURES}?agent=nobody",
        f"{MEASURES}?limit=5",
        f"{HEALTH}?days=28",
        f"/api/v1/skills/{'a' * 300}/measures",
        "/api/v1/skills/a%2Fb/measures",
        "/api/v1/skills/a%252Fb/measures",
        "/api/v1/skills/%FF/measures",
    ],
)
def test_a_bad_argument_is_400_before_the_database(api: Api, target: str) -> None:
    assert api.get(target, api.api).status == 400
    missing = replace(api.config, api=ApiAccess(token=api.api, db_path=Path("/nonexistent/x.db")))
    assert api.get(target, api.api, config=missing).status == 400
    assert api.reports == []


@pytest.mark.parametrize("days", [7, 28])
def test_two_users_show_as_below_the_floor(api: Api, days: int) -> None:
    listed = api.read(f"{SKILLS}?by=users&days={days}&limit=200&agent=%2A")
    assert (listed["days"], listed["window_end"]) == (days, DAY)
    [entry] = listed["skills"]
    assert (entry["skill_key"], entry["users"], entry["invocations"]) == ("alpha", "<3", 5)

    one = api.read(f"{MEASURES}?days={days}")
    assert (one["skill_key"], one["window_days"], one["users"]) == ("alpha", days, "<3")
    counts = {key: value for key, value in one.items() if "user" in key and key != "inv_user"}
    assert 2 not in counts.values()


def test_defaults_every_ranking_and_a_key_decoded_once(api: Api) -> None:
    listed = api.read(SKILLS)
    assert (listed["by"], listed["days"]) == ("users", 28)
    for by in ("users", "usage", "cost", "errors", "retention"):
        assert api.read(f"{SKILLS}?by={by}&agent=claude-code")["by"] == by
    assert api.read("/api/v1/skills/al%70ha/measures")["skill_key"] == "alpha"
    assert api.read(HEALTH)["schema"] == 1


def test_a_skill_without_a_stored_window_is_404(api: Api) -> None:
    for target in (
        "/api/v1/skills/beta/measures",
        "/api/v1/skills/plugin%3Abeta/measures",
        f"{MEASURES}?agent=codex",
    ):
        reply = api.get(target, api.api)
        assert (reply.status, reply.route) == (404, "api_measures")


@pytest.mark.parametrize("path", API_PATHS)
def test_an_unreadable_database_is_a_retryable_503(api: Api, tmp_path: Path, path: str) -> None:
    gone = tmp_path / "very-private-name.db"
    config = replace(api.config, api=ApiAccess(token=api.api, db_path=gone))
    reply = api.get(path, api.api, config=config)
    assert (reply.status, dict(reply.headers)["Retry-After"]) == (503, "5")
    assert b"private" not in reply.body
    assert api.reports == [f"{reply.route} failed: ConfigError"]
    assert not gone.exists()
