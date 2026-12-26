"""The read API behind `/api/v1`: the read token, the query rules and the payloads (S05-16).

Every argument is judged here, before the database is opened, so a bad one is a `RequestRefused`
(400) and a `ValueError` from a payload function is a server fault. Each request opens its own
connection with `open_store_readonly` and closes it. The payloads are the `dash.api` ones, so the
public user floor holds here too: a user count below 3 reads `'<3'`.

The read token is its own file. The ingest token never reads: it is answered 403.

PROPOSALS (spec silent): a query parameter that a route does not know, or that is given twice, is
400; `agent` is `*` or one of `install.seam.AGENT_IDS`.

No networking import and no socket. Nothing here is loaded by `import yakiire`.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import parse_qsl, unquote

from yakiire.dash.api import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    health_payload,
    skill_measures_payload,
    skills_payload,
)
from yakiire.dash.read import LEADER_KEYS, WINDOW_DAYS
from yakiire.install.seam import AGENT_IDS
from yakiire.telemetry.measures import ANY
from yakiire.telemetry.privacy import is_valid_name
from yakiire.telemetry.receiver_guard import (
    STATUS_BAD_REQUEST,
    STATUS_FORBIDDEN,
    STATUS_UNAUTHORIZED,
    RequestHeaders,
    RequestRefused,
    check_bearer,
)
from yakiire.telemetry.store import open_store_readonly

__all__ = [
    "ApiAccess",
    "check_read_token",
    "health_answer",
    "measures_answer",
    "skills_answer",
]

STATUS_NOT_FOUND: Final[int] = 404
_DEFAULT_BY: Final[str] = "users"
_DEFAULT_DAYS: Final[int] = 28
_MAX_DIGITS: Final[int] = 9


@dataclass(frozen=True, slots=True)
class ApiAccess:
    """What the read API needs: its own token and the database it reads."""

    token: bytes
    db_path: Path


def check_read_token(
    headers: RequestHeaders, *, api_token: bytes, ingest_token: bytes | None
) -> None:
    """403 for the ingest token, 401 for anything else that is not the read token."""
    if _presents(headers, api_token):
        return
    if ingest_token is not None and _presents(headers, ingest_token):
        raise RequestRefused(STATUS_FORBIDDEN, "this token may not read")
    raise RequestRefused(STATUS_UNAUTHORIZED, "a valid token is required")


def _presents(headers: RequestHeaders, token: bytes) -> bool:
    try:
        check_bearer(headers, token)
    except RequestRefused:
        return False
    return True


def skills_answer(db_path: Path, query: str) -> dict[str, object]:
    """`GET /api/v1/skills?by=&days=&limit=&agent=`."""
    values = _parameters(query, ("by", "days", "limit", "agent"))
    by = values.get("by", _DEFAULT_BY)
    if by not in LEADER_KEYS:
        raise _bad(f"by must be one of {', '.join(LEADER_KEYS)}")
    days = _days(values)
    limit = _number(values, "limit", DEFAULT_LIMIT)
    if not 1 <= limit <= MAX_LIMIT:
        raise _bad(f"limit must be between 1 and {MAX_LIMIT}")
    agent = _agent(values)
    return _read(
        db_path,
        lambda conn: skills_payload(conn, by=by, days=days, limit=limit, agent=agent),
    )


def measures_answer(db_path: Path, raw_key: str, query: str) -> dict[str, object]:
    """`GET /api/v1/skills/{key}/measures?days=&agent=`; 404 when no window is stored.

    `raw_key` is the path segment as sent. It is percent-decoded once, then has to be a skill name.
    """
    values = _parameters(query, ("days", "agent"))
    days = _days(values)
    agent = _agent(values)
    key = unquote(raw_key)
    if not is_valid_name(key):
        raise _bad("not a skill key")
    payload = _read(db_path, lambda conn: skill_measures_payload(conn, key, days=days, agent=agent))
    if payload is None:
        raise RequestRefused(STATUS_NOT_FOUND, "no measures are stored for this skill")
    return payload


def health_answer(db_path: Path, query: str, *, now: str) -> dict[str, object]:
    """`GET /api/v1/health`: the health of the stored telemetry at `now`."""
    _parameters(query, ())
    return _read(db_path, lambda conn: health_payload(conn, now=now))


def _read[T](db_path: Path, build: Callable[[sqlite3.Connection], T]) -> T:
    with closing(open_store_readonly(db_path)) as conn:
        return build(conn)


def _bad(message: str) -> RequestRefused:
    """A 400. `message` is written here and never holds text of the request."""
    return RequestRefused(STATUS_BAD_REQUEST, message)


def _parameters(query: str, allowed: tuple[str, ...]) -> dict[str, str]:
    if not query:
        return {}
    try:
        pairs = parse_qsl(
            query, keep_blank_values=True, strict_parsing=True, max_num_fields=len(allowed)
        )
    except ValueError:
        raise _bad("bad query string") from None
    values = dict(pairs)
    if len(values) != len(pairs) or not values.keys() <= set(allowed):
        raise _bad("unknown or repeated query parameter")
    return values


def _number(values: dict[str, str], name: str, default: int) -> int:
    text = values.get(name)
    if text is None:
        return default
    if not (text.isascii() and text.isdigit() and len(text) <= _MAX_DIGITS):
        raise _bad(f"{name} must be a whole number")
    return int(text)


def _days(values: dict[str, str]) -> int:
    days = _number(values, "days", _DEFAULT_DAYS)
    if days not in WINDOW_DAYS:
        raise _bad(f"days must be one of {', '.join(map(str, WINDOW_DAYS))}")
    return days


def _agent(values: dict[str, str]) -> str:
    agent = values.get("agent", ANY)
    if agent != ANY and agent not in AGENT_IDS:
        raise _bad("agent must be * or a known agent id")
    return agent
