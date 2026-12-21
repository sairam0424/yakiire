"""Plain helpers of the store tests of the S05 pipeline (no conftest, no guard module).

A throwaway database built by `core.db.open_db`, a batch row for the foreign keys, a default
`LogRecord`, and plain SQL inserts of event and API request rows so that a test of one writer
never needs another writer. Nothing here imports the code under test except the shared types.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from dataclasses import replace
from types import MappingProxyType
from typing import Any

from yakiire.core.db import open_db
from yakiire.telemetry.pipeline_types import LogRecord, Scalar

TS = "2026-11-26T10:00:00.000Z"
SESSION = "S1"
BATCH = "b1"
CHANNEL = "otlp-logs"

_BASE_RECORD = LogRecord(
    source="hook",
    event_name="session.started",
    ts=TS,
    seq=None,
    session_id=SESSION,
    prompt_id=None,
    agent="claude-code",
    agent_version=None,
    agent_id=None,
    parent_agent_id=None,
    tool_use_id=None,
    request_id=None,
    skill_key=None,
    team_key=None,
    is_eval=False,
    attrs=MappingProxyType({}),
    user_candidates=(),
)


def memory_db() -> sqlite3.Connection:
    """A fresh in-memory database with the whole schema (rows come back as `sqlite3.Row`)."""
    return open_db(":memory:")


def add_batch(
    conn: sqlite3.Connection,
    batch_id: str = BATCH,
    *,
    received_at: str = TS,
    channel: str = CHANNEL,
) -> str:
    """Insert one `tel_batch` row (events and API requests point at it) and return its id."""
    conn.execute(
        "INSERT INTO tel_batch (id, received_at, channel) VALUES (?, ?, ?)",
        (batch_id, received_at, channel),
    )
    return batch_id


def make_record(**overrides: Any) -> LogRecord:
    """A hook `session.started` record of session S1 at TS; keyword arguments replace fields."""
    return replace(_BASE_RECORD, **overrides)


def insert_event_sql(
    conn: sqlite3.Connection,
    *,
    dedupe_key: str | None = None,
    ts: str = TS,
    session_id: str = SESSION,
    event_name: str = "session.started",
    batch_id: str = BATCH,
    seq: int | None = None,
    attrs: Mapping[str, Scalar] | None = None,
    source: str = "otel",
    agent: str = "claude-code",
) -> str:
    """Insert one `tel_event` row with plain SQL and return its dedupe key."""
    key = dedupe_key if dedupe_key is not None else f"k:{session_id}:{event_name}:{ts}:{seq}"
    conn.execute(
        "INSERT INTO tel_event (id, dedupe_key, ts, received_at, batch_id, source, agent,"
        " event_name, session_id, seq, attrs_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            f"ev-{key}",
            key,
            ts,
            ts,
            batch_id,
            source,
            agent,
            event_name,
            session_id,
            seq,
            json.dumps(dict(attrs or {}), sort_keys=True),
        ),
    )
    return key


def insert_api_request_sql(
    conn: sqlite3.Connection,
    *,
    request_key: str,
    ts: str = TS,
    session_id: str = SESSION,
    batch_id: str = BATCH,
    model: str | None = None,
    seq: int | None = None,
) -> str:
    """Insert one `tel_api_request` row with plain SQL and return its request key."""
    conn.execute(
        "INSERT INTO tel_api_request (id, request_key, ts, batch_id, session_id, model, seq)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (f"api-{request_key}", request_key, ts, batch_id, session_id, model, seq),
    )
    return request_key
