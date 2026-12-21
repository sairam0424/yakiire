"""Shared support for the `test_inv_properties*.py` modules (unit U10): the model of a timeline.

Not a test module. `test_inv_properties.py` and `test_inv_properties_pinned.py` import what they
share from here, so no helper is written twice: the timeline types, the records a timeline
writes, the lane chains (model and SQL read-back), the reference for the unowned cost, the ingest
orders and the probes of the stored rows.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Final

from tests.telemetry.pipeline.inv_support import (
    MODEL,
    api_request_record,
    at,
    hook_event,
    ingest,
    make_store,
    otel_event,
    read_invocations,
)
from yakiire.core.db import open_db
from yakiire.telemetry.inv_write import build_invocations
from yakiire.telemetry.invocations import DeriveConfig, Invocation
from yakiire.telemetry.pipeline_types import LogRecord, Scalar
from yakiire.telemetry.store import TelemetryStore

SEALED_NOW: Final[str] = "2026-12-20T00:00:00Z"  # 23 days later: every row below is sealed

MAIN: Final[str] = "main"
LANE_PARENT: Final[Mapping[str, str | None]] = MappingProxyType(
    {"main": None, "A1": "main", "A2": "A1"}
)

AGENT: Final[str] = "claude-proactive"

TYPED: Final[str] = "user-slash"


@dataclass(frozen=True, slots=True)
class Act:
    """One activation: an OTel `skill_activated` row and one hook row per entry of `shifts`.

    An agent or nested activation with a hook row also has a tool use id and a Skill `tool_result`
    whose `request_id` names the request at index `decision` of the timeline, when it is set.
    """

    skill: str
    trigger: str
    base: int
    prompt: str | None
    lane: str
    decision: int | None
    shifts: tuple[int, ...]
    seq: int | None
    plugin: str | None

    @property
    def has_tool_use(self) -> bool:
        """True when the hook row carries a tool use id (agent and nested kinds only)."""
        return self.trigger != TYPED and bool(self.shifts)


@dataclass(frozen=True, slots=True)
class Req:
    """One `api_request` row; its key is `<session>-R<index>`."""

    base: int
    prompt: str | None
    lane: str
    cost: int | None
    seq: int | None
    tokens: int


@dataclass(frozen=True, slots=True)
class ToolRow:
    """One non-Skill `tool_result` row."""

    base: int
    prompt: str | None
    lane: str
    name: str
    ok: bool


@dataclass(frozen=True, slots=True)
class Timeline:
    """The rows of one session."""

    session: str
    acts: tuple[Act, ...]
    reqs: tuple[Req, ...]
    tools: tuple[ToolRow, ...]


def _lane_ids(lane: str) -> tuple[str | None, str | None]:
    """The `agent_id` and `parent_agent_id` that mark a row of `lane`."""
    return (None if lane == MAIN else lane), LANE_PARENT[lane]


def _act_records(session: str, index: int, act: Act) -> list[LogRecord]:
    agent_id, parent = _lane_ids(act.lane)
    tool_use_id = f"{session}-T{index}" if act.has_tool_use else None
    otel = otel_event(
        "skill_activated",
        ts=at(act.base),
        session=session,
        prompt=act.prompt,
        seq=act.seq,
        skill=act.skill,
        agent_id=agent_id,
        parent_agent_id=parent,
        invocation_trigger=act.trigger,
    )
    if act.plugin is not None:
        merged: dict[str, Scalar] = {**otel.attrs, "plugin.name": act.plugin}
        otel = replace(otel, attrs=MappingProxyType(merged))
    records = [otel]
    event = "skill.user_typed" if act.trigger == TYPED else "skill.agent_chosen"
    for copy, shift in enumerate(act.shifts):
        records.append(
            hook_event(
                event,
                session=session,
                ts=at(act.base + shift),
                prompt=act.prompt,
                tool_use_id=tool_use_id,
                skill=act.skill,
                envelope_id=f"{session}-env-{index}-{copy}",
                skill_version=f"v{copy}",
            )
        )
    if tool_use_id is not None:
        records.append(
            otel_event(
                "tool_result",
                ts=at(act.base),
                session=session,
                prompt=act.prompt,
                tool_use_id=tool_use_id,
                request_id=None if act.decision is None else f"{session}-R{act.decision}",
                agent_id=agent_id,
                parent_agent_id=parent,
                tool_name="Skill",
                success=True,
            )
        )
    return records


def _request_record(session: str, index: int, req: Req) -> LogRecord:
    agent_id, parent = _lane_ids(req.lane)
    record = api_request_record(
        f"{session}-R{index}",
        ts=at(req.base),
        cost_micros=req.cost,
        input_tokens=req.tokens,
        cache_read=0,
        cache_creation=0,
        model=MODEL,
        prompt=req.prompt,
        agent_id=agent_id,
        seq=req.seq,
        session=session,
    )
    return replace(record, parent_agent_id=parent)


def _tool_record(session: str, index: int, tool: ToolRow) -> LogRecord:
    agent_id, parent = _lane_ids(tool.lane)
    return otel_event(
        "tool_result",
        ts=at(tool.base),
        session=session,
        prompt=tool.prompt,
        tool_use_id=f"{session}-X{index}",
        agent_id=agent_id,
        parent_agent_id=parent,
        tool_name=tool.name,
        success=tool.ok,
    )


def timeline_records(tl: Timeline) -> list[LogRecord]:
    """Every record of a timeline: activations (with hook copies), requests, then tool rows."""
    records: list[LogRecord] = []
    for index, act in enumerate(tl.acts):
        records.extend(_act_records(tl.session, index, act))
    records.extend(_request_record(tl.session, i, req) for i, req in enumerate(tl.reqs))
    records.extend(_tool_record(tl.session, i, tool) for i, tool in enumerate(tl.tools))
    return records


def _present_lanes(tl: Timeline) -> frozenset[str]:
    """The lanes with at least one row.

    Each activation has an OTel row in its lane, each request and tool row sits in its own lane,
    and hook rows sit in `main`.
    """
    lanes = {MAIN}
    lanes.update(act.lane for act in tl.acts)
    lanes.update(req.lane for req in tl.reqs)
    lanes.update(tool.lane for tool in tl.tools)
    return frozenset(lanes)


def _chain(lane: str, present: frozenset[str]) -> tuple[str, ...]:
    """The lane, then its parent, grandparent and so on, as far as rows show the parents.

    The engine learns the parent of a lane only from the `parent_agent_id` of a row of that lane.
    A parent without a row is still the last member of the chain, but its own parent stays unknown,
    so the walk stops there (`LANE_PARENT` has no cycle).
    """
    chain = [lane]
    while chain[-1] in present and (parent := LANE_PARENT[chain[-1]]) is not None:
        chain.append(parent)
    return tuple(chain)


_LANE_SQL: Final[tuple[str, str]] = (
    "SELECT agent_id, parent_agent_id FROM tel_event WHERE session_id = ?",
    "SELECT agent_id, parent_agent_id FROM tel_api_request WHERE session_id = ?",
)


def stored_chains(conn: sqlite3.Connection, session: str) -> Mapping[str, tuple[str, ...]]:
    """The lane chains of the stored rows of a session, read with plain SQL.

    A row without `agent_id` is in `main`; the parent of a lane is the smallest `parent_agent_id`
    seen on its rows; a walk stops when it would repeat a lane.
    """
    pairs = [
        (str(agent) if agent else MAIN, str(parent) if parent else None)
        for sql in _LANE_SQL
        for agent, parent in conn.execute(sql, (session,))
    ]
    parents: dict[str, str] = {}
    for lane, parent in pairs:
        if parent is not None and (lane not in parents or parent < parents[lane]):
            parents[lane] = parent
    chains: dict[str, tuple[str, ...]] = {}
    for lane in sorted({lane for lane, _ in pairs}):
        chain = [lane]
        while (up := parents.get(chain[-1])) is not None and up not in chain:
            chain.append(up)
        chains[lane] = tuple(chain)
    return MappingProxyType(chains)


def reference_unowned(tl: Timeline) -> int:
    """The cost of the requests that no activation owns, from the rules of spec 5.4 step 6.

    A request is owned when some activation claims it as its decision request (rule a: only an
    activation with a hook row has the tool use id that links it to its Skill `tool_result`), or
    when some activation of its lane or of an ancestor lane has the same prompt and a base time at
    or before the request (rule b; the hook shift never crosses a grid step, so the base is the
    `t0` that counts). The ancestors are the lanes of `_chain`, which follows the rows that exist.
    Whose request it is does not matter here, so ties and pairing do not either.
    """
    claimed = {act.decision for act in tl.acts if act.has_tool_use and act.decision is not None}
    present = _present_lanes(tl)
    total = 0
    for index, req in enumerate(tl.reqs):
        chain = _chain(req.lane, present)
        window_owned = any(
            act.prompt == req.prompt and act.base <= req.base and act.lane in chain
            for act in tl.acts
        )
        if index not in claimed and not window_owned:
            total += req.cost or 0
    return total


Ingest = Callable[[TelemetryStore, Sequence[LogRecord]], None]


def _one_batch(store: TelemetryStore, records: Sequence[LogRecord]) -> None:
    ingest(store, records)


def _each(store: TelemetryStore, records: Sequence[LogRecord]) -> None:
    for record in records:
        ingest(store, [record])


def _reversed_each(store: TelemetryStore, records: Sequence[LogRecord]) -> None:
    _each(store, list(reversed(records)))


def _open(records: Sequence[LogRecord], ingest_fn: Ingest) -> sqlite3.Connection:
    conn = open_db(":memory:")
    ingest_fn(make_store(conn), records)
    return conn


def _rows(
    records: Sequence[LogRecord], ids: Sequence[str], now: str, ingest_fn: Ingest
) -> tuple[list[Invocation], list[dict[str, object]]]:
    """Ingest, build and read back: the list `build_invocations` returned and the table rows."""
    with closing(_open(records, ingest_fn)) as conn:
        built = build_invocations(conn, ids, DeriveConfig(now=now))
        return built, read_invocations(conn)


def _scalar(conn: sqlite3.Connection, sql: str, params: Sequence[object] = ()) -> int:
    row = conn.execute(sql, params).fetchone()
    return int(row[0])


def _owned_micros(conn: sqlite3.Connection, session: str) -> int:
    return _scalar(
        conn,
        "SELECT coalesce(sum(cost_inv_micros), 0) FROM tel_invocation WHERE session_id = ?",
        (session,),
    )


def _request_micros(conn: sqlite3.Connection, session: str) -> int:
    return _scalar(
        conn,
        "SELECT coalesce(sum(cost_usd_micros), 0) FROM tel_api_request WHERE session_id = ?",
        (session,),
    )
