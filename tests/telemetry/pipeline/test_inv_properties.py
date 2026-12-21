"""S05 pipeline M2, unit U10: the invariants T6(a), T6(b) and T6(c) of the invocation builder.

Everything runs at database level: records go through the shipped `TelemetryStore`, the rows come
from `build_invocations` and `tel_invocation`. Three Hypothesis properties (50 derandomised
examples each) draw random timelines of one to three sessions, with at most four distinct base
times, equal-time ties, `seq` on some rows only, activations in sub-agent lanes, decision requests
shared by several activations, activations without a hook row, and duplicate hook copies (same
event and tool use id, another envelope id, a few milliseconds apart):

* (a) conservation: the sum of `cost_inv_micros` plus the cost of the requests that no activation
  owns equals the cost of every request. The unowned cost comes from `reference_unowned`, a
  reference written here from the two rules of spec 5.4 step 6 (decision request, else same prompt
  with `t0` at or before the row, along the lane chain); it asks only "owned or not", so it does
  not depend on how ties are broken, and it imports nothing from `inv_ownership`. The lane chain
  follows the evidence the engine has: a lane's parent is known only from a row of that lane, so a
  walk up the tree stops at the first lane without a row. The property also reads the chains back
  from the stored rows with plain SQL and checks the model against them, so the two cannot drift.
* (b) idempotence: a second `build_invocations` with the same config returns an equal list, leaves
  `tel_invocation` equal but for `id` and `built_at`, and lists the sessions in the order given.
* (c) ingest order: records ingested in two seeded orders, in reverse, and as one batch give the
  same rows and the same list.

Each property has pinned regressions that a failing seed would reproduce, with expected values
typed from the spec tables of `inv_support` or written out here by hand: the unowned request R5 of
T3, every T4 variant, a decision request claimed from two lanes (D1: the first claimant in step-7
order owns it), a request in a sub-agent lane whose parent lane has no row (the chain stops there,
so the main lane owns nothing of it) and the same request once the parent lane has a row, ties that
only a content key tells apart (the lane; two typed hook copies with equal `ts`; two OTel rows with
equal `ts` that differ in `seq`, whose batch split shows which one ranks first), duplicate hook
copies, requests that tie on `ts`, and a build over five sessions in a non-sorted order. No guard
module is imported, nothing is mocked, and no process, socket or paid model is used.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.inv_support import (
    FIXED_NOW,
    MODEL,
    T3_SESSION,
    T4_SESSION,
    T4_VARIANTS,
    api_request_record,
    at,
    hook_event,
    ingest,
    make_store,
    otel_event,
    read_invocations,
    shuffled_ingest,
    t3_records,
    t4_records,
)
from yakiire.core.db import open_db
from yakiire.telemetry.inv_write import build_invocations, inv_key
from yakiire.telemetry.invocations import DeriveConfig, Invocation
from yakiire.telemetry.pipeline_types import LogRecord, Scalar
from yakiire.telemetry.store import TelemetryStore

PROPERTY: Final = settings(max_examples=50, derandomize=True, deadline=None)

CFG = DeriveConfig(now=FIXED_NOW)  # 2026-11-26T10:10:00.000Z: the rows below are unsealed
SEALED_NOW: Final[str] = "2026-12-20T00:00:00Z"  # 23 days later: every row below is sealed
MISSING_SESSION: Final[str] = "S-missing"

MAIN: Final[str] = "main"
LANE_PARENT: Final[Mapping[str, str | None]] = MappingProxyType(
    {"main": None, "A1": "main", "A2": "A1"}
)
LANES: Final[tuple[str, ...]] = ("main", "main", "A1", "A2")
GRID: Final[tuple[int, ...]] = (-1000, 0, 1000, 2500)  # at most four distinct base times
HOOK_SHIFTS: Final[tuple[int, ...]] = (-5, 0, 0, 0, 4)  # ms of a hook copy against its OTel row
SKILLS: Final[tuple[str, ...]] = ("alpha", "beta", "gamma")
PROMPTS: Final[tuple[str | None, ...]] = ("P1", "P1", "P2", None)
PLUGINS: Final[tuple[str | None, ...]] = (None, "pl-a", "pl-b")
TOKEN_CHOICES: Final[tuple[int, ...]] = (1, 20, 300)
AGENT: Final[str] = "claude-proactive"
NESTED: Final[str] = "nested-skill"
TYPED: Final[str] = "user-slash"
TRIGGERS: Final[tuple[str, ...]] = (AGENT, NESTED, TYPED, TYPED)
FRESH_SEQ: Final[int] = 100  # a seq no draw can make, used to keep two OTel rows apart

T3_UNOWNED_MICROS: Final[int] = 999  # R5 of T3 lies in prompt P2, which no activation owns
T3_REQUEST_MICROS: Final[int] = 1999  # 100 + 200 + 300 + 400 + 999
T3_OWNED_MICROS: Final[int] = 1000  # alpha 100 plus beta 900
#: Cost of every request of each T4 variant (R0 40, R1 100 or 101, R9 7); all of it is owned.
T4_TOTAL_MICROS: Final[Mapping[str, int]] = MappingProxyType(
    {
        "shared_decision": 140,
        "r1_101": 141,
        "later_decision": 147,
        "equal_t0": 141,
        "same_skill_equal_t0": 141,
    }
)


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


@dataclass(frozen=True, slots=True)
class World:
    """Several sessions, the clock of the build and the session ids in the order to build them."""

    timelines: tuple[Timeline, ...]
    now: str
    order: tuple[str, ...]


def _act(
    skill: str,
    trigger: str,
    base: int,
    prompt: str | None,
    lane: str,
    *,
    decision: int | None = None,
    shifts: tuple[int, ...] = (0,),
    seq: int | None = None,
    plugin: str | None = None,
) -> Act:
    return Act(skill, trigger, base, prompt, lane, decision, shifts, seq, plugin)


def _req(
    base: int,
    prompt: str | None,
    lane: str,
    cost: int | None,
    *,
    seq: int | None = None,
    tokens: int = 10,
) -> Req:
    return Req(base, prompt, lane, cost, seq, tokens)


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


def reference_total(tl: Timeline) -> int:
    """The cost of every request of the timeline (a request without a cost counts 0)."""
    return sum(req.cost or 0 for req in tl.reqs)


_BASES = st.sampled_from(GRID)
_PROMPT_CHOICES = st.sampled_from(PROMPTS)
_LANE_CHOICES = st.sampled_from(LANES)
_SEQS = st.one_of(st.none(), st.integers(min_value=0, max_value=3))


@st.composite
def timelines(draw: st.DrawFn, session: str) -> Timeline:
    """A random session: 0 to 6 requests, 1 to 5 activations, 0 to 3 tool rows."""
    reqs = tuple(
        Req(
            base=draw(_BASES),
            prompt=draw(_PROMPT_CHOICES),
            lane=draw(_LANE_CHOICES),
            cost=draw(st.one_of(st.none(), st.integers(min_value=1, max_value=999))),
            seq=draw(_SEQS),
            tokens=draw(st.sampled_from(TOKEN_CHOICES)),
        )
        for _ in range(draw(st.integers(min_value=0, max_value=6)))
    )
    acts: list[Act] = []
    typed: set[tuple[str, str | None]] = set()
    otel_keys: set[tuple[int, str | None, int | None]] = set()
    for index in range(draw(st.integers(min_value=1, max_value=5))):
        trigger = draw(st.sampled_from(TRIGGERS))
        skill = draw(st.sampled_from(SKILLS))
        base = draw(_BASES)
        prompt = draw(_PROMPT_CHOICES)
        if trigger == TYPED:
            # One typed command per (skill, prompt): its second hook copy could be taken by a
            # second activation, which would move its `t0` by a reason the reference ignores.
            if (skill, prompt) in typed:
                trigger = AGENT
            else:
                typed.add((skill, prompt))
        seq = draw(_SEQS)
        if (base, prompt, seq) in otel_keys:
            seq = FRESH_SEQ + index  # two OTel rows with one content key would be ONE row
        otel_keys.add((base, prompt, seq))
        decision: int | None = None
        if reqs and trigger != TYPED:
            decision = draw(st.one_of(st.none(), st.integers(0, len(reqs) - 1)))
        acts.append(
            Act(
                skill=skill,
                trigger=trigger,
                base=base,
                prompt=prompt,
                lane=draw(_LANE_CHOICES),
                decision=decision,
                shifts=tuple(draw(st.lists(st.sampled_from(HOOK_SHIFTS), max_size=2))),
                seq=seq,
                plugin=draw(st.sampled_from(PLUGINS)),
            )
        )
    tools = tuple(
        ToolRow(
            base=draw(_BASES),
            prompt=draw(_PROMPT_CHOICES),
            lane=draw(_LANE_CHOICES),
            name=draw(st.sampled_from(("Read", "Bash"))),
            ok=draw(st.booleans()),
        )
        for _ in range(draw(st.integers(min_value=0, max_value=3)))
    )
    return Timeline(session, tuple(acts), reqs, tools)


@st.composite
def worlds(draw: st.DrawFn) -> World:
    """One to three sessions, a build order (sometimes with an unknown id) and a clock."""
    count = draw(st.integers(min_value=1, max_value=3))
    sessions = tuple(draw(timelines(f"S-P{i}")) for i in range(count))
    ids = [tl.session for tl in sessions]
    if draw(st.booleans()):
        ids.append(MISSING_SESSION)
    order = tuple(draw(st.permutations(ids)))
    now = draw(st.sampled_from((FIXED_NOW, SEALED_NOW)))
    return World(sessions, now, order)


Ingest = Callable[[TelemetryStore, Sequence[LogRecord]], None]


def _one_batch(store: TelemetryStore, records: Sequence[LogRecord]) -> None:
    ingest(store, records)


def _each(store: TelemetryStore, records: Sequence[LogRecord]) -> None:
    for record in records:
        ingest(store, [record])


def _reversed_each(store: TelemetryStore, records: Sequence[LogRecord]) -> None:
    _each(store, list(reversed(records)))


def _seeded(seed: int) -> Ingest:
    def run(store: TelemetryStore, records: Sequence[LogRecord]) -> None:
        shuffled_ingest(store, records, seed)

    return run


INGEST_FNS: Final[tuple[Ingest, ...]] = (_one_batch, _each, _reversed_each)
INGEST_IDS: Final[tuple[str, ...]] = ("one-batch", "each", "reversed")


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


def _ids(conn: sqlite3.Connection) -> list[str]:
    return [str(row[0]) for row in conn.execute("SELECT id FROM tel_invocation ORDER BY id")]


def _session_runs(rows: Sequence[Invocation]) -> list[str]:
    runs: list[str] = []
    for row in rows:
        if not runs or runs[-1] != row.session_id:
            runs.append(row.session_id)
    return runs


def _all_records(world: World) -> list[LogRecord]:
    return [record for tl in world.timelines for record in timeline_records(tl)]


@PROPERTY
@given(world=worlds())
def test_cost_is_conserved(world: World) -> None:
    """T6(a): owned cost plus unowned cost is the cost of every request, per session and in all."""
    with closing(_open(_all_records(world), _one_batch)) as conn:
        built = build_invocations(conn, world.order, DeriveConfig(now=world.now))
        for tl in world.timelines:
            present = _present_lanes(tl)
            for lane, chain in stored_chains(conn, tl.session).items():
                assert _chain(lane, present) == chain  # the model sees the lanes the rows show
            assert _request_micros(conn, tl.session) == reference_total(tl)
            owned = _owned_micros(conn, tl.session)
            assert owned + reference_unowned(tl) == reference_total(tl)
        stored = _scalar(conn, "SELECT coalesce(sum(cost_inv_micros), 0) FROM tel_invocation")
    assert stored == sum(row.cost_inv_micros or 0 for row in built)


@PROPERTY
@given(world=worlds())
def test_build_twice_is_the_same_build(world: World) -> None:
    """T6(b): a second build returns an equal list and equal rows, sessions in the given order."""
    cfg = DeriveConfig(now=world.now)
    with closing(_open(_all_records(world), _one_batch)) as conn:
        first = build_invocations(conn, world.order, cfg)
        rows_first = read_invocations(conn)
        second = build_invocations(conn, world.order, cfg)
        rows_second = read_invocations(conn)
    assert second == first
    assert rows_second == rows_first
    assert len(first) == sum(len(tl.acts) for tl in world.timelines)  # one row per OTel activation
    assert _session_runs(first) == [s for s in world.order if s != MISSING_SESSION]


@PROPERTY
@given(world=worlds(), seeds=st.tuples(st.integers(0, 9999), st.integers(0, 9999)))
def test_ingest_order_does_not_change_the_rows(world: World, seeds: tuple[int, int]) -> None:
    """T6(c): two seeded orders, the reverse order and one batch all build the same rows."""
    records = _all_records(world)
    ids, now = world.order, world.now
    expected_list, expected_rows = _rows(records, ids, now, _each)
    for ingest_fn in (_seeded(seeds[0]), _seeded(seeds[1]), _reversed_each, _one_batch):
        built, rows = _rows(records, ids, now, ingest_fn)
        assert rows == expected_rows
        assert built == expected_list


# Pinned regressions. Each expected value is typed from the spec or worked out by hand.


def test_t3_cost_is_conserved_with_the_unowned_request_of_the_spec() -> None:
    with closing(_open(t3_records(), _one_batch)) as conn:
        build_invocations(conn, [T3_SESSION], CFG)
        owned = _owned_micros(conn, T3_SESSION)
        everything = _request_micros(conn, T3_SESSION)
    assert everything == T3_REQUEST_MICROS
    assert owned == T3_OWNED_MICROS
    assert owned + T3_UNOWNED_MICROS == everything


@pytest.mark.parametrize("variant", T4_VARIANTS)
def test_t4_variants_conserve_cost_through_the_batch_split(variant: str) -> None:
    with closing(_open(t4_records(variant), _one_batch)) as conn:
        build_invocations(conn, [T4_SESSION], CFG)
        owned = _owned_micros(conn, T4_SESSION)
        everything = _request_micros(conn, T4_SESSION)
    assert everything == T4_TOTAL_MICROS[variant]
    assert owned == everything  # every request of T4 is owned: nothing is left over


@pytest.mark.parametrize(("now", "ids_stay"), [(FIXED_NOW, False), (SEALED_NOW, True)])
def test_second_build_of_t3_equals_the_first(now: str, ids_stay: bool) -> None:
    cfg = DeriveConfig(now=now)
    with closing(_open(t3_records(), _one_batch)) as conn:
        first = build_invocations(conn, [T3_SESSION], cfg)
        rows_first, ids_first = read_invocations(conn), _ids(conn)
        second = build_invocations(conn, [T3_SESSION], cfg)
        rows_second, ids_second = read_invocations(conn), _ids(conn)
    assert len(first) == 2  # alpha and beta
    assert second == first
    assert rows_second == rows_first
    # An unsealed row is rewritten with a new id, a sealed row is never touched.
    assert (ids_second == ids_first) is ids_stay


def test_sessions_are_built_in_the_order_given() -> None:
    order = ["S-e", "S-b", "S-d", "S-a", "S-c"]  # five ids, none of them in sorted order
    sessions = [
        Timeline(
            session,
            (_act("alpha", TYPED, 0, "P1", MAIN, seq=0),),
            (_req(1000, "P1", MAIN, 10),),
            (),
        )
        for session in order
    ]
    records = [record for tl in sessions for record in timeline_records(tl)]
    built, rows = _rows(records, order, FIXED_NOW, _one_batch)
    assert [row.session_id for row in built] == order
    assert sorted(str(row["session_id"]) for row in rows) == sorted(order)
    assert all(row["cost_inv_micros"] == 10 for row in rows)


SHARED_DECISION = Timeline(
    "S-D1",
    (
        _act("alpha", AGENT, 0, "P1", MAIN, decision=0, seq=0),
        _act("beta", AGENT, 1000, "P1", "A1", decision=0, seq=1),
    ),
    (
        _req(-1000, "P1", MAIN, 41),
        _req(1000, "P1", MAIN, 100),
        _req(1000, "P1", "A1", 30),
    ),
    (),
)


@pytest.mark.parametrize("ingest_fn", INGEST_FNS, ids=INGEST_IDS)
def test_shared_decision_request_belongs_to_the_first_claimant(ingest_fn: Ingest) -> None:
    """Both activations name R0; alpha comes first in step-7 order, so alpha owns it (D1)."""
    _, rows = _rows(timeline_records(SHARED_DECISION), ["S-D1"], FIXED_NOW, ingest_fn)
    costs = {
        str(row["skill_key"]): (
            row["cost_decision_micros"],
            row["cost_window_micros"],
            row["cost_inv_micros"],
        )
        for row in rows
    }
    # R0 (41) to alpha; R1 (100) is alpha's window; R2 (30) is beta's window; beta owns no
    # decision request, so its decision cost is None and the 41 of R0 is counted once.
    assert costs == {"alpha": (41, 100, 141), "beta": (None, 30, 30)}
    assert reference_unowned(SHARED_DECISION) == 0


TIE = Timeline(
    "S-TIE",
    (
        _act("alpha", AGENT, 0, "P1", MAIN, shifts=(), seq=0, plugin="pl-a"),
        _act("alpha", AGENT, 0, "P1", "A1", shifts=(), seq=1, plugin="pl-b"),
    ),
    (_req(1000, "P1", MAIN, 7), _req(1000, "P1", "A1", 9)),
    (),
)


def test_tied_activations_do_not_depend_on_ingest_order() -> None:
    """Same skill, same `t0`, no tool use id: only the lane tells the rows apart (step-7 tie)."""
    records = timeline_records(TIE)
    built_each, rows_each = _rows(records, ["S-TIE"], FIXED_NOW, _each)
    built_back, rows_back = _rows(records, ["S-TIE"], FIXED_NOW, _reversed_each)
    assert rows_back == rows_each
    assert built_back == built_each
    assert sorted(str(row["lane"]) for row in rows_each) == ["A1", "main"]
    assert {str(row["inv_key"]) for row in rows_each} == {
        inv_key("S-TIE", "P1", "alpha", "agent", ordinal) for ordinal in (0, 1)
    }
    assert sorted(int(str(row["cost_inv_micros"])) for row in rows_each) == [7, 9]


@pytest.mark.parametrize("ingest_fn", INGEST_FNS, ids=INGEST_IDS)
@pytest.mark.parametrize(
    ("shifts", "version", "t0_offset"),
    [
        (
            (4, -5),
            "v1",
            -5,
        ),  # the second copy is earlier: it wins and moves `t0` before the OTel row
        ((2, 2), "v0", 0),  # equal times: the smaller envelope id wins
        ((-3, 6), "v0", -3),  # the first copy is earlier
    ],
)
def test_duplicate_hook_pair_keeps_the_earliest_copy(
    shifts: tuple[int, ...], version: str, t0_offset: int, ingest_fn: Ingest
) -> None:
    tl = Timeline("S-DUP", (_act("alpha", AGENT, 0, "P1", MAIN, shifts=shifts, seq=0),), (), ())
    _, rows = _rows(timeline_records(tl), ["S-DUP"], FIXED_NOW, ingest_fn)
    assert [(row["skill_version"], row["t0"]) for row in rows] == [(version, at(t0_offset))]


SEQ_TIE = Timeline(
    "S-SEQ",
    (_act("alpha", TYPED, 0, "P1", MAIN, seq=0),),
    (
        _req(1000, "P1", MAIN, 1, seq=None, tokens=1),
        _req(1000, "P1", MAIN, 2, seq=0, tokens=20),
        _req(1000, "P1", MAIN, 4, seq=1, tokens=300),
    ),
    (),
)


@pytest.mark.parametrize("ingest_fn", INGEST_FNS, ids=INGEST_IDS)
def test_requests_with_one_timestamp_are_ordered_by_seq_not_by_arrival(ingest_fn: Ingest) -> None:
    """A request without `seq` sorts before seq 0 and 1; the first one gives `ctx_abs`."""
    _, rows = _rows(timeline_records(SEQ_TIE), ["S-SEQ"], FIXED_NOW, ingest_fn)
    assert len(rows) == 1
    row = rows[0]
    assert row["ctx_abs_tokens"] == 1  # the request without seq (1 token), not 20 or 300
    assert row["cost_decision_micros"] is None
    assert row["cost_window_micros"] == 7
    assert row["cost_inv_micros"] == 7


ORPHAN_LANE = Timeline(
    "S-ORPH",
    (_act("alpha", TYPED, 0, "P1", MAIN, seq=0),),
    (_req(1000, "P1", "A2", 5),),
    (),
)
BRIDGED_LANE = replace(
    ORPHAN_LANE,
    session="S-BRIDGE",
    tools=(ToolRow(0, "P2", "A1", "Read", True),),
)


@pytest.mark.parametrize(
    ("tl", "chain", "owned", "unowned"),
    [
        (ORPHAN_LANE, ("A2", "A1"), 0, 5),
        (BRIDGED_LANE, ("A2", "A1", MAIN), 5, 0),
    ],
    ids=["no-row-in-A1", "a-row-in-A1"],
)
def test_a_lane_reaches_main_only_through_lanes_that_have_rows(
    tl: Timeline, chain: tuple[str, ...], owned: int, unowned: int
) -> None:
    """Spec 5.4 step 6 with the `lane_chains` rule: lane A2 reaches `main` only through rows.

    The request of lane A2 (5 micros, prompt P1) belongs to the typed alpha of `main` (prompt P1,
    earlier) only when the walk A2, A1, main is known. The parent of A2 is A1, from the A2 row. The
    parent of A1 needs a row of A1: there is none in the first timeline (the walk stops at A1 and
    the 5 stay unowned) and a tool row in the second (alpha owns the 5).
    """
    with closing(_open(timeline_records(tl), _one_batch)) as conn:
        build_invocations(conn, [tl.session], CFG)
        assert stored_chains(conn, tl.session)["A2"] == chain
        assert _request_micros(conn, tl.session) == 5
        assert _owned_micros(conn, tl.session) == owned
    assert _chain("A2", _present_lanes(tl)) == chain
    assert reference_unowned(tl) == unowned


HOOK_COPY_TIE = Timeline(
    "S-HKT",
    (_act("alpha", TYPED, 0, "P1", MAIN, shifts=(0, 0), seq=0),),
    (),
    (),
)


@pytest.mark.parametrize("ingest_fn", INGEST_FNS, ids=INGEST_IDS)
def test_typed_hook_copies_at_one_instant_pair_by_row_key_not_by_arrival(ingest_fn: Ingest) -> None:
    """Two typed hook rows without a tool use id are two rows, keyed by their envelope ids.

    Both lie at the instant of the OTel row. The OTel row takes the first of them in content order,
    the one with the smaller key (`...-env-0-0`, version v0), whichever copy arrived first.
    """
    _, rows = _rows(timeline_records(HOOK_COPY_TIE), ["S-HKT"], FIXED_NOW, ingest_fn)
    assert [row["skill_version"] for row in rows] == ["v0"]


SEQ_PAIR = Timeline(
    "S-SQP",
    (
        _act("alpha", TYPED, 0, "P1", MAIN, shifts=(), seq=0, plugin="pl-a"),
        _act("alpha", TYPED, 0, "P1", MAIN, shifts=(), seq=1, plugin="pl-b"),
    ),
    (_req(1000, "P1", MAIN, 9),),
    (),
)


@pytest.mark.parametrize("ingest_fn", INGEST_FNS, ids=INGEST_IDS)
def test_activations_at_one_instant_rank_by_row_key_not_by_arrival(ingest_fn: Ingest) -> None:
    """Same skill, prompt, lane and instant, no hook row: `seq` and the plugin tell the rows apart.

    Equal `t0` always batch (spec 5.4 step 7), so the window total of 9 splits 5 and 4 and the
    rank of a row decides which of the two plugins gets which share. The rank comes from the row
    key, a content hash, so every arrival order must give the rows the first order gave.
    """
    records = timeline_records(SEQ_PAIR)
    expected_list, expected_rows = _rows(records, ["S-SQP"], FIXED_NOW, _each)
    built, rows = _rows(records, ["S-SQP"], FIXED_NOW, ingest_fn)
    assert sorted(int(str(row["cost_inv_micros"])) for row in expected_rows) == [4, 5]
    assert rows == expected_rows
    assert built == expected_list
