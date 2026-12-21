"""S05 pipeline M2, unit U10: the properties T6(a), T6(b) and T6(c) of the invocation builder.

Everything runs at database level: records go through the shipped `TelemetryStore`, the rows come
from `build_invocations` and `tel_invocation`. Three Hypothesis properties (50 derandomised
examples each) draw random timelines of one to three sessions, with at most four distinct base
times, equal-time ties, `seq` on some rows only, activations in sub-agent lanes, decision requests
shared by several activations, activations without a hook row, and duplicate hook copies (same
event and tool use id, another envelope id, a few milliseconds apart):

* (a) conservation: the sum of `cost_inv_micros` plus the cost of the requests that no activation
  owns equals the cost of every request. The unowned cost comes from `reference_unowned`, a
  reference written in `inv_properties_helpers.py` from the two rules of spec 5.4 step 6 (decision
  request, else same prompt with `t0` at or before the row, along the lane chain); it asks only
  "owned or not", so it does not depend on how ties are broken, and it imports nothing from
  `inv_ownership`. The lane chain follows the evidence the engine has: a lane's parent is known
  only from a row of that lane, so a walk up the tree stops at the first lane without a row. The
  property also reads the chains back from the stored rows with plain SQL and checks the model
  against them, so the two cannot drift.
* (b) idempotence: a second `build_invocations` with the same config returns an equal list, leaves
  `tel_invocation` equal but for `id` and `built_at`, and lists the sessions in the order given.
* (c) ingest order: records ingested in two seeded orders, in reverse, and as one batch give the
  same rows and the same list.

The pinned regressions of the three properties are in `test_inv_properties_pinned.py`; the model
of a timeline (the records it writes, its lane chains, the ingest orders and the SQL probes) is in
`inv_properties_helpers.py`. No guard module is imported, nothing is mocked, and no process,
socket or paid model is used.
"""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import closing
from dataclasses import dataclass
from typing import Final

from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.inv_properties_helpers import (
    AGENT,
    SEALED_NOW,
    TYPED,
    Act,
    Ingest,
    Req,
    Timeline,
    ToolRow,
    _chain,
    _each,
    _one_batch,
    _open,
    _owned_micros,
    _present_lanes,
    _request_micros,
    _reversed_each,
    _rows,
    _scalar,
    reference_unowned,
    stored_chains,
    timeline_records,
)
from tests.telemetry.pipeline.inv_support import FIXED_NOW, read_invocations, shuffled_ingest
from yakiire.telemetry.inv_write import build_invocations
from yakiire.telemetry.invocations import DeriveConfig, Invocation
from yakiire.telemetry.pipeline_types import LogRecord
from yakiire.telemetry.store import TelemetryStore

PROPERTY: Final = settings(max_examples=50, derandomize=True, deadline=None)

MISSING_SESSION: Final[str] = "S-missing"

LANES: Final[tuple[str, ...]] = ("main", "main", "A1", "A2")
GRID: Final[tuple[int, ...]] = (-1000, 0, 1000, 2500)  # at most four distinct base times
HOOK_SHIFTS: Final[tuple[int, ...]] = (-5, 0, 0, 0, 4)  # ms of a hook copy against its OTel row
SKILLS: Final[tuple[str, ...]] = ("alpha", "beta", "gamma")
PROMPTS: Final[tuple[str | None, ...]] = ("P1", "P1", "P2", None)
PLUGINS: Final[tuple[str | None, ...]] = (None, "pl-a", "pl-b")
TOKEN_CHOICES: Final[tuple[int, ...]] = (1, 20, 300)

NESTED: Final[str] = "nested-skill"

TRIGGERS: Final[tuple[str, ...]] = (AGENT, NESTED, TYPED, TYPED)
FRESH_SEQ: Final[int] = 100  # a seq no draw can make, used to keep two OTel rows apart


@dataclass(frozen=True, slots=True)
class World:
    """Several sessions, the clock of the build and the session ids in the order to build them."""

    timelines: tuple[Timeline, ...]
    now: str
    order: tuple[str, ...]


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


def _seeded(seed: int) -> Ingest:
    def run(store: TelemetryStore, records: Sequence[LogRecord]) -> None:
        shuffled_ingest(store, records, seed)

    return run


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
