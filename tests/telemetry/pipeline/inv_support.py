"""Shared test support of the S05 milestone M2 (invocation builder, measures, rollup).

Plain helpers, no conftest and no guard module. It holds: a settable clock for the store
(`StoreClock`), a store factory (`make_store`), record builders for hook and OTel rows
(`hook_event`, `otel_event`, `api_request_record`), the two ingest drivers (`ingest`,
`shuffled_ingest`), the T3 and T4 timelines of spec S05 section 6 (`t3_records`, `t4_records`)
with their expected values (`T3_EXPECTED`, `T4_EXPECTED`), and `read_invocations`.

Facts the builders rely on (read in `store_rows`):

* a hook row with a `tool_use_id` is keyed `t:<event>:<tool_use_id>`; a hook row without one is
  keyed `h:<envelope_id>`, so every hook row carries the attribute `envelope_id`, which the store
  also reads for the `(ts, envelope_id)` upsert;
* an OTel row without a `tool_use_id` (every row but `tool_result` and `tool_decision`) is keyed by
  `session_id`, `event_name`, `ts`, `seq` and `prompt_id`, and written with `INSERT OR IGNORE`: two
  such rows that agree on all five fields are ONE row, whichever is ingested first. The T4 builders
  therefore pin `seq` (the first activation of a timeline has `seq` 0, the second `seq` 1), so that
  activations at equal `ts` survive ingest in any order;
* `tel_batch.received_at` is the STORE clock at ingest, so a test that ingests late data sets the
  `StoreClock` to a time at or after the previous rollup before it does.

PROPOSALS where the spec is silent: the tool use ids of the T3 `Read` and `Bash` results are
`T-read` and `T-bash`; the token counts of R4 and R5 (T3) and of R0, R1 and R9 (T4) are small
numbers that no expected value depends on; a T4 Skill `tool_result` carries the timestamp of its
activation; T4 variants `equal_t0` and `same_skill_equal_t0` use `R1` cost 101 so that the rank of
the first activation shows in the window split.
"""

from __future__ import annotations

import random
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import replace
from types import MappingProxyType
from typing import Final

from tests.telemetry.pipeline.store_support import make_record
from yakiire.core.clock import format_utc_ms, parse_utc
from yakiire.telemetry.pipeline_types import DecodeResult, IngestSummary, LogRecord, Scalar
from yakiire.telemetry.store import TelemetryStore

FIXED_NOW: Final[str] = "2026-11-26T10:10:00.000Z"
PSEUDONYM_KEY: Final[bytes] = b"k" * 32
DEFAULT_USER: Final[str] = "ur-1"
MODEL: Final[str] = "claude-sonnet-5-5"
T3_SESSION: Final[str] = "S-T3"
T4_SESSION: Final[str] = "S-T4"
PROMPT_P1: Final[str] = "P1"
PROMPT_P2: Final[str] = "P2"
T4_VARIANTS: Final[tuple[str, ...]] = (
    "shared_decision",
    "r1_101",
    "later_decision",
    "equal_t0",
    "same_skill_equal_t0",
)

_BASE_MS: Final[int] = parse_utc("2026-11-26T10:00:00.000Z")
_FIVE_MINUTES_MS: Final[int] = 300_000
_UNREAD_COLUMNS: Final[frozenset[str]] = frozenset({"id", "built_at"})


class StoreClock:
    """A settable clock for the store (implements `core.clock.Clock`; not a test class)."""

    def __init__(self, now: str = FIXED_NOW) -> None:
        self._ms = parse_utc(now)

    def now_ms(self) -> int:
        """The milliseconds since the Unix epoch the clock stands at."""
        return self._ms

    def set(self, now: str) -> None:
        """Move the clock to `now` (`...Z` text); a bad text is a `ValueError`."""
        self._ms = parse_utc(now)

    def advance_ms(self, ms: int) -> None:
        """Move the clock forward by `ms` milliseconds; a negative number is a `ValueError`."""
        if ms < 0:
            raise ValueError("a clock only advances by a non-negative number of milliseconds")
        self._ms += ms


def make_store(conn: sqlite3.Connection, *, clock: StoreClock | None = None) -> TelemetryStore:
    """A `TelemetryStore` over `conn` with the test key and the given clock (else a new one)."""
    return TelemetryStore(
        conn,
        pseudonym_key=PSEUDONYM_KEY,
        clock=clock if clock is not None else StoreClock(),
    )


def at(offset_ms: int) -> str:
    """The timestamp `offset_ms` after `2026-11-26T10:00:00.000Z` (negative for before)."""
    return format_utc_ms(_BASE_MS + offset_ms)


def hook_event(
    event: str,
    *,
    session: str,
    ts: str,
    prompt: str | None,
    tool_use_id: str | None = None,
    skill: str | None = None,
    envelope_id: str,
    **attrs: Scalar,
) -> LogRecord:
    """A hook record; `envelope_id` (and `skill`, when given) are kept as attributes."""
    kept: dict[str, Scalar] = {"envelope_id": envelope_id}
    if skill is not None:
        kept["skill"] = skill
    kept.update(attrs)
    return make_record(
        source="hook",
        event_name=event,
        ts=ts,
        session_id=session,
        prompt_id=prompt,
        tool_use_id=tool_use_id,
        skill_key=skill,
        attrs=MappingProxyType(kept),
    )


def otel_event(
    event_name: str,
    *,
    ts: str,
    session: str,
    prompt: str | None,
    seq: int | None = None,
    skill: str | None = None,
    tool_use_id: str | None = None,
    request_id: str | None = None,
    agent_id: str | None = None,
    parent_agent_id: str | None = None,
    **attrs: Scalar,
) -> LogRecord:
    """An OTel record; a `skill_activated` record also keeps `skill.name` as an attribute."""
    kept: dict[str, Scalar] = dict(attrs)
    if skill is not None and event_name == "skill_activated":
        kept.setdefault("skill.name", skill)
    return make_record(
        source="otel",
        event_name=event_name,
        ts=ts,
        seq=seq,
        session_id=session,
        prompt_id=prompt,
        agent_id=agent_id,
        parent_agent_id=parent_agent_id,
        tool_use_id=tool_use_id,
        request_id=request_id,
        skill_key=skill,
        attrs=MappingProxyType(kept),
    )


def api_request_record(
    request_id: str,
    *,
    ts: str,
    cost_micros: int | None,
    input_tokens: int,
    cache_read: int,
    cache_creation: int,
    model: str,
    prompt: str | None,
    agent_id: str | None = None,
    tag_skill: str | None = None,
    seq: int | None = None,
    session: str = T3_SESSION,
) -> LogRecord:
    """An OTel `api_request` record; a `cost_micros` of None sends no cost at all."""
    kept: dict[str, Scalar] = {
        "model": model,
        "input_tokens": input_tokens,
        "cache_read_tokens": cache_read,
        "cache_creation_tokens": cache_creation,
    }
    if cost_micros is not None:
        kept["cost_usd_micros"] = cost_micros
    if tag_skill is not None:
        kept["skill.name"] = tag_skill
    return make_record(
        source="otel",
        event_name="api_request",
        ts=ts,
        seq=seq,
        session_id=session,
        prompt_id=prompt,
        agent_id=agent_id,
        request_id=request_id,
        attrs=MappingProxyType(kept),
    )


def ingest(
    store: TelemetryStore,
    records: Sequence[LogRecord],
    *,
    user: str = DEFAULT_USER,
    channel: str = "replay",
) -> IngestSummary:
    """Write `records` as ONE batch; every record gets `user` as its rank 1 user candidate."""
    stamped = [replace(rec, user_candidates=((1, user),)) for rec in records]
    result = DecodeResult(
        records=stamped,
        rejected={},
        ignored=0,
        attrs_dropped=0,
        unknown_events={},
        bytes_in=0,
    )
    return store.ingest(result, channel=channel)


def shuffled_ingest(
    store: TelemetryStore,
    records: Sequence[LogRecord],
    seed: int,
    *,
    user: str = DEFAULT_USER,
) -> None:
    """Write each record as its own batch, in the order `random.Random(seed)` gives."""
    if not records:
        raise ValueError("shuffled_ingest needs at least one record")
    order = list(records)
    random.Random(seed).shuffle(order)
    for rec in order:
        ingest(store, [rec], user=user)


def t3_records() -> list[LogRecord]:
    """The rows of spec S05 section 6, T3 (windows and ownership), in timeline order."""
    session = T3_SESSION

    def request(
        key: str, offset: int, cost: int, tokens: tuple[int, int, int], prompt: str
    ) -> LogRecord:
        return api_request_record(
            key,
            ts=at(offset),
            cost_micros=cost,
            input_tokens=tokens[0],
            cache_read=tokens[1],
            cache_creation=tokens[2],
            model=MODEL,
            prompt=prompt,
        )

    return [
        otel_event(
            "skill_activated",
            ts=at(0),
            session=session,
            prompt=PROMPT_P1,
            skill="alpha",
            invocation_trigger="user-slash",
        ),
        hook_event(
            "skill.user_typed",
            session=session,
            ts=at(0),
            prompt=PROMPT_P1,
            skill="alpha",
            envelope_id="env-alpha-typed",
            expansion_type="slash_command",
        ),
        request("R1", 1000, 100, (10, 1000, 0), PROMPT_P1),
        otel_event(
            "tool_result",
            ts=at(2000),
            session=session,
            prompt=PROMPT_P1,
            tool_use_id="T-read",
            tool_name="Read",
            success=True,
        ),
        request("R2", 3000, 200, (20, 1500, 100), PROMPT_P1),
        otel_event(
            "skill_activated",
            ts=at(3600),
            session=session,
            prompt=PROMPT_P1,
            skill="beta",
            invocation_trigger="claude-proactive",
        ),
        hook_event(
            "skill.agent_chosen",
            session=session,
            ts=at(3600),
            prompt=PROMPT_P1,
            tool_use_id="T1",
            skill="beta",
            envelope_id="env-beta-chosen",
        ),
        otel_event(
            "tool_result",
            ts=at(3700),
            session=session,
            prompt=PROMPT_P1,
            tool_use_id="T1",
            request_id="R2",
            tool_name="Skill",
            success=True,
            duration_ms=7,
        ),
        request("R3", 4000, 300, (5, 2500, 0), PROMPT_P1),
        otel_event(
            "tool_result",
            ts=at(5000),
            session=session,
            prompt=PROMPT_P1,
            tool_use_id="T-bash",
            tool_name="Bash",
            success=False,
        ),
        request("R4", 6000, 400, (3, 2700, 0), PROMPT_P1),
        request("R5", _FIVE_MINUTES_MS, 999, (7, 100, 0), PROMPT_P2),
    ]


def t4_records(variant: str) -> list[LogRecord]:
    """The rows of spec S05 section 6, T4 and T4b (batches), for one of `T4_VARIANTS`.

    Two activations (tool use ids T1 and T2) of one session, each with an OTel `skill_activated`
    row (pinned `seq` 0 and 1), a hook `skill.agent_chosen` row and a Skill `tool_result`; the
    decision request R0 (cost 40) lies before them and R1 at 01.000. `later_decision` moves the
    decision of T2 to R9 (cost 7) at 00.005; the two equal-`t0` variants put both activations at
    00.000, `same_skill_equal_t0` with the same skill.
    """
    if variant not in T4_VARIANTS:
        raise ValueError(f"variant must be one of {', '.join(T4_VARIANTS)}")
    equal_t0 = variant in ("equal_t0", "same_skill_equal_t0")
    first_skill = "alpha"
    second_skill = "alpha" if variant == "same_skill_equal_t0" else "beta"
    second_t0 = 0 if equal_t0 else 10
    second_decision = "R9" if variant == "later_decision" else "R0"
    r1_cost = 100 if variant in ("shared_decision", "later_decision") else 101

    def request(key: str, offset: int, cost: int, cache_read: int) -> LogRecord:
        return api_request_record(
            key,
            ts=at(offset),
            cost_micros=cost,
            input_tokens=10,
            cache_read=cache_read,
            cache_creation=0,
            model=MODEL,
            prompt=PROMPT_P1,
            session=T4_SESSION,
        )

    rows = [request("R0", -1000, 40, 100)]
    if variant == "later_decision":
        rows.append(request("R9", 5, 7, 110))
    rows.append(request("R1", 1000, r1_cost, 200))
    for index, (skill, tool_use_id, offset, decision) in enumerate(
        (
            (first_skill, "T1", 0, "R0"),
            (second_skill, "T2", second_t0, second_decision),
        )
    ):
        rows.extend(_activation(skill, tool_use_id, offset, decision, seq=index))
    return rows


def _activation(
    skill: str, tool_use_id: str, offset: int, decision_request: str, *, seq: int
) -> list[LogRecord]:
    """OTel activation, hook activation and Skill `tool_result` of one T4 activation."""
    return [
        otel_event(
            "skill_activated",
            ts=at(offset),
            session=T4_SESSION,
            prompt=PROMPT_P1,
            seq=seq,
            skill=skill,
            invocation_trigger="claude-proactive",
        ),
        hook_event(
            "skill.agent_chosen",
            session=T4_SESSION,
            ts=at(offset),
            prompt=PROMPT_P1,
            tool_use_id=tool_use_id,
            skill=skill,
            envelope_id=f"env-{tool_use_id}",
        ),
        otel_event(
            "tool_result",
            ts=at(offset),
            session=T4_SESSION,
            prompt=PROMPT_P1,
            tool_use_id=tool_use_id,
            request_id=decision_request,
            tool_name="Skill",
            success=True,
        ),
    ]


def _t3_row(**columns: object) -> Mapping[str, object]:
    return MappingProxyType(dict(columns))


#: Expected `tel_invocation` values of T3 by skill (spec S05 section 6; `tools` is `tools_json`
#: parsed). R5 (cost 999) is unowned: 1000 owned plus 999 unowned is 1999, all requests.
T3_EXPECTED: Final[Mapping[str, Mapping[str, object]]] = MappingProxyType(
    {
        "alpha": _t3_row(
            kind="user",
            cost_decision_micros=None,
            cost_window_micros=100,
            cost_inv_micros=100,
            ctx_abs_tokens=1010,
            ctx_added_tokens=None,
            latency_ms=2000,
            load_ms=None,
            tools=MappingProxyType({"Read": 1}),
            error_count=0,
        ),
        "beta": _t3_row(
            kind="agent",
            cost_decision_micros=200,
            cost_window_micros=700,
            cost_inv_micros=900,
            ctx_abs_tokens=1620,
            ctx_added_tokens=885,
            latency_ms=2400,
            load_ms=7,
            tools=MappingProxyType({"Bash": 1}),
            error_count=1,
        ),
    }
)


def _t4_row(
    skill: str, size: int, rank: int, decision: int, window: int, inv: int
) -> Mapping[str, object]:
    return MappingProxyType(
        {
            "skill_key": skill,
            "kind": "agent",
            "batch_size": size,
            "batch_rank": rank,
            "cost_decision_micros": decision,
            "cost_window_micros": window,
            "cost_inv_micros": inv,
        }
    )


#: Expected `tel_invocation` values of T4 by variant and tool use id (spec S05 section 6).
T4_EXPECTED: Final[Mapping[str, Mapping[str, Mapping[str, object]]]] = MappingProxyType(
    {
        "shared_decision": MappingProxyType(
            {"T1": _t4_row("alpha", 2, 0, 20, 50, 70), "T2": _t4_row("beta", 2, 1, 20, 50, 70)}
        ),
        "r1_101": MappingProxyType(
            {"T1": _t4_row("alpha", 2, 0, 20, 51, 71), "T2": _t4_row("beta", 2, 1, 20, 50, 70)}
        ),
        "later_decision": MappingProxyType(
            {"T1": _t4_row("alpha", 1, 0, 40, 0, 40), "T2": _t4_row("beta", 1, 0, 7, 100, 107)}
        ),
        "equal_t0": MappingProxyType(
            {"T1": _t4_row("alpha", 2, 0, 20, 51, 71), "T2": _t4_row("beta", 2, 1, 20, 50, 70)}
        ),
        "same_skill_equal_t0": MappingProxyType(
            {"T1": _t4_row("alpha", 2, 0, 20, 51, 71), "T2": _t4_row("alpha", 2, 1, 20, 50, 70)}
        ),
    }
)


def read_invocations(conn: sqlite3.Connection) -> list[dict[str, object]]:
    """Every `tel_invocation` row but its `id` and `built_at`, by (session, t0, skill, key).

    A connection without the table raises `sqlite3.OperationalError`, unchanged.
    """
    cursor = conn.execute(
        "SELECT * FROM tel_invocation ORDER BY session_id, t0, skill_key, inv_key"
    )
    names = [column[0] for column in cursor.description]
    return [
        {
            name: value
            for name, value in zip(names, tuple(row), strict=True)
            if name not in _UNREAD_COLUMNS
        }
        for row in cursor.fetchall()
    ]
