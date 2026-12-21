"""S05 pipeline M2, unit U04: hook-only activations agree with `derive.usage_by_skill`.

Spools are written by the SHIPPED emitter (the helpers of `support.py`), read twice: once by
`derive.usage_by_skill` straight from the spool, once through `drain_spool` into a real store,
`load_session` and `find_activations`. Per skill the number of agent and user activations and the
number of distinct users must be equal; attempts are not usage on either side.

The two implementations differ outside these limits, and the generator stays inside them: one
`user_ref` per session (the pipeline keeps one user per session), no eval traffic (derive drops
eval rows one by one, the pipeline drops whole sessions), every `skill.agent_chosen` row has a
matching `skill.loaded` or `skill.load_failed` row, or none at all (derive counts a completed call
without a chosen row, the pipeline deliberately does not). Typed rows may or may not carry a
`prompt_id`. The pinned examples carry hand-typed expected values.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.inv_support import PSEUDONYM_KEY
from tests.telemetry.pipeline.store_support import memory_db
from tests.telemetry.pipeline.support import (
    chosen,
    emit,
    isolate,
    load_failed,
    loaded,
    make_home,
    other_tool,
    typed,
)
from yakiire.core.clock import FixedClock, parse_utc
from yakiire.telemetry.derive import read_spool, usage_by_skill
from yakiire.telemetry.drain import STATE_FILE_NAME, drain_spool
from yakiire.telemetry.invocations import find_activations, load_session
from yakiire.telemetry.store import TelemetryStore

PARITY_SETTINGS = settings(max_examples=50, derandomize=True, deadline=None)

BASE_MS = parse_utc("2026-11-26T09:00:00.000Z")
STEP_MS = 1000
DRAIN_MS = BASE_MS + 10_000_000
SKILLS = ("alpha", "beta", "gamma")
PROMPTS = (None, "p-0", "p-1")
OP_KINDS = ("agent", "failed", "attempt", "typed", "other")

Usage = dict[str, tuple[int, int, int, int]]  # skill -> (usage, agent, user, users)
_CASES = itertools.count()


@dataclass(frozen=True, slots=True)
class Op:
    """One thing a person does: `agent` (chosen and loaded), `failed` (chosen and load_failed),
    `attempt` (chosen, never finished), `typed` or `other` (a tool that is not a skill).

    `doubled` emits it a second time, as a second hook scope would."""

    kind: str
    skill: str = "alpha"
    prompt_id: str | None = None
    doubled: bool = False


@dataclass(frozen=True, slots=True)
class Sess:
    """A session of person number `user`."""

    user: int
    ops: tuple[Op, ...]


@pytest.fixture(scope="module")
def work(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    root = tmp_path_factory.mktemp("parity")
    patch = pytest.MonkeyPatch()
    isolate(root, patch)
    try:
        yield root
    finally:
        patch.undo()


def _payloads(op: Op, session: str, tool_use_id: str) -> list[dict[str, Any]]:
    if op.kind == "agent":
        return [chosen(op.skill, tool_use_id, session), loaded(op.skill, tool_use_id, session)]
    if op.kind == "failed":
        return [chosen(op.skill, tool_use_id, session), load_failed(op.skill, tool_use_id, session)]
    if op.kind == "attempt":
        return [chosen(op.skill, tool_use_id, session)]
    if op.kind == "typed":
        payload = typed(op.skill, op.prompt_id or "", session)
        return [{k: v for k, v in payload.items() if k != "prompt_id" or op.prompt_id is not None}]
    return [other_tool("Bash", tool_use_id, session)]


def _spool(home: Path, sessions: Sequence[Sess]) -> None:
    times = itertools.count(BASE_MS, STEP_MS)
    tool_ids = itertools.count(1)
    for number, sess in enumerate(sessions):
        session = f"00000000-0000-4000-8000-{number:012d}"
        for op in sess.ops:
            payloads = _payloads(op, session, f"toolu_{next(tool_ids):04d}")
            for payload in [*payloads, *(payloads if op.doubled else [])]:
                emit(home, payload, user=f"ur-{sess.user}", now_ms=next(times))


def _derived(spool_dir: Path) -> Usage:
    found = read_spool(spool_dir)
    assert found.unreadable_lines == 0
    return {
        item.skill: (item.usage, item.agent, item.user, item.users)
        for item in usage_by_skill(found.rows)
        if item.usage > 0
    }


def _pipeline(home: Path) -> Usage:
    conn = memory_db()
    try:
        clock = FixedClock(DRAIN_MS)
        store = TelemetryStore(conn, pseudonym_key=PSEUDONYM_KEY, clock=clock)
        summary = drain_spool(
            home / "telemetry" / "spool", home / "telemetry" / STATE_FILE_NAME, store, clock=clock
        )
        assert summary.rejected == 0
        agent: dict[str, int] = {}
        user: dict[str, int] = {}
        people: dict[str, set[str | None]] = {}
        for row in conn.execute("SELECT session_id FROM tel_session ORDER BY session_id"):
            session = load_session(conn, str(row[0]))
            assert session is not None
            for activation in find_activations(session):
                counts = agent if activation.kind == "agent" else user
                counts[activation.skill_key] = counts.get(activation.skill_key, 0) + 1
                people.setdefault(activation.skill_key, set()).add(session.user_key)
        return {
            skill: (
                agent.get(skill, 0) + user.get(skill, 0),
                agent.get(skill, 0),
                user.get(skill, 0),
                len(people[skill]),
            )
            for skill in people
        }
    finally:
        conn.close()


def run_case(work: Path, sessions: Sequence[Sess]) -> tuple[Usage, Usage]:
    """Spool `sessions` with the shipped emitter; return (derive's answer, the pipeline's)."""
    case = work / f"case-{next(_CASES)}"
    case.mkdir()
    home = make_home(case)
    _spool(home, sessions)
    return _derived(home / "telemetry" / "spool"), _pipeline(home)


def _agree(work: Path, sessions: Sequence[Sess], expected: Usage) -> None:
    derived, pipeline = run_case(work, sessions)
    assert derived == expected
    assert pipeline == expected


# --- pinned examples, expected values typed by hand -----------------------------------------------


def test_typed_command_seen_by_two_hook_scopes_counts_once(work: Path) -> None:
    ops = (Op("typed", "alpha", "p-1", doubled=True),)
    _agree(work, [Sess(0, ops)], {"alpha": (1, 0, 1, 1)})


def test_typed_command_without_a_prompt_id_is_never_merged(work: Path) -> None:
    ops = (Op("typed", "alpha", None, doubled=True),)
    _agree(work, [Sess(0, ops)], {"alpha": (2, 0, 2, 1)})


def test_a_call_that_never_finished_is_an_attempt_and_not_usage(work: Path) -> None:
    ops = (Op("attempt", "gamma"), Op("agent", "alpha"), Op("other"))
    _agree(work, [Sess(0, ops)], {"alpha": (1, 1, 0, 1)})


def test_double_fired_agent_call_counts_once_and_a_failed_load_still_completes(work: Path) -> None:
    ops = (Op("agent", "alpha", doubled=True), Op("failed", "beta"))
    _agree(work, [Sess(0, ops)], {"alpha": (1, 1, 0, 1), "beta": (1, 1, 0, 1)})


def test_users_are_people_across_sessions_and_a_prompt_id_is_scoped_to_its_session(
    work: Path,
) -> None:
    sessions = [
        Sess(0, (Op("agent", "alpha"),)),
        Sess(0, (Op("typed", "alpha", "p-1"),)),
        Sess(1, (Op("typed", "alpha", "p-1"),)),
    ]
    _agree(work, sessions, {"alpha": (3, 1, 2, 2)})


def test_one_prompt_collapses_per_skill_inside_a_session_and_counts_each_skill(work: Path) -> None:
    ops = (
        Op("typed", "alpha", "p-0"),
        Op("typed", "alpha", "p-0"),
        Op("typed", "beta", "p-0"),
        Op("typed", "alpha", "p-1"),
    )
    _agree(work, [Sess(0, ops)], {"alpha": (2, 0, 2, 1), "beta": (1, 0, 1, 1)})


def test_tools_that_are_not_skills_give_no_activation_on_either_side(work: Path) -> None:
    _agree(work, [Sess(0, (Op("other"), Op("other", doubled=True)))], {})


# --- the generated parity ------------------------------------------------------------------------

_OPS = st.builds(
    Op,
    kind=st.sampled_from(OP_KINDS),
    skill=st.sampled_from(SKILLS),
    prompt_id=st.sampled_from(PROMPTS),
    doubled=st.booleans(),
)
_SESSIONS = st.builds(
    Sess, user=st.integers(min_value=0, max_value=2), ops=st.lists(_OPS, max_size=6).map(tuple)
)
_SCENARIOS = st.lists(_SESSIONS, min_size=1, max_size=3)


@PARITY_SETTINGS
@given(scenario=_SCENARIOS)
def test_hook_only_pipeline_matches_derive_usage_by_skill(work: Path, scenario: list[Sess]) -> None:
    derived, pipeline = run_case(work, scenario)
    assert pipeline == derived
