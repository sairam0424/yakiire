"""The hook-only usage measure (D-S05-9, D-S05-10, D-S05-16)."""

import json
from pathlib import Path
from typing import Any

import pytest

from yakiire.core.clock import parse_utc
from yakiire.telemetry import derive

BASE = "2026-11-26T10:00:"


def row(event: str, skill: str, second: int, **extra: Any) -> dict[str, Any]:
    return {
        "event": event,
        "skill": skill,
        "emitted_at": f"{BASE}{second:02d}.000Z",
        "envelope_id": f"env-{event}-{skill}-{second}",
        "user_ref": "ur-a",
        "is_eval": False,
        **extra,
    }


def chosen(skill: str, tool_use_id: str, second: int, **extra: Any) -> dict[str, Any]:
    return row("skill.agent_chosen", skill, second, tool_use_id=tool_use_id, **extra)


def loaded(skill: str, tool_use_id: str, second: int, **extra: Any) -> dict[str, Any]:
    return row("skill.loaded", skill, second, tool_use_id=tool_use_id, **extra)


def typed(skill: str, second: int, **extra: Any) -> dict[str, Any]:
    return row("skill.user_typed", skill, second, **extra)


def by_name(rows: list[dict[str, Any]]) -> dict[str, derive.SkillUsage]:
    return {item.skill: item for item in derive.usage_by_skill(rows)}


def test_typed_and_completed_agent_calls_both_count() -> None:
    rows = [
        typed("alpha", 1),
        typed("alpha", 2),
        chosen("alpha", "t1", 3),
        loaded("alpha", "t1", 4),
    ]
    assert by_name(rows)["alpha"] == derive.SkillUsage(
        "alpha", usage=3, agent=1, user=2, attempts=0, users=1
    )


def test_a_choice_without_a_completion_is_an_attempt_not_usage() -> None:
    """The call can fire PreToolUse and never finish (budget exhausted)."""
    rows = [chosen("beta", "t9", 1)]
    assert by_name(rows)["beta"] == derive.SkillUsage(
        "beta", usage=0, agent=0, user=0, attempts=1, users=0
    )


def test_a_failed_load_is_still_a_completed_call() -> None:
    rows = [chosen("alpha", "t1", 1), row("skill.load_failed", "alpha", 2, tool_use_id="t1")]
    assert by_name(rows)["alpha"].agent == 1


@pytest.mark.parametrize("order", [[0, 1], [1, 0]])
def test_double_fire_stores_once_whichever_arrives_first(order: list[int]) -> None:
    """One Skill call can fire two hook groups; the two envelopes differ in id and time."""
    early = chosen("alpha", "t1", 1, envelope_id="01A")
    late = chosen("alpha", "t1", 1, envelope_id="01B", emitted_at=f"{BASE}01.004Z")
    pair = [early, late]
    rows = [pair[i] for i in order] + [loaded("alpha", "t1", 2)]
    kept = derive.dedupe(rows)
    assert [r["envelope_id"] for r in kept if r["event"] == "skill.agent_chosen"] == ["01A"]
    assert by_name(rows)["alpha"].agent == 1


def test_equal_times_break_the_tie_on_the_envelope_id() -> None:
    a = chosen("alpha", "t1", 1, envelope_id="01B")
    b = chosen("alpha", "t1", 1, envelope_id="01A")
    assert [r["envelope_id"] for r in derive.dedupe([a, b])] == ["01A"]


def test_eval_traffic_is_excluded_from_every_measure() -> None:
    rows = [
        typed("alpha", 1, is_eval=True),
        chosen("beta", "t1", 2, is_eval=True),
        loaded("beta", "t1", 3, is_eval=True),
    ]
    assert derive.usage_by_skill(rows) == []


def test_users_are_distinct_across_typed_and_agent_calls() -> None:
    rows = [
        typed("alpha", 1, user_ref="ur-a"),
        typed("alpha", 2, user_ref="ur-b"),
        chosen("alpha", "t1", 3, user_ref="ur-b"),
        loaded("alpha", "t1", 4, user_ref="ur-c"),
    ]
    assert by_name(rows)["alpha"].users == 3


def test_ranking_is_by_usage_then_name() -> None:
    rows = [
        typed("zeta", 1),
        typed("alpha", 2),
        typed("alpha", 3),
        typed("mid", 4),
        typed("mid", 5),
    ]
    assert [item.skill for item in derive.usage_by_skill(rows)] == ["alpha", "mid", "zeta"]


def test_the_window_keeps_only_recent_rows() -> None:
    old = typed("alpha", 1, emitted_at="2026-10-01T00:00:00.000Z")
    new = typed("alpha", 2)
    since = parse_utc("2026-11-01T00:00:00Z")
    assert derive.usage_by_skill([old, new], since_ms=since)[0].usage == 1
    assert derive.usage_by_skill([old, new])[0].usage == 2


def test_rows_with_an_unreadable_time_leave_the_window_when_one_is_set() -> None:
    broken = typed("alpha", 1, emitted_at="yesterday")
    assert derive.usage_by_skill([broken], since_ms=0) == []
    assert derive.usage_by_skill([broken])[0].usage == 1


def test_rows_without_a_skill_are_ignored() -> None:
    session: dict[str, object] = {
        "event": "session.started",
        "emitted_at": f"{BASE}01.000Z",
        "envelope_id": "x",
        "user_ref": "ur-a",
    }
    assert derive.usage_by_skill([session]) == []


def test_reading_the_spool_counts_what_it_cannot_parse(tmp_path: Path) -> None:
    good = json.dumps(typed("alpha", 1))
    (tmp_path / "20261125.jsonl").write_text(good + "\n{not json\n\n[1, 2]\n")
    (tmp_path / "20261126.jsonl").write_text(good + "\n")
    (tmp_path / "ignored.txt").write_text("not a spool file")
    result = derive.read_spool(tmp_path)
    assert len(result.rows) == 2
    assert result.unreadable_lines == 2  # the broken line and the non-object


def test_an_empty_spool_has_no_usage(tmp_path: Path) -> None:
    assert derive.read_spool(tmp_path) == derive.SpoolRead((), 0)
    assert derive.usage_by_skill([]) == []
