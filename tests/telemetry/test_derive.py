"""The hook-only usage measure (D-S05-9, D-S05-10, D-S05-16)."""

import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.hang_guard import within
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


# --- typed skills seen twice: the same prompt reaches two hook scopes --------------------------


def typed_in(prompt_id: str | None, skill: str, second: int, **extra: Any) -> dict[str, Any]:
    ids: dict[str, Any] = {"session_id": "s1"}
    if prompt_id is not None:
        ids["prompt_id"] = prompt_id
    return typed(skill, second, **{**ids, **extra})


def test_a_typed_skill_seen_by_two_hook_scopes_counts_once() -> None:
    """Hooks installed in both settings and a plugin fire twice for one typed command."""
    early = typed_in("p1", "alpha", 1, envelope_id="01A")
    late = typed_in("p1", "alpha", 1, envelope_id="01B", emitted_at=f"{BASE}01.004Z")
    assert by_name([early, late])["alpha"].user == 1
    assert [r["envelope_id"] for r in derive.dedupe([late, early])] == ["01A"]


def test_two_prompts_that_type_the_same_skill_still_count_twice() -> None:
    rows = [typed_in("p1", "alpha", 1), typed_in("p2", "alpha", 2)]
    assert by_name(rows)["alpha"].user == 2


def test_two_different_skills_in_one_prompt_are_not_merged() -> None:
    rows = [typed_in("p1", "alpha", 1), typed_in("p1", "beta", 1)]
    usage = by_name(rows)
    assert usage["alpha"].user == 1 and usage["beta"].user == 1


def test_the_same_prompt_id_in_two_sessions_counts_twice() -> None:
    rows = [
        typed_in("p1", "alpha", 1, session_id="s1"),
        typed_in("p1", "alpha", 2, session_id="s2"),
    ]
    assert by_name(rows)["alpha"].user == 2


def test_typed_rows_with_no_prompt_id_are_never_merged() -> None:
    """Without an id there is nothing to tell a repeat from a second command: do not guess."""
    rows = [
        typed_in(None, "alpha", 1, envelope_id="01A"),
        typed_in(None, "alpha", 1, envelope_id="01B"),
    ]
    assert by_name(rows)["alpha"].user == 2


def test_typed_rows_with_no_session_are_never_merged() -> None:
    first, second = typed("alpha", 1, prompt_id="p1"), typed("alpha", 2, prompt_id="p1")
    assert by_name([first, second])["alpha"].user == 2


def test_the_two_typed_users_of_one_prompt_are_not_merged() -> None:
    """Two people cannot share a prompt id, but a collision must not hide one of them."""
    rows = [
        typed_in("p1", "alpha", 1, user_ref="ur-a"),
        typed_in("p1", "alpha", 2, user_ref="ur-b"),
    ]
    assert by_name(rows)["alpha"].user == 2


# --- audit finding: events left out of every number must be counted, not silent -------------------


def test_eval_tagged_events_are_counted_so_they_can_be_reported() -> None:
    rows = [
        typed("alpha", 1),
        typed("beta", 2, is_eval=True),
        typed("beta", 3, is_eval=True),
        chosen("gamma", "t1", 4, is_eval=True),
    ]
    assert derive.eval_excluded(rows) == 3
    assert derive.usage_by_skill(rows)[0].skill == "alpha"


def test_the_eval_count_respects_the_window_and_the_dedupe() -> None:
    old = typed("beta", 1, is_eval=True, emitted_at="2026-10-01T00:00:00.000Z")
    twice = [
        chosen("gamma", "t1", 2, is_eval=True, envelope_id="01A"),
        chosen("gamma", "t1", 2, is_eval=True, envelope_id="01B", emitted_at=f"{BASE}02.004Z"),
    ]
    since = parse_utc("2026-11-01T00:00:00Z")
    assert derive.eval_excluded([old, *twice], since_ms=since) == 1


def test_no_eval_events_means_zero() -> None:
    assert derive.eval_excluded([typed("alpha", 1)]) == 0


# --- reading a spool that someone has tampered with, or that has grown for months -----

DAY_MS = 86_400_000


def test_a_named_pipe_among_the_spool_files_is_counted_not_waited_on(tmp_path: Path) -> None:
    (tmp_path / "20261125.jsonl").write_text(json.dumps(typed("alpha", 1)) + "\n")
    os.mkfifo(tmp_path / "20261126.jsonl")
    with within(5):
        result = derive.read_spool(tmp_path)
    assert len(result.rows) == 1
    assert result.unreadable_files == 1


def test_a_symlinked_spool_file_is_counted_not_followed(tmp_path: Path) -> None:
    real = tmp_path / "elsewhere.txt"
    real.write_text(json.dumps(typed("alpha", 1)) + "\n")
    (tmp_path / "20261126.jsonl").symlink_to(real)
    result = derive.read_spool(tmp_path)
    assert result.rows == ()
    assert result.unreadable_files == 1


def test_a_directory_named_like_a_spool_file_is_counted(tmp_path: Path) -> None:
    (tmp_path / "20261126.jsonl").mkdir()
    assert derive.read_spool(tmp_path).unreadable_files == 1


def test_a_line_nested_far_too_deep_is_counted_and_does_not_stop_the_read(tmp_path: Path) -> None:
    deep = b"[" * 60_000  # under the line cap, far over what json will recurse into
    good = json.dumps(typed("alpha", 1)).encode()
    (tmp_path / "20261126.jsonl").write_bytes(deep + b"\n" + good + b"\n")
    result = derive.read_spool(tmp_path)
    assert len(result.rows) == 1
    assert result.unreadable_lines == 1


def test_a_line_over_the_cap_is_counted_without_being_held(tmp_path: Path) -> None:
    good = json.dumps(typed("alpha", 1)).encode()
    huge = b'{"skill":"' + b"a" * (derive.MAX_SPOOL_LINE_BYTES * 3) + b'"}'
    (tmp_path / "20261126.jsonl").write_bytes(good + b"\n" + huge + b"\n" + good + b"\n")
    result = derive.read_spool(tmp_path)
    assert len(result.rows) == 2
    assert result.unreadable_lines == 1


def test_the_line_cap_is_far_above_what_the_hook_writes() -> None:
    """The hook never writes over 4096 bytes a line; the reader allows more, not unbounded."""
    assert 4096 < derive.MAX_SPOOL_LINE_BYTES <= 1024 * 1024


def age_file(path: Path, days_ago: float) -> None:
    moment = time.time() - days_ago * 86_400
    os.utime(path, (moment, moment))


def test_files_that_end_before_the_window_are_not_read(tmp_path: Path) -> None:
    old = tmp_path / "20260901.jsonl"
    old.write_text(json.dumps(typed("ancient", 1)) + "\n")
    age_file(old, 60)
    recent = tmp_path / "20261126.jsonl"
    recent.write_text(json.dumps(typed("fresh", 1)) + "\n")
    since = int(time.time() * 1000) - 28 * DAY_MS
    result = derive.read_spool(tmp_path, since_ms=since)
    assert [r["skill"] for r in result.rows] == ["fresh"]
    assert result.skipped_old_files == 1


def test_a_file_just_inside_the_window_edge_is_still_read(tmp_path: Path) -> None:
    """A day's file is last written late that day: leave a day of margin for clocks and zones."""
    edge = tmp_path / "20261101.jsonl"
    edge.write_text(json.dumps(typed("edge", 1)) + "\n")
    age_file(edge, 28.5)  # half a day older than the window; only the margin keeps it
    since = int(time.time() * 1000) - 28 * DAY_MS
    assert [r["skill"] for r in derive.read_spool(tmp_path, since_ms=since).rows] == ["edge"]


def test_without_a_window_every_file_is_read(tmp_path: Path) -> None:
    old = tmp_path / "20260901.jsonl"
    old.write_text(json.dumps(typed("ancient", 1)) + "\n")
    age_file(old, 400)
    result = derive.read_spool(tmp_path)
    assert [r["skill"] for r in result.rows] == ["ancient"]
    assert result.skipped_old_files == 0


def test_a_spool_file_over_the_size_cap_is_counted_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    small = json.dumps(typed("small", 1)) + "\n"
    monkeypatch.setattr(derive, "MAX_SPOOL_FILE_BYTES", len(small) + 10)
    (tmp_path / "20261125.jsonl").write_text(small)
    (tmp_path / "20261126.jsonl").write_text(small * 5)
    result = derive.read_spool(tmp_path)
    assert [r["skill"] for r in result.rows] == ["small"]
    assert result.unreadable_files == 1


def test_the_spool_size_cap_covers_what_the_hook_can_write() -> None:
    """A day file stops growing at 64 MiB; leave room, but not terabytes."""
    assert 64 * 1024 * 1024 < derive.MAX_SPOOL_FILE_BYTES <= 1024 * 1024 * 1024


def test_a_line_that_is_not_an_event_is_not_kept(tmp_path: Path) -> None:
    lines = ["{}", '{"x": [1, 2, 3]}', '{"event": "x"}', json.dumps(typed("alpha", 1))]
    (tmp_path / "20261126.jsonl").write_text("\n".join(lines) + "\n")
    result = derive.read_spool(tmp_path)
    assert [r["skill"] for r in result.rows] == ["alpha"]
    assert result.unreadable_lines == 0  # valid JSON, just nothing to count


def test_a_kept_row_holds_only_the_fields_the_measures_read(tmp_path: Path) -> None:
    row = typed("alpha", 1, junk="x" * 1000, session_id="s1")
    (tmp_path / "20261126.jsonl").write_text(json.dumps(row) + "\n")
    [kept] = derive.read_spool(tmp_path).rows
    assert "junk" not in kept and kept["session_id"] == "s1" and kept["skill"] == "alpha"


def test_rows_beyond_the_row_cap_are_counted_not_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(derive, "MAX_SPOOL_ROWS", 3)
    lines = "".join(json.dumps(typed("alpha", second)) + "\n" for second in range(1, 6))
    (tmp_path / "20261126.jsonl").write_text(lines)
    result = derive.read_spool(tmp_path)
    assert len(result.rows) == 3 and result.unreadable_lines == 2


def test_an_old_empty_file_is_not_counted_as_proof_that_the_spool_began_earlier(
    tmp_path: Path,
) -> None:
    stray = tmp_path / "20260101.jsonl"
    stray.write_text("")
    age_file(stray, 90)
    since = int(time.time() * 1000) - 28 * DAY_MS
    result = derive.read_spool(tmp_path, since_ms=since)
    assert result.skipped_old_files == 0 and result.unreadable_files == 0


def test_an_old_named_pipe_is_counted_as_unreadable_not_skipped_as_old(tmp_path: Path) -> None:
    pipe = tmp_path / "20260101.jsonl"
    os.mkfifo(pipe)
    age_file(pipe, 90)
    since = int(time.time() * 1000) - 28 * DAY_MS
    with within(5):
        result = derive.read_spool(tmp_path, since_ms=since)
    assert result.unreadable_files == 1 and result.skipped_old_files == 0


def test_a_recursion_error_from_the_parser_is_counted_on_every_python(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Python 3.14 parses far deeper than 3.12 and 3.13; do not rely on the real parser's limit."""
    good = json.dumps(typed("alpha", 1))
    (tmp_path / "20261126.jsonl").write_text("DEEP\n" + good + "\n")
    real_loads = json.loads

    def loads(raw: bytes) -> Any:
        if raw.startswith(b"DEEP"):
            raise RecursionError("maximum recursion depth exceeded")
        return real_loads(raw)

    monkeypatch.setattr(json, "loads", loads)
    result = derive.read_spool(tmp_path)
    assert len(result.rows) == 1 and result.unreadable_lines == 1


def test_a_balanced_deep_line_is_counted_or_parsed_but_never_fatal(tmp_path: Path) -> None:
    deep = b"[" * 9_000 + b"]" * 9_000
    (tmp_path / "20261126.jsonl").write_bytes(deep + b"\n" + json.dumps(typed("a", 1)).encode())
    result = derive.read_spool(tmp_path)
    assert len(result.rows) == 1  # a list is not an event: it is counted or ignored, not kept
