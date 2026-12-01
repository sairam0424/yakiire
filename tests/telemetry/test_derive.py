"""The hook-only usage measure (D-S05-9, D-S05-10, D-S05-16)."""

import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.hang_guard import within
from yakiire.core.clock import format_utc_ms, parse_utc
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


def current(skill: str) -> dict[str, Any]:
    """A typed event stamped now: rows are dropped when they fall before the window."""
    return typed(skill, 1, emitted_at=format_utc_ms(int(time.time() * 1000)))


def age_file(path: Path, days_ago: float) -> None:
    moment = time.time() - days_ago * 86_400
    os.utime(path, (moment, moment))


def test_files_that_end_before_the_window_are_not_read(tmp_path: Path) -> None:
    old = tmp_path / "20260901.jsonl"
    old.write_text(json.dumps(typed("ancient", 1)) + "\n")
    age_file(old, 60)
    recent = tmp_path / "20261126.jsonl"
    recent.write_text(json.dumps(current("fresh")) + "\n")
    since = int(time.time() * 1000) - 28 * DAY_MS
    result = derive.read_spool(tmp_path, since_ms=since)
    assert [r["skill"] for r in result.rows] == ["fresh"]
    assert result.skipped_old_files == 1


def test_a_file_just_inside_the_window_edge_is_still_read(tmp_path: Path) -> None:
    """A day's file is last written late that day: leave a day of margin for clocks and zones."""
    edge = tmp_path / "20261101.jsonl"
    edge.write_text(json.dumps(current("edge")) + "\n")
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


def test_past_the_row_cap_the_newest_events_are_kept_and_the_read_says_it_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(derive, "MAX_SPOOL_ROWS", 3)
    for day, names in (("20261125", ("old1", "old2")), ("20261126", ("new1", "new2", "new3"))):
        lines = "".join(json.dumps(typed(name, 1)) + "\n" for name in names)
        (tmp_path / f"{day}.jsonl").write_text(lines)
    result = derive.read_spool(tmp_path)
    assert [r["skill"] for r in result.rows] == ["new1", "new2", "new3"]
    assert result.capped and result.unreadable_lines == 0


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


def test_a_field_that_is_not_a_short_string_makes_the_line_unreadable(tmp_path: Path) -> None:
    good = typed("alpha", 1)
    bad_lines = [
        {**typed("a", 1), "event": ["x"]},  # a list in `event` used to crash the measures
        typed("a", 1, tool_use_id={"x": 1}),
        typed("a", 1, user_ref=7),
        typed("a" * 300, 1),  # a name far longer than the hook ever writes
        typed("a", 1, is_eval="yes"),
        typed("a", 1, session_id="[" * 5000),
    ]
    text = "".join(json.dumps(line) + "\n" for line in [good, *bad_lines])
    (tmp_path / "20261126.jsonl").write_text(text)
    result = derive.read_spool(tmp_path)
    assert [r["skill"] for r in result.rows] == ["alpha"]
    assert result.unreadable_lines == len(bad_lines)


def test_a_nested_value_in_a_kept_field_is_never_held(tmp_path: Path) -> None:
    line = json.dumps({**typed("a", 1), "event": [[[]] * 1000] * 1000})
    (tmp_path / "20261126.jsonl").write_text(line + "\n")
    assert derive.read_spool(tmp_path).rows == ()


def test_the_measures_do_not_crash_on_whatever_the_reader_lets_through(tmp_path: Path) -> None:
    lines = [
        {**typed("a", 1), "event": ["x"], "tool_use_id": "t1"},
        {**typed("b", 2), "event": {"k": 1}},
    ]
    (tmp_path / "20261126.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    assert derive.usage_by_skill(derive.read_spool(tmp_path).rows) == []


def test_events_before_the_window_are_dropped_before_they_count_toward_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(derive, "MAX_SPOOL_ROWS", 3)
    now = time.time()
    old = format_utc_ms(int((now - 90 * 86_400) * 1000))
    recent = format_utc_ms(int(now * 1000))
    lines = [typed(f"old{n}", 1, emitted_at=old) for n in range(10)]
    lines += [typed("new1", 1, emitted_at=recent), typed("new2", 1, emitted_at=recent)]
    (tmp_path / "20261126.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    since = int(now * 1000) - 28 * DAY_MS
    result = derive.read_spool(tmp_path, since_ms=since)
    assert [r["skill"] for r in result.rows] == ["new1", "new2"]
    assert not result.capped


def test_an_event_without_a_skill_still_tells_when_the_spool_began(tmp_path: Path) -> None:
    stamp = "2026-11-20T10:00:00.000Z"
    (tmp_path / "20261126.jsonl").write_text(json.dumps({"emitted_at": stamp}) + "\n")
    result = derive.read_spool(tmp_path)
    assert result.rows == () and result.first_event_ms == parse_utc(stamp)


def test_a_second_name_for_a_file_already_read_is_read_once(tmp_path: Path) -> None:
    original = tmp_path / "20261126.jsonl"
    original.write_text(json.dumps(typed("alpha", 1)) + "\n")
    os.link(original, tmp_path / "20261125.jsonl")
    os.link(original, tmp_path / "20261124.jsonl")
    assert len(derive.read_spool(tmp_path).rows) == 1


def test_the_total_byte_budget_keeps_the_newest_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    line = json.dumps(typed("alpha", 1)) + "\n"
    for day in ("20261124", "20261125", "20261126"):
        (tmp_path / f"{day}.jsonl").write_text(line * 4)
    monkeypatch.setattr(derive, "MAX_SPOOL_TOTAL_BYTES", len(line) * 9)  # two files fit, not three
    result = derive.read_spool(tmp_path)
    assert len(result.rows) == 8 and result.capped


def test_the_line_budget_stops_a_file_of_tiny_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(derive, "MAX_SPOOL_LINES", 50)
    (tmp_path / "20261126.jsonl").write_text("1\n" * 10_000)
    result = derive.read_spool(tmp_path)
    assert result.capped and result.unreadable_lines <= 50


def test_the_limits_are_far_above_a_real_window_and_far_below_a_problem() -> None:
    """A few hundred events a month is typical; a heavy user makes a few thousand a day."""
    assert 10_000 <= derive.MAX_SPOOL_ROWS <= 1_000_000
    assert derive.MAX_SPOOL_LINES >= derive.MAX_SPOOL_ROWS
    assert derive.MAX_SPOOL_TOTAL_BYTES >= derive.MAX_SPOOL_FILE_BYTES
    assert 64 <= derive.MAX_FIELD_CHARS <= 1024  # the longest name the hook writes is 129


def test_a_file_a_day_and_a_half_older_than_the_window_is_skipped(tmp_path: Path) -> None:
    stale = tmp_path / "20261001.jsonl"
    stale.write_text(json.dumps(current("stale")) + "\n")
    age_file(stale, 29.5)  # past the one day of margin
    near = tmp_path / "20261002.jsonl"
    near.write_text(json.dumps(current("near")) + "\n")
    age_file(near, 28.9)  # inside the margin: the file may hold events at the window edge
    since = int(time.time() * 1000) - 28 * DAY_MS
    result = derive.read_spool(tmp_path, since_ms=since)
    assert [r["skill"] for r in result.rows] == ["near"] and result.skipped_old_files == 1


def test_rows_come_back_oldest_day_first_although_files_are_read_newest_first(
    tmp_path: Path,
) -> None:
    (tmp_path / "20261125.jsonl").write_text(json.dumps(typed("old", 1)) + "\n")
    (tmp_path / "20261126.jsonl").write_text(json.dumps(typed("new", 1)) + "\n")
    assert [r["skill"] for r in derive.read_spool(tmp_path).rows] == ["old", "new"]


# --- ranking by another column, and zero rows -----------------------------------------------------


def usage_item(
    skill: str, *, agent: int = 0, user: int = 0, attempts: int = 0
) -> derive.SkillUsage:
    return derive.SkillUsage(skill, agent + user, agent, user, attempts, 1 if agent + user else 0)


def names(items: list[derive.SkillUsage]) -> list[str]:
    return [item.skill for item in items]


def test_sorting_by_usage_is_the_order_usage_by_skill_already_returns() -> None:
    rows = [
        typed("beta", 1),
        typed("beta", 2),
        typed("alpha", 3),
        typed("alpha", 4),
        typed("gamma", 5),
        chosen("delta", "t1", 6),
        loaded("delta", "t1", 7),
        chosen("zeta", "t2", 8),  # only attempted
        chosen("eta", "t3", 9),  # only attempted
    ]
    ranked = derive.usage_by_skill(rows)
    assert names(ranked) == ["alpha", "beta", "delta", "gamma", "eta", "zeta"]
    assert derive.sort_usage(ranked, "usage") == ranked
    assert derive.sort_usage(list(reversed(ranked)), "usage") == ranked


def test_sorting_by_agent_puts_model_chosen_first_and_breaks_ties_by_usage_then_name() -> None:
    items = [
        usage_item("typed-only", user=6),
        usage_item("chosen-a", agent=2),
        usage_item("chosen-b", agent=2, user=1),  # same agent count, more usage
        usage_item("chosen-c", agent=2),
        usage_item("one", agent=1),
    ]
    assert names(derive.sort_usage(items, "agent")) == [
        "chosen-b",
        "chosen-a",
        "chosen-c",
        "one",
        "typed-only",
    ]


def test_sorting_by_user_puts_typed_first_and_breaks_ties_by_usage_then_name() -> None:
    items = [
        usage_item("chosen-only", agent=9),
        usage_item("typed-a", user=3),
        usage_item("typed-b", user=3, agent=1),
        usage_item("typed-c", user=3),
        usage_item("one", user=1),
    ]
    assert names(derive.sort_usage(items, "user")) == [
        "typed-b",
        "typed-a",
        "typed-c",
        "one",
        "chosen-only",
    ]


def test_zero_rows_sort_last_by_name_and_after_attempt_only_rows_under_every_key() -> None:
    items = [
        usage_item("aaa-zero"),
        usage_item("used", agent=1),
        usage_item("attempt-b", attempts=2),
        usage_item("attempt-a", attempts=1),
        usage_item("zzz-zero"),
    ]
    for key in derive.SORT_FIELDS:
        assert names(derive.sort_usage(items, key)) == [
            "used",
            "attempt-a",
            "attempt-b",
            "aaa-zero",
            "zzz-zero",
        ]


@pytest.mark.parametrize("key", ["attempts", "users", "cost", "Agent", ""])
def test_sorting_refuses_any_other_key(key: str) -> None:
    with pytest.raises(ValueError, match="usage, agent, user"):
        derive.sort_usage([usage_item("a", agent=1)], key)


def test_the_sort_keys_are_exactly_usage_agent_and_user() -> None:
    assert derive.SORT_FIELDS == ("usage", "agent", "user")


def test_zero_rows_are_added_only_for_missing_names_and_nothing_is_mutated() -> None:
    items = [usage_item("alpha", agent=1), usage_item("beta", attempts=1)]
    before = list(items)
    result = derive.with_zero_rows(items, ["zeta", "alpha", "gamma", "beta", "zeta"])
    assert items == before  # the input list is untouched
    assert result is not items
    assert names(result) == ["alpha", "beta", "gamma", "zeta"]
    assert result[:2] == before
    assert result[2:] == [derive.SkillUsage("gamma", 0, 0, 0, 0, 0)] + [
        derive.SkillUsage("zeta", 0, 0, 0, 0, 0)
    ]


def test_no_zero_rows_are_added_when_every_name_is_already_there() -> None:
    items = [usage_item("alpha", agent=1)]
    assert derive.with_zero_rows(items, ["alpha"]) == items
    assert derive.with_zero_rows([], []) == []


def test_a_tie_is_broken_by_the_plain_name_so_capitals_sort_first() -> None:
    items = [usage_item("alpha", agent=1), usage_item("Beta", agent=1)]
    assert names(derive.sort_usage(items, "agent")) == ["Beta", "alpha"]
