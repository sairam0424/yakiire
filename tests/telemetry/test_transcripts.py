"""Reading skill usage out of Claude Code transcripts (the format was measured on 2026-11-27)."""

import json
import os
import stat
import sys
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.transcript_helpers import (
    assistant_skill,
    assistant_text,
    expansion,
    local_output,
    skill_result,
    stamp,
    typed,
    write_transcript,
)
from yakiire.core.clock import parse_utc
from yakiire.telemetry import derive, privacy, transcripts


def read(root: Path, **kwargs: Any) -> transcripts.TranscriptRead:
    return transcripts.read_transcripts(root, **kwargs)


def usage(result: transcripts.TranscriptRead) -> dict[str, derive.SkillUsage]:
    return {item.skill: item for item in derive.usage_by_skill(result.rows)}


def session(root: Path, rows: list[Any], name: str = "s.jsonl") -> None:
    write_transcript(root / "project-a", name, rows)


# --- model-chosen calls ---------------------------------------------------------------------------


def test_a_model_chosen_call_with_its_result_is_agent_usage(tmp_path: Path) -> None:
    session(tmp_path, [assistant_skill("probe-skill", "t1", 1), skill_result("t1", 2)])
    assert usage(read(tmp_path))["probe-skill"] == derive.SkillUsage(
        "probe-skill", usage=1, agent=1, user=0, attempts=0, users=1
    )


def test_a_call_with_no_result_is_an_attempt_not_usage(tmp_path: Path) -> None:
    """An interrupted call: the tool_use was written, the answer never came."""
    session(tmp_path, [assistant_skill("beta", "t9", 1)])
    assert usage(read(tmp_path))["beta"] == derive.SkillUsage(
        "beta", usage=0, agent=0, user=0, attempts=1, users=0
    )


def test_a_failed_result_is_still_a_completed_call(tmp_path: Path) -> None:
    session(tmp_path, [assistant_skill("alpha", "t1", 1), skill_result("t1", 2, is_error=True)])
    result = read(tmp_path)
    assert usage(result)["alpha"].agent == 1
    assert [r["event"] for r in result.rows] == ["skill.agent_chosen", "skill.load_failed"]


def test_two_calls_in_one_assistant_row_are_both_counted(tmp_path: Path) -> None:
    first = assistant_skill("alpha", "t1", 1)
    first["message"]["content"].append(
        {"type": "tool_use", "id": "t2", "name": "Skill", "input": {"skill": "beta"}}
    )
    both = skill_result("t1", 2)
    both["message"]["content"].append(
        {"type": "tool_result", "tool_use_id": "t2", "content": "PRIVATE-RESULT-CANARY"}
    )
    session(tmp_path, [first, both])
    found = usage(read(tmp_path))
    assert found["alpha"].agent == 1 and found["beta"].agent == 1


def test_other_tools_are_ignored(tmp_path: Path) -> None:
    other = assistant_skill("alpha", "t1", 1)
    other["message"]["content"][0]["name"] = "Bash"
    session(tmp_path, [other, skill_result("t1", 2)])
    assert read(tmp_path).rows == ()


def test_a_subagent_call_is_usage_and_keeps_its_agent_id(tmp_path: Path) -> None:
    call = assistant_skill("alpha", "t1", 1, isSidechain=True, agentId="a1b2c3d4")
    write_transcript(
        tmp_path / "project-a" / "s1" / "subagents",
        "agent-a1b2c3d4.jsonl",
        [call, skill_result("t1", 2)],
    )
    result = read(tmp_path)
    assert usage(result)["alpha"].agent == 1
    assert {r["agent_id"] for r in result.rows if "agent_id" in r} == {"a1b2c3d4"}


# --- typed commands -------------------------------------------------------------------------------


def test_a_typed_command_that_expands_is_user_usage(tmp_path: Path) -> None:
    session(tmp_path, [typed("loop", "p1", 1), expansion(2)])
    assert usage(read(tmp_path))["loop"] == derive.SkillUsage(
        "loop", usage=1, agent=0, user=1, attempts=0, users=1
    )


def test_a_built_in_local_command_is_not_a_skill(tmp_path: Path) -> None:
    session(tmp_path, [typed("model", "p1", 1), local_output(2)])
    assert read(tmp_path).rows == ()


@pytest.mark.parametrize("after", [[], [assistant_text(2)]])
def test_a_typed_command_with_no_expansion_is_not_counted(tmp_path: Path, after: list[Any]) -> None:
    session(tmp_path, [typed("resume", "p1", 1), *after])
    assert read(tmp_path).rows == ()


def test_a_local_commands_output_ends_the_lookahead(tmp_path: Path) -> None:
    """A stray meta row after `/model` printed its output is not `/model`'s expansion."""
    session(tmp_path, [typed("model", "p1", 1), local_output(2), expansion(3)])
    assert read(tmp_path).rows == ()


def test_the_next_typed_command_ends_the_lookahead(tmp_path: Path) -> None:
    """`/model` must not borrow the expansion that belongs to the `/loop` typed after it."""
    session(tmp_path, [typed("model", "p1", 1), typed("loop", "p2", 2), expansion(3)])
    assert set(usage(read(tmp_path))) == {"loop"}


def test_an_expansion_a_few_rows_later_still_belongs_to_the_command(tmp_path: Path) -> None:
    rows = [typed("loop", "p1", 1), assistant_text(2), assistant_text(3), expansion(4)]
    session(tmp_path, rows)
    assert usage(read(tmp_path))["loop"].user == 1


def test_an_expansion_far_away_is_not_attributed(tmp_path: Path) -> None:
    filler = [assistant_text(second) for second in range(2, 5)]  # three rows, so the 4th is too far
    session(tmp_path, [typed("loop", "p1", 1), *filler, expansion(30)])
    assert read(tmp_path).rows == ()


def test_the_lookahead_is_the_three_rows_the_data_supports() -> None:
    """Measured on real transcripts: 200 of 204 expansions are the very next row, 2 more are two
    rows on. A wider window only risks pinning an unrelated later meta row on the command."""
    assert transcripts.LOOKAHEAD_ROWS == 3


def test_an_unattributable_next_command_still_ends_the_lookahead(tmp_path: Path) -> None:
    """`/loop` has no usable timestamp so it is dropped; its expansion is not `/model`'s."""
    undated = typed("loop", "p2", 2, timestamp="yesterday")
    session(tmp_path, [typed("model", "p1", 1), undated, expansion(3)])
    result = read(tmp_path)
    assert result.rows == () and result.unreadable_lines == 1


def test_a_plugin_skill_name_is_kept_whole(tmp_path: Path) -> None:
    session(tmp_path, [typed("plug-in:thing", "p1", 1), expansion(2)])
    assert set(usage(read(tmp_path))) == {"plug-in:thing"}


# --- the same history seen twice ------------------------------------------------------------------


def test_a_resumed_copy_of_a_session_counts_once(tmp_path: Path) -> None:
    rows = [
        assistant_skill("alpha", "t1", 1),
        skill_result("t1", 2),
        typed("loop", "p1", 3),
        expansion(4),
    ]
    session(tmp_path, rows, "original.jsonl")
    session(tmp_path, rows, "resumed-copy.jsonl")
    found = usage(read(tmp_path))
    assert found["alpha"].agent == 1
    assert found["loop"].user == 1


def test_a_resumed_copy_without_a_prompt_id_still_counts_once(tmp_path: Path) -> None:
    """With no prompt id the row uuid, which a copy keeps, is what merges the two."""
    command = typed("loop", "p1", 1)
    del command["promptId"]
    session(tmp_path, [command, expansion(2)], "original.jsonl")
    session(tmp_path, [command, expansion(2)], "resumed-copy.jsonl")
    assert usage(read(tmp_path))["loop"].user == 1


@pytest.mark.parametrize("chunk", [1, 3, 5, 7, 8, 13])
def test_a_marker_split_across_two_reads_is_still_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, chunk: int
) -> None:
    monkeypatch.setattr(transcripts, "_CHUNK_BYTES", chunk)
    session(tmp_path, [assistant_skill("alpha", "t1", 1), skill_result("t1", 2)])
    assert usage(read(tmp_path))["alpha"].agent == 1


# --- the time window ------------------------------------------------------------------------------


def test_rows_older_than_the_window_are_left_out_even_in_a_recent_file(tmp_path: Path) -> None:
    rows = [typed("loop", "p1", 1), expansion(2), typed("loop", "p2", 50), expansion(51)]
    session(tmp_path, rows)
    since = parse_utc(stamp(30))
    assert usage(read(tmp_path, since_ms=since))["loop"].user == 1
    assert usage(read(tmp_path))["loop"].user == 2


def test_a_file_untouched_since_before_the_window_is_not_opened(tmp_path: Path) -> None:
    session(tmp_path, [typed("loop", "p1", 1), expansion(2)])
    path = tmp_path / "project-a" / "s.jsonl"
    os.utime(path, (1_000, 1_000))
    result = read(tmp_path, since_ms=parse_utc(stamp(0)))
    assert result.files_read == 0 and result.rows == ()


# --- eval traffic ---------------------------------------------------------------------------------


def test_sessions_run_in_an_eval_directory_are_tagged_and_excluded(tmp_path: Path) -> None:
    rows = [typed("loop", "p1", 1, cwd="/tmp/e-abc123/work"), expansion(2)]
    session(tmp_path, rows)
    result = read(tmp_path)
    assert [r["is_eval"] for r in result.rows] == [True]
    assert derive.usage_by_skill(result.rows) == []


# --- privacy ------------------------------------------------------------------------------------


def busy_transcript() -> list[Any]:
    return [
        typed("loop", "p1", 1),
        expansion(2),
        typed("model", "p2", 3),
        local_output(4),
        assistant_text(5),
        assistant_skill("alpha", "t1", 6),
        skill_result("t1", 7),
        assistant_skill("beta", "t2", 8),
    ]


def test_no_text_from_the_transcript_reaches_the_rows(tmp_path: Path) -> None:
    session(tmp_path, busy_transcript())
    result = read(tmp_path)
    assert result.rows  # the check below would be vacuous on an empty result
    dumped = json.dumps(result.rows)
    assert "PRIVATE" not in dumped
    assert (
        "/Users/someone" not in dumped
    )  # the working directory is read for a decision, then dropped


def test_every_row_uses_only_allowlisted_keys(tmp_path: Path) -> None:
    session(tmp_path, busy_transcript())
    keys = {key for row in read(tmp_path).rows for key in row}
    assert keys <= set(privacy.ENVELOPE_FIELDS)
    assert not keys & privacy.DENYLIST


@pytest.mark.parametrize(
    "hostile", ["bad name; rm -rf /", "x" * 200, "", "line\nbreak", None, 5, ["a"]]
)
def test_a_model_controlled_skill_name_is_validated(tmp_path: Path, hostile: object) -> None:
    session(tmp_path, [assistant_skill(hostile, "t1", 1), skill_result("t1", 2)])
    rows = read(tmp_path).rows
    assert rows and all(str(r["skill"]).startswith("invalid:") for r in rows)
    if isinstance(hostile, str) and hostile:
        assert hostile not in json.dumps(rows)


# --- damaged, hostile and odd files -------------------------------------------------------------


def test_lines_that_look_relevant_but_do_not_parse_are_counted(tmp_path: Path) -> None:
    session(
        tmp_path,
        [
            '{"name":"Skill" this is not json',
            b'\xff\xfe"Skill"',
            '["Skill"]',
            "garbage with nothing of interest",
            assistant_skill("alpha", "t1", 1),
            skill_result("t1", 2),
        ],
    )
    result = read(tmp_path)
    assert result.unreadable_lines == 3
    assert usage(result)["alpha"].agent == 1


def test_rows_that_cannot_be_attributed_are_counted_not_guessed(tmp_path: Path) -> None:
    no_time = assistant_skill("alpha", "t1", 1, timestamp="yesterday")
    no_session = assistant_skill("beta", "t2", 1)
    del no_session["sessionId"]
    session(tmp_path, [no_time, no_session])
    result = read(tmp_path)
    assert result.rows == ()
    assert result.unreadable_lines == 2


def test_an_oversized_line_is_skipped_and_the_next_one_is_still_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(transcripts, "MAX_LINE_BYTES", 2_000)
    huge = '{"pad":"' + "a" * 5_000 + '","name":"Skill"}'  # the marker is in the tail, past the cap

    session(tmp_path, [huge, assistant_skill("alpha", "t1", 1), skill_result("t1", 2)])
    result = read(tmp_path)
    assert result.unreadable_lines == 1
    assert usage(result)["alpha"].agent == 1


def test_empty_and_blank_files_are_fine(tmp_path: Path) -> None:
    session(tmp_path, [], "empty.jsonl")
    session(tmp_path, ["", "   ", ""], "blank.jsonl")
    result = read(tmp_path)
    assert result.rows == () and result.unreadable_lines == 0 and result.files_read == 2


def test_only_jsonl_files_are_read(tmp_path: Path) -> None:
    write_transcript(tmp_path / "project-a", "notes.txt", [assistant_skill("alpha", "t1", 1)])
    assert read(tmp_path).files_read == 0


def test_symlinked_files_and_directories_are_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    write_transcript(outside, "real.jsonl", [typed("loop", "p1", 1), expansion(2)])
    projects = tmp_path / "projects"
    projects.mkdir()
    (projects / "link.jsonl").symlink_to(outside / "real.jsonl")
    (projects / "linkdir").symlink_to(outside, target_is_directory=True)
    result = read(projects)
    assert result.files_read == 0 and result.rows == ()


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a file with mode 000")
def test_a_file_that_cannot_be_opened_is_counted_not_fatal(tmp_path: Path) -> None:
    session(tmp_path, [typed("loop", "p1", 1), expansion(2)], "locked.jsonl")
    session(tmp_path, [assistant_skill("alpha", "t1", 1), skill_result("t1", 2)], "fine.jsonl")
    locked = tmp_path / "project-a" / "locked.jsonl"
    locked.chmod(0)
    try:
        result = read(tmp_path)
    finally:
        locked.chmod(stat.S_IRUSR | stat.S_IWUSR)
    assert result.unreadable_files == 1
    assert set(usage(result)) == {"alpha"}


def test_a_missing_directory_reads_as_empty(tmp_path: Path) -> None:
    result = read(tmp_path / "nowhere")
    assert result == transcripts.TranscriptRead((), 0, 0, 0)


# --- where the transcripts live -----------------------------------------------------------------


def test_the_projects_directory_follows_the_claude_config_dir() -> None:
    assert transcripts.default_projects_dir({"CLAUDE_CONFIG_DIR": "/data/claude"}) == Path(
        "/data/claude/projects"
    )


def test_the_default_projects_directory_is_under_the_home_dot_claude() -> None:
    found = transcripts.default_projects_dir({})
    assert found == Path.home() / ".claude" / "projects"


# --- several processes, same answer --------------------------------------------------------------


def many_sessions(root: Path, count: int = 10) -> None:
    for number in range(count):
        rows = [
            assistant_skill(f"skill-{number}", f"t{number}", 1),
            skill_result(f"t{number}", 2),
            typed("loop", f"p{number}", 3),
            expansion(4),
            assistant_skill(f"unanswered-{number}", f"u{number}", 5),
        ]
        session(root, rows, f"s{number}.jsonl")


def sorted_rows(result: transcripts.TranscriptRead) -> list[dict[str, object]]:
    return sorted(result.rows, key=lambda row: str(row["envelope_id"]))


def test_several_workers_give_exactly_the_rows_of_one(tmp_path: Path) -> None:
    many_sessions(tmp_path)
    one = read(tmp_path, workers=1)
    several = read(tmp_path, workers=3)
    assert len(one.rows) == 10 * 4 and several.files_read == 10
    assert sorted_rows(several) == sorted_rows(one)
    assert (several.unreadable_lines, several.unreadable_files) == (0, 0)


class _NoPool:
    def __init__(self, *args: object, **kwargs: object) -> None:
        raise OSError("no semaphores in this sandbox")


class _DyingPool:
    def __init__(self, *args: object, **kwargs: object) -> None:
        pass

    def __enter__(self) -> "_DyingPool":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def map(self, *args: object, **kwargs: object) -> list[object]:
        raise BrokenProcessPool("a worker was killed")


def test_no_pool_is_started_when_the_main_module_cannot_be_reimported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`python -` has `__main__.__file__ == '<stdin>'`; spawned workers would fail on it."""
    many_sessions(tmp_path)
    expected = sorted_rows(read(tmp_path, workers=1))

    class _Forbidden:
        def __init__(self, *args: object, **kwargs: object) -> None:
            raise AssertionError("a process pool was started")

    monkeypatch.setattr(sys.modules["__main__"], "__file__", "<stdin>", raising=False)
    monkeypatch.setattr(transcripts, "ProcessPoolExecutor", _Forbidden)
    assert sorted_rows(read(tmp_path, workers=4)) == expected


@pytest.mark.parametrize("pool", [_NoPool, _DyingPool])
def test_a_pool_that_cannot_run_falls_back_to_one_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pool: type
) -> None:
    many_sessions(tmp_path)
    expected = sorted_rows(read(tmp_path, workers=1))
    monkeypatch.setattr(transcripts, "ProcessPoolExecutor", pool)
    assert sorted_rows(read(tmp_path, workers=4)) == expected


def test_a_file_that_cannot_be_opened_is_counted_the_same_with_several_workers(
    tmp_path: Path,
) -> None:
    many_sessions(tmp_path, 4)
    if os.geteuid() == 0:
        pytest.skip("root can read a file with mode 000")
    locked = tmp_path / "project-a" / "s0.jsonl"
    locked.chmod(0)
    try:
        result = read(tmp_path, workers=2)
    finally:
        locked.chmod(stat.S_IRUSR | stat.S_IWUSR)
    assert result.unreadable_files == 1 and result.files_read == 3


@pytest.mark.parametrize(
    ("files", "workers", "expected"),
    [(10, None, 1), (5, 4, 4), (1, 1, 1), (10, 0, 1)],
)
def test_the_worker_count(files: int, workers: int | None, expected: int) -> None:
    assert transcripts._worker_count(files, workers) == expected


def test_a_big_history_uses_a_bounded_number_of_workers() -> None:
    count = transcripts._worker_count(50_000, None)
    assert 1 <= count <= transcripts.MAX_WORKERS
