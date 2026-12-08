"""The measuring tools of the hostile matrix (A-2) measure what they claim to.

Contract text (plan, section D of the L3 behaviours, IC-11 and IC-16, and the hostile matrix of
the L3 tests):

    "IC-11 Output hygiene: names with ESC, CSI, OSC, RLO, newline, CR in folder names, key names,
    step text and YAML values never reach stdout/stderr raw; no byte in [\\x00-\\x08\\x0b-\\x1f
    \\x7f-\\x9f] and no U+200B-U+200F, U+202A-U+202E, U+2066-U+2069."

    "HOSTILE MATRIX (each case runs lint check and scan skill ... through a subprocess with timeout
    30 s; asserts exit in {0,1,2,3}, no 'Traceback', no raw control or bidi characters, no marker
    file, nothing created outside tmp)"

A matrix that cannot see a raw escape, a traceback, a changed file or a wrong verdict would pass
every hostile tree, so the tools it judges with are held to the same text here: the character
check at both edges of every range of IC-11, the exit-code check, the snapshot of a folder, and
each statement `judge` makes about a run (exit code against the report, the rules expected and the
rules that must be absent, a forged line, a leaked file, the time bound of IC-14).
"""

import json
import os
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.hostile_checks_b import (
    ALLOWED_EXITS,
    Arena,
    Expect,
    TimedRun,
    changed_paths,
    console_script,
    forbidden_characters,
    judge,
    output_problems,
    run_console,
    run_in,
    snapshot,
)
from tests.support.adversarial import CliResult

# --- the characters IC-11 forbids, at both edges of every range ---------------------------------


@pytest.mark.parametrize(
    "character",
    [
        "\x00",
        "\x07",
        "\x08",
        "\x0b",
        "\x0c",
        "\r",
        "\x1b",
        "\x1f",
        "\x7f",
        "\x85",
        "\x9b",
        "\x9f",
        "\u200b",
        "\u200c",
        "\u200d",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2068",
        "\u2069",
    ],
)
def test_a_forbidden_character_is_found_inside_ordinary_text(character: str) -> None:
    found = forbidden_characters(f"before {character} after")
    assert found == (f"U+{ord(character):04X}",)


@pytest.mark.parametrize(
    "character",
    [
        "\t",
        "\n",
        " ",
        "~",
        "\xa0",
        "\xe9",
        "\u200a",
        "\u2010",
        "\u2029",
        "\u202f",
        "\u2065",
        "\u206a",
        "\u2500",
        "\U0001f600",
    ],
)
def test_a_character_next_to_a_forbidden_range_is_not_forbidden(character: str) -> None:
    assert forbidden_characters(f"a{character}b") == ()


def test_forbidden_characters_are_listed_once_each_and_in_order() -> None:
    text = "\u202e\x1b\x1b\u200b\x1b"
    assert forbidden_characters(text) == ("U+001B", "U+200B", "U+202E")


def test_a_clean_text_has_no_forbidden_character() -> None:
    assert forbidden_characters("plain text\nwith a tab\there\n") == ()


# --- the verdict on one run ---------------------------------------------------------------------


def run_of(
    code: int = 0,
    stdout: str = "",
    stderr: str = "",
    seconds: float = 0.0,
    args: tuple[str, ...] = ("x",),
) -> TimedRun:
    return TimedRun(args=args, result=CliResult(code, stdout, stderr), seconds=seconds)


@pytest.mark.parametrize("code", [0, 1, 2, 3])
def test_every_exit_code_of_the_protocol_is_allowed(code: int) -> None:
    assert output_problems(run_of(code)) == []


@pytest.mark.parametrize("code", [-11, -9, 4, 127, 255, 139])
def test_an_exit_code_outside_the_protocol_is_a_problem(code: int) -> None:
    problems = output_problems(run_of(code))
    assert len(problems) == 1
    assert str(code) in problems[0]


def test_the_allowed_exit_codes_are_zero_to_three() -> None:
    assert frozenset({0, 1, 2, 3}) == ALLOWED_EXITS


def test_a_narrower_set_of_exit_codes_can_be_asked_for() -> None:
    assert output_problems(run_of(3), frozenset({1, 2})) != []
    assert output_problems(run_of(2), frozenset({1, 2})) == []


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_a_traceback_on_either_stream_is_a_problem(stream: str) -> None:
    text = "Traceback (most recent call last):\n  File x\n"
    run = run_of(stdout=text) if stream == "stdout" else run_of(stderr=text)
    problems = output_problems(run)
    assert len(problems) == 1
    assert stream in problems[0]
    assert "traceback" in problems[0]


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_a_raw_escape_on_either_stream_is_a_problem(stream: str) -> None:
    text = "name \x1b[2J here"
    run = run_of(stdout=text) if stream == "stdout" else run_of(stderr=text)
    problems = output_problems(run)
    assert len(problems) == 1
    assert stream in problems[0]
    assert "U+001B" in problems[0]


def test_a_clean_run_has_no_problem() -> None:
    assert output_problems(run_of(1, "skill demo\n", "note: x\n")) == []


def test_the_problems_of_one_run_are_all_listed() -> None:
    problems = output_problems(run_of(9, "\x1b", "Traceback (most recent call last)"))
    assert len(problems) == 3


# --- what is written in the folders of a test ---------------------------------------------------


def test_a_snapshot_of_an_unchanged_folder_has_no_change(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "f.txt").write_text("x")
    assert changed_paths(snapshot(tmp_path), snapshot(tmp_path)) == ()


def test_a_snapshot_lists_every_entry_below_the_root_and_not_the_root(tmp_path: Path) -> None:
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "b" / "f.txt").write_text("x")
    (tmp_path / "link").symlink_to("a/b")
    assert sorted(snapshot(tmp_path)) == ["a", "a/b", "a/b/f.txt", "link"]


def test_a_created_file_is_a_change(tmp_path: Path) -> None:
    before = snapshot(tmp_path)
    (tmp_path / "new.txt").write_text("x")
    assert changed_paths(before, snapshot(tmp_path)) == ("new.txt",)


def test_a_removed_file_is_a_change(tmp_path: Path) -> None:
    (tmp_path / "gone.txt").write_text("x")
    before = snapshot(tmp_path)
    (tmp_path / "gone.txt").unlink()
    assert changed_paths(before, snapshot(tmp_path)) == ("gone.txt",)


def test_a_longer_file_is_a_change(tmp_path: Path) -> None:
    target = tmp_path / "f.txt"
    target.write_text("x")
    before = snapshot(tmp_path)
    target.write_text("xy")
    assert changed_paths(before, snapshot(tmp_path)) == ("f.txt",)


def test_a_file_of_the_same_size_written_again_is_a_change(tmp_path: Path) -> None:
    target = tmp_path / "f.txt"
    target.write_text("x")
    before = snapshot(tmp_path)
    os.utime(target, ns=(1, 1))
    assert changed_paths(before, snapshot(tmp_path)) == ("f.txt",)


def test_a_changed_mode_is_a_change(tmp_path: Path) -> None:
    target = tmp_path / "f.txt"
    target.write_text("x")
    target.chmod(0o644)
    before = snapshot(tmp_path)
    target.chmod(0o755)
    assert changed_paths(before, snapshot(tmp_path)) == ("f.txt",)


def test_a_link_pointed_elsewhere_is_a_change(tmp_path: Path) -> None:
    link = tmp_path / "link"
    link.symlink_to("one")
    before = snapshot(tmp_path)
    link.unlink()
    link.symlink_to("two")
    assert "link" in changed_paths(before, snapshot(tmp_path))


def test_a_link_is_listed_as_a_link_not_as_what_it_points_to(tmp_path: Path) -> None:
    (tmp_path / "dir").mkdir()
    (tmp_path / "dir" / "inner.txt").write_text("x")
    (tmp_path / "link").symlink_to("dir")
    assert "link/inner.txt" not in snapshot(tmp_path)


def test_a_file_made_below_a_folder_changes_that_folder_and_the_file(tmp_path: Path) -> None:
    (tmp_path / "dir").mkdir()
    before = snapshot(tmp_path)
    os.utime(tmp_path / "dir", ns=(1, 1))
    (tmp_path / "dir" / "f.txt").write_text("x")
    assert set(changed_paths(before, snapshot(tmp_path))) == {"dir", "dir/f.txt"}


def test_a_snapshot_of_a_folder_with_a_named_pipe_does_not_open_it(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe")
    assert stat.S_ISFIFO(snapshot(tmp_path)["pipe"][0])


def test_the_changed_paths_come_sorted() -> None:
    before: dict[str, tuple[int, int, int, str]] = {}
    after = {"b": (1, 1, 1, ""), "a": (1, 1, 1, "")}
    assert changed_paths(before, after) == ("a", "b")


# --- the folders of a hostile test --------------------------------------------------------------


def test_an_arena_has_every_folder_below_the_folder_of_the_test(tmp_path: Path) -> None:
    arena = Arena.create(tmp_path)
    base = tmp_path.resolve()
    for folder in (arena.work, arena.home, arena.scratch, arena.outside, arena.markers):
        assert folder.is_dir()
        assert folder.resolve().is_relative_to(base)
    assert arena.tree.resolve().is_relative_to(base)
    assert not arena.tree.exists()


def test_the_environment_of_a_run_points_every_default_folder_into_the_arena(
    tmp_path: Path,
) -> None:
    arena = Arena.create(tmp_path)
    env = arena.env()
    assert Path(env["HOME"]) == arena.home
    assert Path(env["YAKIIRE_HOME"]) == arena.home / ".yakiire"
    assert Path(env["TMPDIR"]) == arena.scratch
    assert Path(env["XDG_CONFIG_HOME"]) == arena.home / ".config"
    assert Path(env["XDG_DATA_HOME"]) == arena.home / ".local" / "share"
    assert Path(env["XDG_CACHE_HOME"]) == arena.home / ".cache"
    assert env["COLUMNS"] == "200"


def test_a_run_ends_with_its_exit_code_and_the_time_it_took(tmp_path: Path) -> None:
    arena = Arena.create(tmp_path)
    before = snapshot(arena.base)
    done = run_in(arena, ["--version"])
    assert done.code == 0
    assert done.stdout.strip() != ""
    assert done.seconds > 0.0
    assert done.args == ("--version",)
    assert changed_paths(before, snapshot(arena.base)) == ()


def test_a_run_has_the_folder_it_was_told_to_stand_in(tmp_path: Path) -> None:
    arena = Arena.create(tmp_path)
    inside = arena.base / "elsewhere"
    inside.mkdir()
    assert run_in(arena, ["--version"], cwd=inside).code == 0


def test_the_console_script_of_the_environment_runs_like_the_module(tmp_path: Path) -> None:
    script = console_script()
    if script is None:
        pytest.skip("the console script `yakiire` is not installed next to this interpreter")
    arena = Arena.create(tmp_path)
    done = run_console(arena, ["--version"], cwd=arena.work)
    assert done.code == 0
    assert done.stdout == run_in(arena, ["--version"]).stdout


# --- the judge: what a run must show -------------------------------------------------------------


def lint_json(coverage: str = "complete", findings: Sequence[Mapping[str, object]] = ()) -> str:
    return json.dumps({"coverage": coverage, "skills": [{"findings": list(findings)}]})


def lint_finding(rule_id: str, reason: str | None = None) -> dict[str, object]:
    return {"rule_id": rule_id, "data": {} if reason is None else {"reason": reason}}


def scan_json(
    *,
    complete: bool = True,
    recommendation: str = "SAFE",
    issues: Sequence[Mapping[str, object]] = (),
    folder_hash: str | None = "a" * 64,
    hash_refusal: str | None = None,
) -> str:
    return json.dumps(
        {
            "analysis_completeness": {"is_complete": complete},
            "risk_assessment": {"recommendation": recommendation},
            "issues": list(issues),
            "target": {"folder_hash": folder_hash, "hash_refusal": hash_refusal},
        }
    )


def issue(rule_id: str, file: str = "SKILL.md") -> dict[str, object]:
    return {"rule_id": rule_id, "file": file}


NONE: Final = Expect()


def test_a_run_that_meets_every_default_has_no_problem() -> None:
    assert judge("lint-json", run_of(0, lint_json()), NONE) == []
    assert judge("scan-json", run_of(0, scan_json()), NONE) == []
    assert judge("lint-text", run_of(1, "x"), NONE) == []
    assert judge("hash", run_of(2), NONE) == []


def test_the_exit_codes_allowed_follow_the_command_family() -> None:
    expect = Expect(lint_exits=frozenset({1}), scan_exits=frozenset({3}))
    assert judge("lint-text", run_of(0, "x"), expect) != []
    assert (
        judge("lint-json", run_of(1, lint_json("partial", [lint_finding("SK-A-001")])), expect)
        == []
    )
    assert judge("scan-text", run_of(1, "x"), expect) != []
    assert judge("scan-text", run_of(3, "x"), expect) == []
    assert judge("hash", run_of(0, "x"), expect) == []
    assert judge("plugin", run_of(0, "x"), expect) == []


def test_a_lint_report_that_is_not_json_is_a_problem() -> None:
    assert judge("lint-json", run_of(1, "not json"), NONE) != []
    assert judge("lint-json", run_of(1, "[1, 2]"), NONE) != []
    assert judge("scan-json", run_of(1, "not json"), NONE) != []


def test_an_empty_report_is_a_problem_unless_the_exit_code_is_a_usage_error() -> None:
    assert judge("lint-json", run_of(2, ""), NONE) == []
    assert judge("scan-json", run_of(2, ""), NONE) == []
    assert judge("lint-json", run_of(1, ""), NONE) != []
    assert judge("scan-json", run_of(0, ""), NONE) != []


def test_a_lint_run_that_passes_must_have_read_everything() -> None:
    assert judge("lint-json", run_of(0, lint_json("partial")), NONE) != []
    assert judge("lint-json", run_of(0, lint_json("complete")), NONE) == []
    assert judge("lint-json", run_of(1, lint_json("partial")), NONE) == []


def test_a_scan_that_passes_must_be_complete_and_below_the_failing_band() -> None:
    assert judge("scan-json", run_of(0, scan_json(complete=False)), NONE) != []
    assert judge("scan-json", run_of(0, scan_json(recommendation="DO_NOT_INSTALL")), NONE) != []
    assert judge("scan-json", run_of(0, scan_json(recommendation="CAUTION")), NONE) == []


def test_a_scan_that_ends_in_three_must_be_incomplete() -> None:
    assert judge("scan-json", run_of(3, scan_json(complete=True)), NONE) != []
    assert judge("scan-json", run_of(3, scan_json(complete=False)), NONE) == []


def test_a_scan_that_ends_in_one_must_say_do_not_install() -> None:
    assert judge("scan-json", run_of(1, scan_json(recommendation="SAFE")), NONE) != []
    assert judge("scan-json", run_of(1, scan_json(recommendation="CAUTION")), NONE) != []
    assert judge("scan-json", run_of(1, scan_json(recommendation="DO_NOT_INSTALL")), NONE) == []


def test_a_wanted_lint_rule_must_be_in_the_report() -> None:
    expect = Expect(lint_rules=frozenset({"SK-FM-003"}))
    assert judge("lint-json", run_of(1, lint_json()), expect) != []
    assert (
        judge("lint-json", run_of(1, lint_json(findings=[lint_finding("SK-FM-003")])), expect) == []
    )


def test_a_wanted_lint_reason_must_be_in_the_report() -> None:
    expect = Expect(lint_reasons=(("SK-FM-003", "alias"),))
    other = lint_json(findings=[lint_finding("SK-FM-003", "custom_tag")])
    assert judge("lint-json", run_of(1, other), expect) != []
    wrong_rule = lint_json(findings=[lint_finding("SK-FM-004", "alias")])
    assert judge("lint-json", run_of(1, wrong_rule), expect) != []
    right = lint_json(findings=[lint_finding("SK-FM-003", "alias")])
    assert judge("lint-json", run_of(1, right), expect) == []


def test_an_unwanted_lint_rule_must_not_be_in_the_report() -> None:
    expect = Expect(lint_absent=frozenset({"SK-SEC-001"}))
    assert (
        judge("lint-json", run_of(1, lint_json(findings=[lint_finding("SK-SEC-001")])), expect)
        != []
    )
    assert (
        judge("lint-json", run_of(1, lint_json(findings=[lint_finding("SK-FM-003")])), expect) == []
    )


def test_a_wanted_scan_rule_must_be_in_the_report() -> None:
    expect = Expect(scan_rules=frozenset({"SCAN-AST-003"}))
    assert judge("scan-json", run_of(3, scan_json(complete=False)), expect) != []
    found = scan_json(complete=False, issues=[issue("SCAN-AST-003")])
    assert judge("scan-json", run_of(3, found), expect) == []


def test_an_unwanted_scan_rule_must_not_be_in_the_report() -> None:
    expect = Expect(scan_absent=frozenset({"SCAN-AST-001"}))
    assert (
        judge(
            "scan-json",
            run_of(1, scan_json(recommendation="DO_NOT_INSTALL", issues=[issue("SCAN-AST-001")])),
            expect,
        )
        != []
    )
    assert judge("scan-json", run_of(0, scan_json(issues=[issue("SCAN-AST-006")])), expect) == []


def test_a_wanted_rule_on_a_wanted_file_must_be_in_the_report() -> None:
    expect = Expect(scan_files=(("SCAN-AST-002", "assets/a.zip"),))
    elsewhere = scan_json(issues=[issue("SCAN-AST-002", "assets/b.zip")])
    assert judge("scan-json", run_of(0, elsewhere), expect) != []
    other_rule = scan_json(issues=[issue("SCAN-AST-003", "assets/a.zip")])
    assert judge("scan-json", run_of(0, other_rule), expect) != []
    here = scan_json(issues=[issue("SCAN-AST-002", "assets/a.zip")])
    assert judge("scan-json", run_of(0, here), expect) == []


def test_a_rule_that_must_come_a_given_number_of_times_is_counted() -> None:
    expect = Expect(scan_counts=(("SCAN-AST-006", 1),))
    none = scan_json()
    one = scan_json(issues=[issue("SCAN-AST-006")])
    two = scan_json(issues=[issue("SCAN-AST-006"), issue("SCAN-AST-006", "b")])
    assert judge("scan-json", run_of(0, none), expect) != []
    assert judge("scan-json", run_of(0, one), expect) == []
    assert judge("scan-json", run_of(0, two), expect) != []


def test_a_scan_that_must_be_incomplete_is_not_complete() -> None:
    expect = Expect(incomplete_scan=True)
    assert judge("scan-json", run_of(0, scan_json(complete=True)), expect) != []
    assert judge("scan-json", run_of(3, scan_json(complete=False)), expect) == []


def test_a_refused_hash_has_no_hash_and_a_reason() -> None:
    expect = Expect(hash_refused=True)
    hashed = scan_json(complete=False)
    assert judge("scan-json", run_of(3, hashed), expect) != []
    no_reason = scan_json(complete=False, folder_hash=None, hash_refusal=None)
    assert judge("scan-json", run_of(3, no_reason), expect) != []
    both = scan_json(complete=False, folder_hash="a" * 64, hash_refusal="too_many_files")
    assert judge("scan-json", run_of(3, both), expect) != []
    refused = scan_json(complete=False, folder_hash=None, hash_refusal="too_many_files")
    assert judge("scan-json", run_of(3, refused), expect) == []


def test_a_finding_or_a_usage_error_is_what_an_unreadable_file_must_give() -> None:
    expect = Expect(finding_or_usage=True)
    assert judge("lint-json", run_of(3, lint_json()), expect) != []
    assert (
        judge("lint-json", run_of(1, lint_json(findings=[lint_finding("SK-LAY-001")])), expect)
        == []
    )
    assert judge("lint-json", run_of(2, ""), expect) == []
    assert judge("scan-json", run_of(3, scan_json(complete=False)), expect) != []
    assert (
        judge(
            "scan-json",
            run_of(3, scan_json(complete=False, issues=[issue("SCAN-AST-003")])),
            expect,
        )
        == []
    )
    assert judge("scan-json", run_of(2, ""), expect) == []


def test_a_run_must_end_within_the_time_it_was_given() -> None:
    expect = Expect(within_seconds=10.0)
    assert judge("lint-text", run_of(1, "x", seconds=10.0), expect) != []
    assert judge("lint-text", run_of(1, "x", seconds=9.99), expect) == []
    assert judge("lint-text", run_of(1, "x", seconds=100.0), NONE) == []


def test_a_forged_line_is_one_that_starts_with_the_forged_prefix() -> None:
    expect = Expect(forged_prefix="ZZ-FORGED")
    assert judge("lint-text", run_of(1, "ok\nZZ-FORGED: x\n"), expect) != []
    assert judge("lint-text", run_of(1, "ok\n  ZZ-FORGED: x\n"), expect) != []
    assert judge("lint-text", run_of(1, "", "ZZ-FORGED"), expect) != []
    assert judge("lint-text", run_of(1, "a name \\n ZZ-FORGED: x\n"), expect) == []


def test_text_that_a_file_outside_the_folder_held_must_not_be_printed() -> None:
    assert judge("lint-text", run_of(1, "leak CANARY-1 here"), NONE, ("CANARY-1",)) != []
    assert judge("lint-text", run_of(1, "", "CANARY-1"), NONE, ("CANARY-1",)) != []
    assert judge("lint-text", run_of(1, "nothing"), NONE, ("CANARY-1",)) == []


def test_an_escaped_name_must_be_shown_by_a_text_report() -> None:
    expect = Expect(shows=("a\\x1bb", "other"))
    assert judge("lint-text", run_of(1, "x"), expect) != []
    assert judge("scan-text", run_of(1, "a\\x1bb"), expect) == []
    assert judge("scan-text", run_of(1, "", "other"), expect) == []
    assert (
        judge("lint-json", run_of(1, lint_json(findings=[lint_finding("SK-A-001")])), expect) == []
    )
    assert judge("hash", run_of(0, "x"), expect) == []


def test_the_console_script_is_the_one_next_to_the_interpreter_when_there_is_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    monkeypatch.setattr("sys.executable", str(bin_dir / "python"))
    assert console_script() is None
    (bin_dir / "yakiire").write_text("#!/bin/sh\n", encoding="utf-8")
    assert console_script() == bin_dir / "yakiire"
    (bin_dir / "yakiire").unlink()
    (bin_dir / "yakiire").mkdir()
    assert console_script() is None
