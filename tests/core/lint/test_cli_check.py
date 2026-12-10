"""`yakiire lint check`: the three transcripts of S01 4.1, every exit code and the streams.

The transcripts are pinned line for line. Standard output holds the report and nothing else;
every note, usage error and internal error goes to standard error. Exit codes (D-S01-17): 0 the
gate passes and the coverage is complete, 1 a gate fails (per --fail-on), 2 usage, 3 partial
coverage or a rule that failed to run, and 1 wins over 3.
"""

import json
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.cli_helpers import (
    BAD_COLON_LINES,
    SPEC,
    bad_colon,
    crowded_skills_folder,
    good_skill,
    lint,
    out_lines,
    plain,
    skill_with_unknown_keys,
)
from tests.core.lint.helpers import rule, write_files
from tests.core.lint.jsonview import obj, objs, parse, skills_of
from tests.support.paths import REPO_ROOT
from yakiire.core.clock import SystemClock, parse_utc
from yakiire.core.lint import registry
from yakiire.core.lint.models import Finding, LintContext, SkillFacts

FROZEN_AT: Final = "2026-11-26T10:00:00Z"
PLUG: Final = "tests/fixtures/skills/plug-skill"
CHECKING: Final = "tests/fixtures/skills/checking-api-health"
WF_LINES: Final = (
    f"{PLUG}/SKILL.md:1:1: warn SK-WF-003 no error-recovery section with a table of failures "
    "and fixes",
    f"{PLUG}/SKILL.md:8:1: warn SK-WF-001 step 1: no soft-verify cue",
    f"{PLUG}/SKILL.md:8:1: warn SK-WF-002 step 1: no concrete command",
)


@pytest.fixture
def at_repo_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO_ROOT)


@pytest.fixture
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


# --- the three transcripts ---------------------------------------------------------------------


def test_transcript_one_a_description_with_an_unquoted_colon(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", "--select", "@spec")
    assert out_lines(result) == list(BAD_COLON_LINES)
    assert result.exit_code == 1
    assert result.stderr == ""


@pytest.mark.usefixtures("at_repo_root")
def test_transcript_two_plug_skill_at_tier_core_blocks_with_three_warnings() -> None:
    result = lint("check", PLUG, "--tier", "core")
    assert out_lines(result) == [
        *(f"{line} [blocking at core]" for line in WF_LINES),
        "1 skill, 0 errors, 3 warnings, 0 infos; blocking 3; gate FAIL (tier core)",
    ]
    assert result.exit_code == 1
    assert result.stderr == ""


@pytest.mark.usefixtures("at_repo_root")
def test_transcript_two_at_tier_domain_has_the_same_lines_without_the_suffix() -> None:
    result = lint("check", PLUG, "--tier", "domain")
    assert out_lines(result) == [
        *WF_LINES,
        "1 skill, 0 errors, 3 warnings, 0 infos; blocking 0; gate PASS (tier domain)",
    ]
    assert result.exit_code == 0
    assert result.stderr == ""


@pytest.mark.usefixtures("at_repo_root")
def test_the_default_tier_is_domain() -> None:
    result = lint("check", PLUG)
    assert out_lines(result)[-1].endswith("gate PASS (tier domain)")
    assert result.exit_code == 0


@pytest.mark.usefixtures("at_repo_root")
def test_transcript_three_the_clean_skill_at_always_on_passes_44_of_44() -> None:
    result = lint("check", CHECKING, "--tier", "always-on", "--format", "json")
    assert result.exit_code == 0
    assert result.stderr == ""
    body = parse(result.stdout)
    (skill,) = skills_of(body)
    summary = obj(skill["summary"])
    assert summary["rules_applicable"] == 44 and summary["rules_passed"] == 44
    assert summary["nonblocking_pass_ratio"] == 1.0
    assert skill["findings"] == [] and body["tier"] == "always-on"


@pytest.mark.usefixtures("at_repo_root")
def test_a_clean_skill_prints_only_its_summary() -> None:
    result = lint("check", CHECKING)
    assert out_lines(result) == [
        "1 skill, 0 errors, 0 warnings, 0 infos; blocking 0; gate PASS (tier domain)"
    ]
    assert result.exit_code == 0


# --- exit codes --------------------------------------------------------------------------------


def test_exit_one_when_a_gate_fails(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    assert lint("check", "bad-colon").exit_code == 1


def test_exit_zero_when_every_gate_passes(in_tmp: Path) -> None:
    good_skill(in_tmp)
    assert lint("check", "checking-api-health").exit_code == 0


def test_exit_three_when_the_coverage_is_partial(in_tmp: Path) -> None:
    crowded_skills_folder(in_tmp, 501)
    result = lint("check", "skills", "--select", "SK-LAY-001", "--format", "json")
    assert result.exit_code == 3
    assert parse(result.stdout)["coverage"] == "partial"
    assert "more than 500 skills" in result.stderr


def test_exit_zero_at_exactly_the_discovery_cap(in_tmp: Path) -> None:
    crowded_skills_folder(in_tmp, 500)
    result = lint("check", "skills", "--select", "SK-LAY-001", "--format", "json")
    assert result.exit_code == 0
    assert parse(result.stdout)["coverage"] == "complete"


def _boom(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    raise RuntimeError("boom")


@pytest.fixture
def failing_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(registry, "_registered", (rule("SK-TST-001", check=_boom),))


@pytest.mark.usefixtures("failing_rule")
def test_exit_three_when_a_rule_fails_to_run(in_tmp: Path) -> None:
    good_skill(in_tmp)
    result = lint("check", "checking-api-health")
    assert result.exit_code == 3
    assert "note: rule SK-TST-001 failed on checking-api-health/SKILL.md: RuntimeError: boom" in (
        result.stderr
    )
    assert out_lines(result)[-1].startswith("1 skill, 0 errors")


@pytest.mark.usefixtures("failing_rule")
def test_exit_one_beats_exit_three(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon")
    assert result.exit_code == 1
    assert "RuntimeError: boom" in result.stderr


@pytest.mark.usefixtures("failing_rule")
def test_an_internal_error_is_in_the_json_and_in_the_notes(in_tmp: Path) -> None:
    good_skill(in_tmp)
    result = lint("check", "checking-api-health", "--json")
    (error,) = objs(parse(result.stdout)["internal_errors"])
    assert error["rule_id"] == "SK-TST-001"
    assert "RuntimeError: boom" in str(error["exception"])
    assert "RuntimeError: boom" in result.stderr


def test_exit_two_without_a_path() -> None:
    result = lint("check")
    assert result.exit_code == 2
    assert "Missing argument" in plain(result.stderr)
    assert result.stdout == ""


def test_exit_two_for_a_path_that_does_not_exist(in_tmp: Path) -> None:
    result = lint("check", "nowhere")
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr.strip() == "error: no such folder: nowhere"


def test_exit_two_for_a_path_that_is_a_file(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon/SKILL.md")
    assert result.exit_code == 2
    assert result.stderr.strip() == "error: not a folder: bad-colon/SKILL.md"


def test_exit_two_when_nothing_is_found_under_the_path(in_tmp: Path) -> None:
    (in_tmp / "empty").mkdir()
    result = lint("check", "empty")
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr.strip() == (
        "error: no SKILL.md found under empty; "
        "pass a skill folder, a folder named skills, a plugin root or a repository"
    )


def test_exit_two_for_a_path_that_starts_with_a_hyphen(in_tmp: Path) -> None:
    result = lint("check", "--", "-x")
    assert result.exit_code == 2
    assert result.stderr.strip() == "error: a path must not start with a hyphen: -x"
    assert result.stdout == ""


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a file whose mode is 000")
def test_exit_two_for_a_skill_file_the_system_will_not_let_us_read(in_tmp: Path) -> None:
    skill = good_skill(in_tmp)
    (skill / "SKILL.md").chmod(0)
    try:
        result = lint("check", "checking-api-health")
    finally:
        (skill / "SKILL.md").chmod(0o644)
    assert result.exit_code == 2
    assert result.stderr.startswith("error: cannot read checking-api-health/SKILL.md: ")


@pytest.mark.parametrize(
    "args",
    [
        ["--tier", "weekly"],
        ["--target", "nope"],
        ["--format", "yaml"],
        ["--fail-on", "never"],
        ["--max-findings", "-1"],
        ["--max-findings", "many"],
        ["--no-such-option"],
    ],
)
def test_exit_two_for_a_value_or_an_option_that_does_not_exist(
    in_tmp: Path, args: list[str]
) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", *args)
    assert result.exit_code == 2
    assert result.stdout == ""


@pytest.mark.parametrize(
    ("args", "words"),
    [
        (["--select", "SK-NOPE"], "unknown rule id or prefix 'SK-NOPE'; a prefix ends at a hyphen"),
        (["--select", "@nope"], "unknown tag '@nope'; the valid tags are @ours, @platform, @spec"),
        (["--ignore", "SK-NOPE-001"], "unknown rule id for --ignore: 'SK-NOPE-001'"),
        (["--ignore", "SK-FM-001"], "SK-FM-001 is an error rule and cannot be ignored"),
        (
            ["--ignore", "SK-WF-002", "--tier", "core"],
            "--ignore is allowed only at tier domain, not at core",
        ),
        (
            ["--ignore", "SK-WF-002", "--tier", "always-on"],
            "--ignore is allowed only at tier domain, not at always-on",
        ),
    ],
)
def test_exit_two_for_a_selection_that_names_nothing_or_may_not_be_ignored(
    in_tmp: Path, args: list[str], words: str
) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", *args)
    assert result.exit_code == 2
    assert result.stderr.startswith(f"error: {words}")
    assert result.stdout == ""


def test_a_json_flag_beside_format_text_is_a_usage_error(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", "--json", "--format", "text")
    assert result.exit_code == 2
    assert "--json cannot be combined with --format text" in plain(result.stderr)
    assert result.stdout == ""


def _frozen_now_ms(self: SystemClock) -> int:
    return parse_utc(FROZEN_AT)


def test_json_and_format_json_together_are_the_same_as_either(
    in_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `generated_at` has a resolution of one second, so three runs of the real clock would
    # differ whenever one of them crosses a second: the same instant makes them comparable
    monkeypatch.setattr(SystemClock, "now_ms", _frozen_now_ms)
    bad_colon(in_tmp)
    both = lint("check", "bad-colon", "--json", "--format", "json")
    assert parse(both.stdout)["generated_at"] == FROZEN_AT
    assert both.exit_code == 1
    assert both.stdout == lint("check", "bad-colon", "--json").stdout
    assert both.stdout == lint("check", "bad-colon", "--format", "json").stdout


# --- --fail-on ---------------------------------------------------------------------------------


@pytest.mark.usefixtures("at_repo_root")
def test_fail_on_warn_fails_a_skill_with_only_warnings_but_not_its_json_gate() -> None:
    result = lint("check", PLUG, "--fail-on", "warn", "--format", "json")
    assert result.exit_code == 1
    (skill,) = skills_of(parse(result.stdout))
    assert obj(skill["summary"])["gate"] == "pass"


@pytest.mark.usefixtures("at_repo_root")
def test_fail_on_error_passes_a_skill_with_only_warnings_even_at_a_failing_gate() -> None:
    result = lint("check", PLUG, "--tier", "core", "--fail-on", "error", "--format", "json")
    assert result.exit_code == 0
    (skill,) = skills_of(parse(result.stdout))
    assert obj(skill["summary"])["gate"] == "fail"


def test_fail_on_error_fails_a_skill_with_an_error(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    assert lint("check", "bad-colon", "--fail-on", "error").exit_code == 1


@pytest.mark.usefixtures("at_repo_root")
def test_fail_on_blocking_is_the_default() -> None:
    assert lint("check", PLUG, "--fail-on", "blocking").exit_code == 0
    assert lint("check", PLUG, "--tier", "core", "--fail-on", "blocking").exit_code == 1


@pytest.mark.usefixtures("at_repo_root")
def test_a_clean_skill_passes_whatever_fail_on_says() -> None:
    for mode in ("blocking", "error", "warn"):
        assert lint("check", CHECKING, "--fail-on", mode).exit_code == 0


def test_fail_on_warn_with_a_partial_coverage_and_no_warning_exits_three(in_tmp: Path) -> None:
    crowded_skills_folder(in_tmp, 501)
    result = lint("check", "skills", "--select", "SK-LAY-001", "--fail-on", "warn")
    assert result.exit_code == 3


# --- --select, --ignore and --target -----------------------------------------------------------


@pytest.mark.usefixtures("at_repo_root")
def test_select_keeps_the_rules_it_names() -> None:
    result = lint("check", PLUG, "--select", "SK-WF-001")
    assert out_lines(result) == [
        WF_LINES[1],
        "1 skill, 0 errors, 1 warning, 0 infos; blocking 0; gate PASS (tier domain)",
    ]


@pytest.mark.usefixtures("at_repo_root")
def test_select_takes_a_prefix_a_tag_and_several_flags_together() -> None:
    by_prefix = lint("check", PLUG, "--select", "SK-WF")
    assert len(out_lines(by_prefix)) == 4
    two = lint("check", PLUG, "--select", "SK-WF-001", "--select", "SK-WF-003")
    assert [line.split()[2] for line in out_lines(two)[:-1]] == ["SK-WF-003", "SK-WF-001"]
    by_tag = lint("check", PLUG, "--select", "@uber", "--json")
    assert by_tag.exit_code == 0


@pytest.mark.usefixtures("at_repo_root")
def test_ignore_takes_a_rule_out_of_the_run_at_tier_domain() -> None:
    result = lint("check", PLUG, "--ignore", "SK-WF-002", "--ignore", "SK-WF-003")
    assert out_lines(result) == [
        WF_LINES[1],
        "1 skill, 0 errors, 1 warning, 0 infos; blocking 0; gate PASS (tier domain)",
    ]


@pytest.mark.usefixtures("at_repo_root")
def test_the_default_targets_are_claude_code_and_agent_skills() -> None:
    body = parse(lint("check", PLUG, "--json").stdout)
    assert body["targets"] == ["claude-code", "agent-skills"]


@pytest.mark.usefixtures("at_repo_root")
def test_a_target_flag_replaces_the_defaults_in_the_order_given() -> None:
    result = lint("check", PLUG, "--target", "codex", "--target", "claude-ai", "--json")
    assert parse(result.stdout)["targets"] == ["codex", "claude-ai"]


@pytest.mark.usefixtures("at_repo_root")
def test_a_target_given_twice_counts_once() -> None:
    result = lint("check", PLUG, "--target", "codex", "--target", "gemini", "--target", "codex")
    assert result.exit_code == 0
    body = parse(lint("check", PLUG, "--target", "codex", "--target", "codex", "--json").stdout)
    assert body["targets"] == ["codex"]


@pytest.mark.usefixtures("at_repo_root")
@pytest.mark.parametrize(
    "target", ["claude-code", "agent-skills", "claude-ai", "codex", "gemini", "cursor", "opencode"]
)
def test_every_target_is_accepted(target: str) -> None:
    result = lint("check", PLUG, "--target", target, "--json")
    assert result.exit_code == 0
    assert parse(result.stdout)["targets"] == [target]


# --- several paths -----------------------------------------------------------------------------


def test_two_paths_are_two_results_in_path_order(in_tmp: Path) -> None:
    bad_colon(in_tmp, "b-skill")
    good_skill(in_tmp, "a-skill")
    result = lint("check", "b-skill", "a-skill", "--json", *SPEC)
    body = parse(result.stdout)
    assert [item["path"] for item in skills_of(body)] == ["a-skill", "b-skill"]
    assert body["totals"] == {"skills": 2, "gate_failed": 1, "errors": 1, "warnings": 0, "infos": 0}
    assert result.exit_code == 1


def test_the_same_path_twice_is_one_result(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", "bad-colon", "--json")
    assert len(skills_of(parse(result.stdout))) == 1


def test_a_skills_folder_gives_a_result_for_each_skill(in_tmp: Path) -> None:
    write_files(
        in_tmp / "skills",
        {
            "alpha/SKILL.md": "---\nname: alpha\ndescription: Use when asked.\n---\n",
            "beta/SKILL.md": "---\nname: beta\ndescription: Use when asked.\n---\n",
        },
    )
    result = lint("check", "skills", "--select", "SK-LAY-001", "--json")
    assert [item["name"] for item in skills_of(parse(result.stdout))] == ["alpha", "beta"]


# --- standard output and standard error --------------------------------------------------------


@pytest.mark.usefixtures("at_repo_root")
def test_the_cut_note_is_on_standard_error_and_the_report_is_not_cut_in_json() -> None:
    cut = lint("check", PLUG, "--max-findings", "1")
    assert len(out_lines(cut)) == 2 and "note:" not in cut.stdout
    assert cut.stderr.strip() == (
        "note: showing the first 1 of 3 findings (--max-findings 1); the summary counts all of them"
    )
    whole = lint("check", PLUG, "--max-findings", "1", "--json")
    assert len(objs(skills_of(parse(whole.stdout))[0]["findings"])) == 3
    assert whole.stderr == ""


@pytest.mark.usefixtures("at_repo_root")
def test_a_limit_of_zero_prints_only_the_summary() -> None:
    result = lint("check", PLUG, "--max-findings", "0")
    assert len(out_lines(result)) == 1
    assert "showing the first 0 of 3" in result.stderr


def _finding_lines(result_stdout: str) -> list[str]:
    return [line for line in result_stdout.splitlines() if ": warn SK-FM-005 " in line]


def test_the_default_limit_is_two_hundred_findings(in_tmp: Path) -> None:
    skill_with_unknown_keys(in_tmp, 201)
    result = lint("check", "demo", "--select", "SK-FM-005")
    assert len(_finding_lines(result.stdout)) == 200
    assert out_lines(result)[-1].startswith("1 skill, 0 errors, 201 warnings")
    assert result.stderr.strip() == (
        "note: showing the first 200 of 201 findings (--max-findings 200); "
        "the summary counts all of them"
    )


def test_exactly_two_hundred_findings_are_all_shown_with_no_note(in_tmp: Path) -> None:
    skill_with_unknown_keys(in_tmp, 200)
    result = lint("check", "demo", "--select", "SK-FM-005")
    assert len(_finding_lines(result.stdout)) == 200
    assert result.stderr == ""


def test_a_higher_limit_shows_what_the_default_cuts(in_tmp: Path) -> None:
    skill_with_unknown_keys(in_tmp, 250)
    result = lint("check", "demo", "--select", "SK-FM-005", "--max-findings", "250")
    assert len(_finding_lines(result.stdout)) == 250 and result.stderr == ""


def test_a_name_with_control_codes_never_reaches_the_terminal_raw(in_tmp: Path) -> None:
    hostile = "evil\x1b[2J‮x"
    write_files(
        in_tmp / hostile, {"SKILL.md": "---\nname: ok\ndescription: Use when asked.\n---\n"}
    )
    text = lint("check", hostile)
    as_json = lint("check", hostile, "--json")
    for result in (text, as_json):
        for stream in (result.stdout, result.stderr):
            assert not any(char in stream for char in "\x1b\x07‮​"), repr(stream)
    assert "evil\\x1b[2J\\u202ex/SKILL.md:" in text.stdout
    assert "evil\\u001b[2J\\u202ex" in as_json.stdout
    assert text.exit_code == 1


def test_the_report_is_the_only_thing_on_standard_output(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", "--json", "--max-findings", "0")
    assert parse(result.stdout)["schema"] == "yakiire.lint-report/1"
    assert result.stdout.endswith("}\n")
    assert json.loads(result.stdout)["totals"]["errors"] == 1
