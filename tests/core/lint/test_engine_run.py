"""`lint_paths`: a whole run over folders on disk, with a synthetic registry.

The paths are checked first (a leading `-` or a folder that is not there is a usage error before
anything is read), every path is discovered, the folders found are merged by real path, then each
skill is linted in sorted order. The report lists skills by (path, scope), carries the notes the
command line prints to stderr (discovery notes, the long-line note, the always-on note, the time
budget), says `partial` when a limit was hit or a rule failed, and announces itself to the sinks of
the context: `lint.gate.failed` for each failing result, then `lint.report.ready` with counts only.
"""

import json
import os
from collections.abc import Iterable
from pathlib import Path

import pytest

from tests.core.lint.helpers import (
    CLOCK_START_MS,
    GOOD_SKILL,
    StepClock,
    context,
    finding,
    plugin_rule,
    rule,
    write_files,
)
from tests.support.sinks import RecordingSink
from yakiire.core.clock import format_utc_seconds
from yakiire.core.folderhash import skill_sha256
from yakiire.core.lint.engine import lint_paths
from yakiire.core.lint.gate import exit_code
from yakiire.core.lint.models import Finding, LintContext, PluginFacts, SkillFacts
from yakiire.core.skillfmt.constants import (
    LINT_TIME_BUDGET_S,
    MAX_REGEX_LINE_CHARS,
    RULESET_VERSION,
)
from yakiire.core.skillfmt.discovery import discover_skills
from yakiire.core.skillfmt.errors import SkillIOError, UsageError

LONG_LINE_SKILL = GOOD_SKILL + "x" * (MAX_REGEX_LINE_CHARS + 1) + "\n"
IGNORING_SKILL = GOOD_SKILL + '<!-- yakiire:ignore SK-TST-001 reason="a fine reason" -->\n'


@pytest.fixture(autouse=True)
def _work_in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Discovery shows paths relative to the working folder."""
    monkeypatch.chdir(tmp_path)


def _skills(tmp_path: Path, *names: str, text: str = GOOD_SKILL) -> Path:
    write_files(tmp_path, {f"skills/{name}/SKILL.md": text for name in names})
    return tmp_path / "skills"


def _boom(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    raise ValueError("boom")


# --- the report -------------------------------------------------------------------------------


def test_a_skill_folder_gives_one_result_in_a_complete_report(tmp_path: Path) -> None:
    root = _skills(tmp_path, "demo") / "demo"
    report = lint_paths([root], context(rule("SK-TST-001")))
    assert (report.tier, report.targets, report.coverage) == (
        "domain",
        ("claude-code", "agent-skills"),
        "complete",
    )
    assert report.generated_at == format_utc_seconds(CLOCK_START_MS)
    assert report.claude_version is None
    (result,) = report.skills
    assert (result.path, result.scope, result.name) == ("skills/demo", "skill", "demo")
    assert result.skill_sha256 == skill_sha256(root)
    assert (report.totals.skills, report.totals.gate_failed) == (1, 0)
    assert (report.internal_errors, report.notes) == ((), ())
    payload = report.to_dict()
    assert payload["schema"] == "yakiire.lint-report/1"
    assert payload["ruleset_version"] == RULESET_VERSION


def test_a_skills_folder_gives_its_skills_sorted_by_path(tmp_path: Path) -> None:
    root = _skills(tmp_path, "beta", "alpha", "gamma")
    report = lint_paths([root], context(rule("SK-TST-001")))
    assert [item.path for item in report.skills] == [
        "skills/alpha",
        "skills/beta",
        "skills/gamma",
    ]


def test_a_repository_gives_its_skills_and_its_plugin_sorted_by_path_and_scope(
    tmp_path: Path,
) -> None:
    write_files(
        tmp_path,
        {
            ".claude-plugin/plugin.json": '{"name": "demo"}',
            "skills/demo/SKILL.md": GOOD_SKILL,
        },
    )
    ctx = context(rule("SK-TST-001"), plugin_rule("SK-TST-002"))
    report = lint_paths([tmp_path], ctx)
    assert [(item.path, item.scope) for item in report.skills] == [
        (".", "plugin"),
        ("skills/demo", "skill"),
    ]
    plugin = report.skills[0]
    assert (plugin.name, plugin.stages, plugin.aliases) == (None, None, ())
    assert plugin.skill_sha256 == skill_sha256(tmp_path)


def test_the_results_are_sorted_by_path_first_and_by_scope_only_for_one_path(
    tmp_path: Path,
) -> None:
    write_files(
        tmp_path,
        {"alpha/SKILL.md": GOOD_SKILL, "zeta/.claude-plugin/plugin.json": '{"name": "z"}'},
    )
    ctx = context(rule("SK-TST-001"), plugin_rule("SK-TST-002"))
    report = lint_paths([tmp_path / "zeta", tmp_path / "alpha"], ctx)
    assert [(item.path, item.scope) for item in report.skills] == [
        ("alpha", "skill"),
        ("zeta", "plugin"),
    ]


def test_a_path_with_no_skill_and_no_plugin_is_a_usage_error(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(UsageError) as error:
        lint_paths([tmp_path / "empty"], context())
    assert "no SKILL.md found under" in str(error.value)
    assert "pass a skill folder, a folder named skills, a plugin root or a repository" in str(
        error.value
    )


def test_a_plugin_without_skills_is_not_an_empty_run(tmp_path: Path) -> None:
    write_files(tmp_path, {".claude-plugin/plugin.json": "{}"})
    report = lint_paths([tmp_path], context(plugin_rule("SK-TST-001")))
    assert [item.scope for item in report.skills] == ["plugin"]


def test_the_report_is_the_same_twice(tmp_path: Path) -> None:
    root = _skills(tmp_path, "b", "a")
    noisy = rule("SK-TST-001", findings=[finding("SK-TST-001", line=3), finding("SK-TST-001")])
    ctx = context(noisy, rule("SK-TST-002", check=_boom))
    first = json.dumps(lint_paths([root], ctx).to_dict())
    assert first == json.dumps(lint_paths([root], ctx).to_dict())


# --- the paths --------------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["-x", "--x"])
def test_a_path_that_starts_with_a_hyphen_is_refused_before_anything_runs(
    tmp_path: Path, bad: str
) -> None:
    calls: list[str] = []

    def spy(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        calls.append("run")
        return ()

    root = _skills(tmp_path, "demo")
    with pytest.raises(UsageError, match="must not start with a hyphen"):
        lint_paths([root, Path(bad)], context(rule("SK-TST-001", check=spy)))
    assert calls == []


def test_the_usage_error_for_a_leading_hyphen_names_the_path() -> None:
    with pytest.raises(UsageError) as error:
        lint_paths([Path("-x")], context())
    assert str(error.value) == "a path must not start with a hyphen: -x"


def test_a_folder_that_is_not_there_is_a_usage_error(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="no such folder"):
        lint_paths([tmp_path / "nowhere"], context())


def test_no_path_at_all_is_a_usage_error() -> None:
    with pytest.raises(UsageError, match="path"):
        lint_paths([], context())


def test_the_usage_error_for_no_path_says_what_to_give() -> None:
    with pytest.raises(UsageError) as error:
        lint_paths([], context())
    assert str(error.value) == "give at least one path to check"


def test_the_usage_error_for_an_empty_run_lists_every_path_given(tmp_path: Path) -> None:
    (tmp_path / "one").mkdir()
    (tmp_path / "two").mkdir()
    with pytest.raises(UsageError) as error:
        lint_paths([tmp_path / "one", tmp_path / "two"], context())
    assert f"no SKILL.md found under {tmp_path / 'one'}, {tmp_path / 'two'}; pass " in str(
        error.value
    )


def test_an_unknown_selection_is_refused_before_discovery(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="unknown"):
        lint_paths([tmp_path / "nowhere"], context(select=("SK-NOPE",)))


def test_the_same_skill_given_twice_is_one_result(tmp_path: Path) -> None:
    root = _skills(tmp_path, "demo")
    report = lint_paths([root, root, root / "demo"], context(rule("SK-TST-001")))
    assert [item.path for item in report.skills] == ["skills/demo"]
    assert report.skills[0].aliases == ()


def test_two_paths_to_one_skill_give_one_result_with_the_other_name_as_an_alias(
    tmp_path: Path,
) -> None:
    root = _skills(tmp_path, "demo")
    os.symlink(root / "demo", tmp_path / "alias")
    report = lint_paths([root / "demo", tmp_path / "alias"], context(rule("SK-TST-001")))
    (result,) = report.skills
    assert result.path == "alias"
    assert result.aliases == ("skills/demo",)


def test_the_other_names_of_a_skill_come_sorted_whatever_order_the_paths_were_given_in(
    tmp_path: Path,
) -> None:
    root = _skills(tmp_path, "demo")
    os.symlink(root / "demo", tmp_path / "a-link")
    os.symlink(root / "demo", tmp_path / "z-link")
    paths = [tmp_path / "z-link", root / "demo", tmp_path / "a-link"]
    (result,) = lint_paths(paths, context(rule("SK-TST-001"))).skills
    assert result.path == "a-link"
    assert result.aliases == ("skills/demo", "z-link")


def test_the_names_a_walk_found_for_a_skill_stay_its_aliases(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    write_files(repo, {"store/x/SKILL.md": GOOD_SKILL})
    (repo / "skills").mkdir()
    os.symlink("../store/x", repo / "skills" / "l1")
    os.symlink("../store/x", repo / "skills" / "l2")
    (result,) = lint_paths([repo], context(rule("SK-TST-001"))).skills
    assert (result.path, result.aliases) == ("repo/skills/l1", ("repo/skills/l2",))


def test_a_folder_that_is_a_skill_and_a_plugin_root_lists_the_plugin_first(tmp_path: Path) -> None:
    write_files(tmp_path, {"SKILL.md": GOOD_SKILL, ".claude-plugin/plugin.json": "{}"})
    ctx = context(rule("SK-TST-001"), plugin_rule("SK-TST-002"))
    report = lint_paths([tmp_path], ctx)
    assert [(item.path, item.scope) for item in report.skills] == [
        (".", "plugin"),
        (".", "skill"),
    ]


def test_two_paths_to_one_plugin_root_give_one_result(tmp_path: Path) -> None:
    write_files(tmp_path, {"real/.claude-plugin/plugin.json": '{"name": "demo"}'})
    os.symlink(tmp_path / "real", tmp_path / "link")
    ctx = context(plugin_rule("SK-TST-001"))
    report = lint_paths([tmp_path / "real", tmp_path / "link"], ctx)
    assert [(item.path, item.scope) for item in report.skills] == [("link", "plugin")]


def test_skills_from_two_roots_are_all_linted(tmp_path: Path) -> None:
    write_files(
        tmp_path, {"one/skills/a/SKILL.md": GOOD_SKILL, "two/skills/b/SKILL.md": GOOD_SKILL}
    )
    report = lint_paths([tmp_path / "two", tmp_path / "one"], context(rule("SK-TST-001")))
    assert [item.path for item in report.skills] == ["one/skills/a", "two/skills/b"]


# --- coverage and exit codes ------------------------------------------------------------------


def test_a_rule_that_raises_makes_the_run_partial_and_the_exit_code_3(tmp_path: Path) -> None:
    root = _skills(tmp_path, "demo")
    report = lint_paths([root], context(rule("SK-TST-001", check=_boom)))
    assert report.coverage == "partial"
    assert [item.rule_id for item in report.internal_errors] == ["SK-TST-001"]
    assert report.internal_errors[0].file == "skills/demo/SKILL.md"
    assert exit_code(report, "blocking") == 3


def test_a_failed_gate_beats_partial_coverage_and_the_report_still_lists_the_errors(
    tmp_path: Path,
) -> None:
    root = _skills(tmp_path, "demo")
    failing = rule("SK-TST-002", "error", findings=[finding("SK-TST-002", "error")])
    report = lint_paths([root], context(rule("SK-TST-001", check=_boom), failing))
    assert report.coverage == "partial"
    assert report.internal_errors
    assert exit_code(report, "blocking") == 1


def test_the_internal_errors_of_all_skills_are_sorted_by_rule_and_file(tmp_path: Path) -> None:
    root = _skills(tmp_path, "b", "a")
    ctx = context(rule("SK-TST-002", check=_boom), rule("SK-TST-001", check=_boom))
    report = lint_paths([root], ctx)
    assert [(item.rule_id, item.file) for item in report.internal_errors] == [
        ("SK-TST-001", "skills/a/SKILL.md"),
        ("SK-TST-001", "skills/b/SKILL.md"),
        ("SK-TST-002", "skills/a/SKILL.md"),
        ("SK-TST-002", "skills/b/SKILL.md"),
    ]


def test_partial_discovery_makes_the_run_partial_and_keeps_its_notes(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a", "b", "c")
    expected = discover_skills(root, entry_cap=2)
    assert expected.partial and expected.notes
    report = lint_paths([root], context(rule("SK-TST-001"), entry_cap=2))
    assert report.coverage == "partial"
    assert [item.path for item in report.skills] == ["skills/a", "skills/b"]
    assert all(note in report.notes for note in expected.notes)
    assert exit_code(report, "blocking") == 3


def test_the_same_partial_root_given_twice_makes_each_discovery_note_once(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a", "b", "c")
    expected = discover_skills(root, entry_cap=2)
    assert expected.partial and expected.notes
    report = lint_paths([root, root], context(rule("SK-TST-001"), entry_cap=2))
    assert report.notes == expected.notes


def test_one_partial_root_makes_the_whole_run_partial(tmp_path: Path) -> None:
    big = _skills(tmp_path, "a", "b", "c")
    write_files(tmp_path, {"other/skills/x/SKILL.md": GOOD_SKILL})
    assert not discover_skills(tmp_path / "other" / "skills", entry_cap=2).partial
    report = lint_paths(
        [big, tmp_path / "other" / "skills"], context(rule("SK-TST-001"), entry_cap=2)
    )
    assert report.coverage == "partial"
    assert [item.path for item in report.skills] == ["other/skills/x", "skills/a", "skills/b"]


def test_a_skill_that_cannot_be_read_ends_the_run_with_the_read_error(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root reads a file whatever its mode")
    root = _skills(tmp_path, "demo")
    locked = root / "demo" / "SKILL.md"
    locked.chmod(0)
    try:
        with pytest.raises(SkillIOError):
            lint_paths([root], context())
    finally:
        locked.chmod(0o644)


# --- the time budget --------------------------------------------------------------------------


def test_skills_not_reached_before_the_time_budget_ends_are_left_out_with_a_note(
    tmp_path: Path,
) -> None:
    root = _skills(tmp_path, "a", "b", "c")
    clock = StepClock()

    def slow(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        clock.advance(LINT_TIME_BUDGET_S * 1000)
        return ()

    report = lint_paths([root], context(rule("SK-TST-001", check=slow), clock=clock))
    assert [item.path for item in report.skills] == ["skills/a"]
    assert report.coverage == "partial"
    assert any("time budget" in note and "2 of 3" in note for note in report.notes)
    assert exit_code(report, "blocking") == 3


def test_a_skill_of_the_run_is_held_to_the_deadline_the_run_began_with(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a", "b")
    clock = StepClock()

    def first(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        clock.advance(LINT_TIME_BUDGET_S * (500 if facts.display.endswith("/a") else 400))
        return ()

    def second(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        clock.advance(0 if facts.display.endswith("/a") else LINT_TIME_BUDGET_S * 400)
        return ()

    ctx = context(
        rule("SK-TST-001", check=first),
        rule("SK-TST-002", check=second),
        rule("SK-TST-003"),
        clock=clock,
    )
    report = lint_paths([root], ctx)
    assert [
        {item.spec.id: item.status for item in result.outcomes} for result in report.skills
    ] == [
        {"SK-TST-001": "pass", "SK-TST-002": "pass", "SK-TST-003": "pass"},
        {"SK-TST-001": "pass", "SK-TST-002": "pass", "SK-TST-003": "skipped"},
    ]
    assert report.coverage == "partial"


def test_a_plugin_of_the_run_is_held_to_the_deadline_the_run_began_with(tmp_path: Path) -> None:
    write_files(tmp_path, {"a/SKILL.md": GOOD_SKILL, "z/.claude-plugin/plugin.json": "{}"})
    clock = StepClock()

    def spend_half(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        clock.advance(LINT_TIME_BUDGET_S * 500)
        return ()

    def spend_more(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
        clock.advance(LINT_TIME_BUDGET_S * 600)
        return ()

    ctx = context(
        rule("SK-TST-001", check=spend_half),
        plugin_rule("SK-TST-002", check=spend_more),
        plugin_rule("SK-TST-003"),
        clock=clock,
    )
    report = lint_paths([tmp_path / "a", tmp_path / "z"], ctx)
    plugin = report.skills[1]
    assert plugin.scope == "plugin"
    assert {item.spec.id: item.status for item in plugin.outcomes} == {
        "SK-TST-002": "pass",
        "SK-TST-003": "skipped",
    }
    assert report.coverage == "partial"


def test_a_run_inside_the_time_budget_lints_every_skill(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a", "b")
    clock = StepClock()

    def nearly(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        clock.advance(LINT_TIME_BUDGET_S * 1000 // 4)
        return ()

    report = lint_paths([root], context(rule("SK-TST-001", check=nearly), clock=clock))
    assert len(report.skills) == 2
    assert report.coverage == "complete"


# --- notes ------------------------------------------------------------------------------------


def test_long_lines_over_the_whole_run_make_one_note(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a", "b", text=LONG_LINE_SKILL)
    report = lint_paths([root], context(rule("SK-TST-001")))
    notes = [note for note in report.notes if "10,000" in note]
    assert len(notes) == 1
    assert "2 line(s)" in notes[0]
    assert report.coverage == "complete"


def test_comments_ignored_at_always_on_make_one_note(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a", "b", text=IGNORING_SKILL)
    report = lint_paths([root], context(rule("SK-TST-001"), tier="always-on"))
    notes = [note for note in report.notes if "always-on" in note]
    assert len(notes) == 1
    assert "2 suppression comment(s)" in notes[0]
    quiet = lint_paths([root], context(rule("SK-TST-001"), tier="core"))
    assert not [note for note in quiet.notes if "always-on" in note]


def test_the_run_notes_are_worded_for_the_command_line(tmp_path: Path) -> None:
    long_lines = _skills(tmp_path / "long", "a", "b", text=LONG_LINE_SKILL)
    report = lint_paths([long_lines], context(rule("SK-TST-001")))
    assert report.notes == (
        f"2 line(s) over {MAX_REGEX_LINE_CHARS:,} characters were not read by the pattern rules",
    )
    ignoring = _skills(tmp_path / "ignoring", "a", "b", text=IGNORING_SKILL)
    report = lint_paths([ignoring], context(rule("SK-TST-001"), tier="always-on"))
    assert report.notes == ("2 suppression comment(s) were ignored at tier always-on",)


def test_the_note_of_a_run_that_ran_out_of_time_counts_the_folders_left(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a", "b", "c")
    clock = StepClock()

    def slow(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        clock.advance(LINT_TIME_BUDGET_S * 1000)
        return ()

    report = lint_paths([root], context(rule("SK-TST-001", check=slow), clock=clock))
    assert report.notes == (
        f"the time budget of {LINT_TIME_BUDGET_S} s ended the run: 2 of 3 folders were not linted",
    )


def test_the_per_skill_notes_are_in_the_report_notes(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a")
    flood = [finding("SK-TST-001") for _ in range(10_001)]
    report = lint_paths([root], context(rule("SK-TST-001", findings=flood)))
    assert any("10,000" in note for note in report.notes)
    assert report.coverage == "partial"


# --- events -----------------------------------------------------------------------------------


def test_a_failing_skill_announces_the_gate_and_then_the_report(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a", "b")
    failing = rule("SK-TST-001", "error", findings=[finding("SK-TST-001", "error")])
    other = rule("SK-TST-002", "error", findings=[finding("SK-TST-002", "error")] * 2)
    sink = RecordingSink()
    report = lint_paths([root], context(other, failing, sinks=(sink,)))
    assert sink.names() == ("lint.gate.failed", "lint.gate.failed", "lint.report.ready")
    first, second, ready = sink.events
    assert dict(first.payload) == {
        "path": "skills/a",
        "tier": "domain",
        "blocking": ["SK-TST-001", "SK-TST-002"],
    }
    assert second.payload["path"] == "skills/b"
    assert dict(ready.payload) == {
        "schema": "yakiire.lint-report/1",
        "ruleset_version": RULESET_VERSION,
        "generated_at": format_utc_seconds(CLOCK_START_MS),
        "tier": "domain",
        "targets": ["claude-code", "agent-skills"],
        "coverage": "complete",
        "skills": 2,
        "gate_failed": 2,
        "errors": 6,
        "warnings": 0,
        "infos": 0,
        "internal_errors": 0,
    }
    assert report.totals.gate_failed == 2


def test_the_gate_event_names_a_warn_rule_that_blocks_at_the_tier_and_no_other(
    tmp_path: Path,
) -> None:
    root = _skills(tmp_path, "a")
    blocker = rule("SK-TST-001", "warn", "core", findings=[finding("SK-TST-001", "warn")])
    bystander = rule("SK-TST-002", "warn", findings=[finding("SK-TST-002", "warn")])
    sink = RecordingSink()
    lint_paths([root], context(bystander, blocker, tier="core", sinks=(sink,)))
    assert sink.names() == ("lint.gate.failed", "lint.report.ready")
    assert sink.events[0].payload["blocking"] == ["SK-TST-001"]


def test_the_report_event_counts_the_internal_errors_and_the_partial_coverage(
    tmp_path: Path,
) -> None:
    root = _skills(tmp_path, "a", "b")
    sink = RecordingSink()
    lint_paths([root], context(rule("SK-TST-001", check=_boom), sinks=(sink,)))
    (ready,) = [event for event in sink.events if event.name == "lint.report.ready"]
    assert ready.payload["internal_errors"] == 2
    assert ready.payload["coverage"] == "partial"


def test_the_report_event_carries_the_totals_of_the_run(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a", "b")

    def error_in_a_only(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        return [finding("SK-TST-001", "error")] if facts.display.endswith("/a") else ()

    sink = RecordingSink()
    ctx = context(
        rule("SK-TST-001", "error", check=error_in_a_only),
        rule("SK-TST-002", findings=[finding("SK-TST-002", "warn")] * 2),
        rule("SK-TST-003", "info", findings=[finding("SK-TST-003", "info")]),
        sinks=(sink,),
    )
    lint_paths([root], ctx)
    (ready,) = [event for event in sink.events if event.name == "lint.report.ready"]
    names = ("skills", "gate_failed", "errors", "warnings", "infos")
    assert {name: ready.payload[name] for name in names} == {
        "skills": 2,
        "gate_failed": 1,
        "errors": 1,
        "warnings": 4,
        "infos": 2,
    }


def test_a_passing_run_announces_only_the_report(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a")
    sink = RecordingSink()
    lint_paths([root], context(rule("SK-TST-001"), sinks=(sink,)))
    assert sink.names() == ("lint.report.ready",)


def test_every_sink_hears_every_event_and_a_run_without_sinks_is_fine(tmp_path: Path) -> None:
    root = _skills(tmp_path, "a")
    first, second = RecordingSink(), RecordingSink()
    lint_paths([root], context(rule("SK-TST-001"), sinks=(first, second)))
    assert first.names() == second.names() == ("lint.report.ready",)
    lint_paths([root], context(rule("SK-TST-001")))


def test_the_payload_carries_counts_and_never_a_path_or_a_message_but_the_gate_path(
    tmp_path: Path,
) -> None:
    root = _skills(tmp_path, "a")
    noisy = rule("SK-TST-001", findings=[finding("SK-TST-001", message="secret-looking text")])
    sink = RecordingSink()
    lint_paths([root], context(noisy, sinks=(sink,)))
    assert "secret-looking text" not in json.dumps([dict(event.payload) for event in sink.events])


def test_a_failing_plugin_announces_the_gate_like_a_skill(tmp_path: Path) -> None:
    write_files(tmp_path, {".claude-plugin/plugin.json": "{}"})

    def broken(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
        return [finding("SK-TST-001", "error", file=".claude-plugin/plugin.json")]

    sink = RecordingSink()
    lint_paths([tmp_path], context(plugin_rule("SK-TST-001", "error", check=broken), sinks=(sink,)))
    assert sink.names() == ("lint.gate.failed", "lint.report.ready")
    assert sink.events[0].payload["path"] == "."
