"""`lint_skill`: one parsed skill through the rules of a run, on a registry of invented rules.

The rules are `SK-TST-nnn` (see `helpers.py`), so every number asserted here comes from the engine
and the rule model alone. A rule that raises is `skipped` with an internal error (coverage becomes
partial); a rule that says it cannot run is `skipped` or `n/a` with no error; `needs` keeps a rule
away from a skill that lacks its input; a finding gets the display path, its suppression and its
blocking flag, and the findings come out sorted. The findings cap and the run deadline end a skill
early and make it partial.
"""

import dataclasses
import json
import os
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, cast

import pytest

from tests.core.lint.helpers import (
    CLOCK_START_MS,
    GOOD_SKILL,
    StepClock,
    both_rule,
    check_of,
    context,
    emits,
    finding,
    parsed,
    plugin_rule,
    rule,
    statuses,
    write_files,
)
from tests.core.redact_helpers import aws_access_key
from yakiire.core.folderhash import skill_sha256
from yakiire.core.lint import registry
from yakiire.core.lint.engine import lint_skill
from yakiire.core.lint.models import (
    Finding,
    InternalError,
    LintContext,
    NotApplicable,
    PluginFacts,
    RuleSkipped,
    SkillCheck,
    SkillFacts,
)
from yakiire.core.lint.registry import register_rule
from yakiire.core.lint.runner import MAX_ERROR_CHARS, make_plan
from yakiire.core.skillfmt.constants import LINT_TIME_BUDGET_S, MAX_FINDINGS_PER_SKILL
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.models import StageReport
from yakiire.core.skillfmt.parser import parse_skill
from yakiire.core.skillfmt.tree import ReadBudget, SkillTree

SUPPRESSED_SKILL = (
    "---\n"
    "name: demo\n"
    "description: Use when the user asks for a demo.\n"
    "---\n"
    "\n"
    "# Demo\n"
    "\n"
    '1. Run the demo. <!-- yakiire:ignore SK-TST-002 reason="a fine reason" -->\n'
)
NO_YAML = "---\nname: [\n---\nbody\n"


def _boom(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    raise ValueError("boom")


def _emptiness() -> SkillTree:
    return SkillTree(files=(), dirs=(), symlinks=(), special=(), truncated=False)


# --- the result of a clean run ----------------------------------------------------------------


def test_a_skill_is_linted_by_the_rules_of_the_run_and_its_findings_get_the_display_path() -> None:
    quiet = rule("SK-TST-001")
    noisy = rule("SK-TST-002", findings=[finding("SK-TST-002", line=6, col=2)])
    result = lint_skill(parsed(), context(quiet, noisy), display="skills/demo")
    assert statuses(result) == {"SK-TST-001": "pass", "SK-TST-002": "fail"}
    (found,) = result.findings
    assert (found.file, found.line, found.col) == ("skills/demo/SKILL.md", 6, 2)
    assert result.path == "skills/demo"
    assert (result.scope, result.name) == ("skill", "demo")
    assert (result.summary.rules_applicable, result.summary.rules_passed) == (2, 1)
    assert (result.summary.warnings, result.summary.gate) == (1, "pass")
    assert (result.internal_errors, result.partial, result.notes) == ((), False, ())


def test_the_display_defaults_to_the_directory_name_and_a_dot_adds_no_prefix() -> None:
    noisy = rule("SK-TST-001", findings=[finding("SK-TST-001")])
    first = lint_skill(parsed(dir_name="demo"), context(noisy))
    assert (first.path, first.findings[0].file) == ("demo", "demo/SKILL.md")
    dotted = lint_skill(parsed(), context(noisy), display=".")
    assert dotted.findings[0].file == "SKILL.md"


def test_the_display_of_a_skill_with_a_folder_is_relative_to_the_working_folder(
    tmp_path: Path,
) -> None:
    root = write_files(tmp_path / "skills" / "demo", {"SKILL.md": GOOD_SKILL})
    result = lint_skill(parse_skill(root), context(cwd=tmp_path))
    assert result.path == "skills/demo"


def test_the_result_carries_the_stage_report_the_aliases_and_no_hash_without_a_folder() -> None:
    result = lint_skill(parsed(), context(), aliases=("a/demo", "b/demo"))
    assert isinstance(result.stages, StageReport)
    assert result.stages.stage1 is not None
    assert result.stages.stage1.name_chars == len("demo")
    assert result.aliases == ("a/demo", "b/demo")
    assert result.skill_sha256 is None


def test_the_json_of_a_result_carries_its_stage_report() -> None:
    result = lint_skill(parsed(), context())
    assert result.stages is not None
    assert result.to_dict()["stages"] == result.stages.to_dict()


@pytest.mark.parametrize(
    "text, expected",
    [
        (GOOD_SKILL, "demo"),
        ("---\ndescription: x\n---\nbody\n", "folder"),
        ("---\nname: 42\ndescription: x\n---\nbody\n", "folder"),
        ('---\nname: ""\ndescription: x\n---\nbody\n', "folder"),
        ("no frontmatter\n", "folder"),
    ],
)
def test_the_name_is_the_frontmatter_name_else_the_directory_name(text: str, expected: str) -> None:
    skill = parsed(text, dir_name="folder")
    assert lint_skill(skill, context()).name == expected


def test_a_name_of_only_spaces_is_no_name_and_the_directory_name_stands_in() -> None:
    skill = parsed("---\nname: '   '\ndescription: x\n---\nbody\n", dir_name="folder")
    assert lint_skill(skill, context()).name == "folder"


def _no_home() -> Path:
    raise RuntimeError("Could not determine home directory.")


def _relative_home() -> Path:
    return Path("relative") / "home"


def test_a_folder_under_the_home_folder_is_shown_with_a_tilde(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    root = write_files(home / "skills" / "demo", {"SKILL.md": GOOD_SKILL})
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    result = lint_skill(parse_skill(root), context(cwd=tmp_path / "work"))
    assert result.path == "~/skills/demo"


@pytest.mark.parametrize("home", [_no_home, _relative_home], ids=["none", "relative"])
def test_a_folder_is_shown_in_full_when_the_home_folder_is_unknown_or_not_absolute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, home: Callable[[], Path]
) -> None:
    root = write_files(tmp_path / "skills" / "demo", {"SKILL.md": GOOD_SKILL})
    monkeypatch.setattr(Path, "home", staticmethod(home))
    result = lint_skill(parse_skill(root), context(cwd=tmp_path / "work"))
    assert result.path == root.as_posix()


def test_a_skill_with_a_folder_has_its_folder_hash_its_tree_and_its_stage_three(
    tmp_path: Path,
) -> None:
    root = write_files(tmp_path / "demo", {"SKILL.md": GOOD_SKILL, "scripts/run.sh": "echo hi\n"})
    seen: list[SkillFacts] = []

    def spy(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        seen.append(facts)
        return ()

    result = lint_skill(parse_skill(root), context(rule("SK-TST-001", check=spy)), display="demo")
    assert result.skill_sha256 == skill_sha256(root)
    assert result.skill_sha256 is not None
    (facts,) = seen
    assert [item.rel for item in facts.tree.files] == ["SKILL.md", "scripts/run.sh"]
    assert result.stages is not None
    assert [item.path for item in result.stages.stage3.files] == ["scripts/run.sh"]


def test_a_skill_whose_folder_hash_is_refused_has_none(tmp_path: Path) -> None:
    root = write_files(tmp_path / "demo", {"SKILL.md": GOOD_SKILL})
    with (root / "big.bin").open("wb") as handle:
        handle.truncate(21 * 1024 * 1024)
    assert lint_skill(parse_skill(root), context()).skill_sha256 is None


def test_a_rule_gets_the_facts_of_the_skill_and_the_context_of_the_run() -> None:
    seen: list[tuple[SkillFacts, LintContext]] = []

    def spy(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        seen.append((facts, ctx))
        return ()

    skill, tree = parsed(), _emptiness()
    ctx = context(rule("SK-TST-001", check=spy))
    lint_skill(skill, ctx, display="skills/demo", tree=tree)
    ((facts, got),) = seen
    assert got is ctx
    assert facts.parsed is skill
    assert facts.tree is tree
    assert facts.display == "skills/demo"
    assert isinstance(facts.stages, StageReport)
    assert isinstance(facts.budget, ReadBudget)
    assert facts.budget.exhausted is False


def test_a_skill_parsed_from_text_has_an_empty_listing_that_is_not_cut_short() -> None:
    seen: list[SkillTree] = []

    def spy(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        seen.append(facts.tree)
        return ()

    lint_skill(parsed(), context(rule("SK-TST-001", check=spy)))
    (tree,) = seen
    assert (tree.files, tree.dirs, tree.symlinks, tree.special) == ((), (), (), ())
    assert tree.truncated is False


# --- which rules run --------------------------------------------------------------------------


def test_a_deselected_rule_is_not_applicable_and_its_check_never_runs() -> None:
    calls: list[str] = []

    def spy(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        calls.append("run")
        return ()

    ctx = context(rule("SK-TST-001"), rule("SK-TST-002", check=spy), select=("SK-TST-001",))
    result = lint_skill(parsed(), ctx)
    assert statuses(result) == {"SK-TST-001": "pass", "SK-TST-002": "n/a"}
    assert calls == []
    assert (result.summary.rules_applicable, result.summary.rules_passed) == (1, 1)


def test_the_rules_come_back_in_id_order_whatever_order_they_were_given() -> None:
    ctx = context(rule("SK-TST-003"), rule("SK-TST-001"), rule("SK-TST-002"))
    result = lint_skill(parsed(), ctx)
    assert [item.spec.id for item in result.outcomes] == ["SK-TST-001", "SK-TST-002", "SK-TST-003"]


def test_a_plugin_rule_is_left_out_of_a_skill_result_and_a_both_rule_runs_its_skill_check() -> None:
    ran: list[str] = []

    def skill_side(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        ran.append("skill")
        return ()

    def plugin_side(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
        ran.append("plugin")
        return ()

    ctx = context(
        plugin_rule("SK-TST-001"),
        both_rule("SK-TST-002", "warn", skill=skill_side, plugin=plugin_side),
    )
    result = lint_skill(parsed(), ctx)
    assert statuses(result) == {"SK-TST-002": "pass"}
    assert ran == ["skill"]


def test_extra_rules_and_registered_rules_both_take_part(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(registry, "_registered", ())
    register_rule(rule("SK-TST-001", findings=[finding("SK-TST-001")]))
    result = lint_skill(parsed(), context(rule("SK-TST-002")))
    assert statuses(result) == {"SK-TST-001": "fail", "SK-TST-002": "pass"}


# --- needs ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "need, text, runs",
    [
        ("none", "", True),
        ("text", "", False),
        ("text", "anything\n", True),
        ("fm", "no frontmatter\n", False),
        ("fm", NO_YAML, False),
        ("fm", GOOD_SKILL, True),
        ("body", "no frontmatter\n", False),
        ("body", NO_YAML, True),
        ("body", GOOD_SKILL, True),
    ],
)
def test_a_rule_runs_only_on_a_skill_that_has_what_it_needs(
    need: str, text: str, runs: bool
) -> None:
    calls: list[str] = []

    def spy(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        calls.append("run")
        return ()

    needy = rule("SK-TST-001", check=spy, needs=cast(Any, need))
    result = lint_skill(parsed(text), context(needy))
    assert (calls == ["run"]) is runs
    assert check_of(result, "SK-TST-001").status == ("pass" if runs else "skipped")
    assert (result.internal_errors, result.partial) == ((), False)


def _runs_for_a_rule_that_needs(need: str, text: str) -> bool:
    calls: list[str] = []

    def spy(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        calls.append("run")
        return ()

    result = lint_skill(parsed(text), context(rule("SK-TST-001", check=spy, needs=cast(Any, need))))
    assert check_of(result, "SK-TST-001").status == ("pass" if calls else "skipped")
    return bool(calls)


def test_an_empty_frontmatter_is_still_the_input_a_rule_needs() -> None:
    text = "---\n---\nbody\n"
    assert parsed(text).frontmatter == {}
    assert _runs_for_a_rule_that_needs("fm", text)


def test_an_empty_body_is_still_the_input_a_rule_needs() -> None:
    text = "---\nname: demo\ndescription: x\n---\n"
    assert parsed(text).body == ""
    assert _runs_for_a_rule_that_needs("body", text)


@pytest.mark.parametrize("missing", ["body", "body_first_line"])
def test_a_skill_with_half_a_body_has_no_ignore_comments_and_does_not_crash(missing: str) -> None:
    changes: dict[str, Any] = {missing: None}
    half = dataclasses.replace(parsed(SUPPRESSED_SKILL), **changes)
    noisy = rule("SK-TST-002", "warn", "core", findings=[finding("SK-TST-002", line=8)])
    result = lint_skill(half, context(noisy, tier="core"))
    assert result.findings[0].suppressed is False
    assert result.summary.gate == "fail"


# --- rules that cannot run --------------------------------------------------------------------


def test_a_rule_that_raises_is_skipped_with_an_internal_error_and_the_others_still_run() -> None:
    ctx = context(rule("SK-TST-001", check=_boom), rule("SK-TST-002"))
    result = lint_skill(parsed(), ctx, display="skills/demo")
    assert statuses(result) == {"SK-TST-001": "skipped", "SK-TST-002": "pass"}
    assert result.internal_errors == (
        InternalError("SK-TST-001", "skills/demo/SKILL.md", "ValueError: boom"),
    )
    assert result.partial is True
    assert (result.summary.rules_applicable, result.summary.rules_passed) == (1, 1)


def test_the_internal_errors_come_sorted_by_rule_id() -> None:
    ctx = context(rule("SK-TST-002", check=_boom), rule("SK-TST-001", check=_boom))
    result = lint_skill(parsed(), ctx)
    assert [item.rule_id for item in result.internal_errors] == ["SK-TST-001", "SK-TST-002"]


def test_the_error_text_is_cut_to_200_characters() -> None:
    def long_boom(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        raise ValueError("x" * 500)

    result = lint_skill(parsed(), context(rule("SK-TST-001", check=long_boom)))
    text = result.internal_errors[0].exception
    assert len(text) == 200
    assert text.startswith("ValueError: xxx")


def test_an_internal_error_names_the_skill_file_the_parser_read() -> None:
    plain = lint_skill(parsed(), context(rule("SK-TST-001", check=_boom)))
    assert plain.internal_errors[0].file == "demo/SKILL.md"
    renamed = dataclasses.replace(parsed(), skill_md_name="skill.md")
    result = lint_skill(renamed, context(rule("SK-TST-001", check=_boom)))
    assert result.internal_errors[0].file == "demo/skill.md"


def test_an_error_whose_message_cannot_be_read_is_still_an_internal_error() -> None:
    class Unprintable(Exception):
        def __str__(self) -> str:
            raise RuntimeError("no text")

    def broken(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        raise Unprintable()

    result = lint_skill(parsed(), context(rule("SK-TST-001", check=broken)))
    assert result.internal_errors[0].exception == "Unprintable: (the message cannot be shown)"


def test_the_error_text_shows_control_characters_as_escapes() -> None:
    def forged(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        raise ValueError("a\x1b[31mb\nc")

    result = lint_skill(parsed(), context(rule("SK-TST-001", check=forged)))
    text = result.internal_errors[0].exception
    assert "\x1b" not in text
    assert "\n" not in text
    assert text == r"ValueError: a\x1b[31mb\nc"


def _raising(message: str) -> SkillCheck:
    def check(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        raise ValueError(message)

    return check


def _error_text(message: str, ctx: LintContext | None = None) -> str:
    """The text the report keeps of a rule that raises `ValueError(message)`."""
    chosen = ctx if ctx is not None else context(rule("SK-TST-001", check=_raising(message)))
    return lint_skill(parsed(), chosen).internal_errors[0].exception


def test_a_secret_in_the_message_of_a_rule_error_is_redacted() -> None:
    key = aws_access_key()
    text = _error_text(f"key {key} end")
    assert text == "ValueError: key <redacted> end"
    assert key not in text


def test_a_secret_with_an_invisible_character_inside_is_redacted_before_the_text_is_escaped() -> (
    None
):
    # Escaping first would turn the zero-width space into a visible `\u200b` that splits the key
    # for the redactor, and the key would be reported.
    key = aws_access_key()
    text = _error_text(f"key {key[:6]}\u200b{key[6:]} end")
    assert text == "ValueError: key <redacted> end"
    assert key[:6] not in text


def test_a_secret_that_would_cross_the_cut_is_redacted_before_the_text_is_cut() -> None:
    # The key starts 8 characters before the cut: cutting first would leave `AKIA` and 4 more
    # characters, too short for the redactor to know, in the report.
    key = aws_access_key()
    lead = "x" * (MAX_ERROR_CHARS - len("ValueError: ") - len(" ") - 8)
    text = _error_text(f"{lead} {key}")
    assert len(text) == MAX_ERROR_CHARS
    assert text.startswith("ValueError: xxx")
    assert key[:4] not in text


def test_the_cut_counts_the_escapes_so_the_text_never_holds_more_than_the_limit() -> None:
    text = _error_text("\n" * (MAX_ERROR_CHARS * 2))
    assert len(text) == MAX_ERROR_CHARS
    assert text.startswith(r"ValueError: \n\n")


def test_the_redactor_of_the_context_gets_the_raw_text_and_its_answer_is_escaped() -> None:
    seen: list[str] = []

    def mask(text: str) -> str:
        seen.append(text)
        return text.replace("hunter2", "\x1b[0m<masked>")

    plain = context(rule("SK-TST-001", check=_raising("pw hunter2\x07")))
    text = _error_text("", dataclasses.replace(plain, redactor=mask))
    assert seen == ["ValueError: pw hunter2\x07"]
    assert text == r"ValueError: pw \x1b[0m<masked>\x07"


def test_an_error_raised_after_some_findings_were_yielded_loses_them() -> None:
    def partial_then_boom(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        yield finding("SK-TST-001")
        raise RuntimeError("late")

    result = lint_skill(parsed(), context(rule("SK-TST-001", check=partial_then_boom)))
    assert check_of(result, "SK-TST-001").status == "skipped"
    assert result.findings == ()
    assert result.internal_errors[0].exception == "RuntimeError: late"


def test_a_recursion_error_is_an_internal_error_like_any_other() -> None:
    def deep(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        raise RecursionError("too deep")

    result = lint_skill(parsed(), context(rule("SK-TST-001", check=deep)))
    assert result.internal_errors[0].exception == "RecursionError: too deep"


@pytest.mark.parametrize("error", [KeyboardInterrupt, SystemExit])
def test_an_interrupt_is_never_caught(error: type[BaseException]) -> None:
    def stop(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        raise error()

    with pytest.raises(error):
        lint_skill(parsed(), context(rule("SK-TST-001", check=stop)))


def test_a_rule_that_returns_something_else_than_findings_is_an_internal_error() -> None:
    def wrong(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        not_findings: list[object] = ["a string"]
        return cast(Iterable[Finding], not_findings)

    result = lint_skill(parsed(), context(rule("SK-TST-001", check=wrong)))
    assert check_of(result, "SK-TST-001").status == "skipped"
    assert result.internal_errors[0].exception.startswith("TypeError: ")


def test_the_error_text_of_a_wrong_return_names_the_type_that_came_back() -> None:
    def wrong(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        not_findings: list[object] = ["a string"]
        return cast(Iterable[Finding], not_findings)

    result = lint_skill(parsed(), context(rule("SK-TST-001", check=wrong)))
    assert result.internal_errors[0].exception == "TypeError: a rule must return findings, got str"


def test_a_rule_that_skips_itself_is_skipped_without_an_error() -> None:
    def gives_up(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        raise RuleSkipped("no name to check")

    result = lint_skill(parsed(), context(rule("SK-TST-001", check=gives_up)))
    assert check_of(result, "SK-TST-001").status == "skipped"
    assert (result.internal_errors, result.partial) == ((), False)
    assert result.summary.rules_applicable == 0


def test_a_rule_that_does_not_apply_is_not_applicable_without_an_error() -> None:
    def not_here(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        raise NotApplicable("a reference skill")

    result = lint_skill(parsed(), context(rule("SK-TST-001", check=not_here)))
    assert check_of(result, "SK-TST-001").status == "n/a"
    assert (result.internal_errors, result.partial) == ((), False)
    assert result.summary.rules_applicable == 0


def test_an_unreadable_file_of_the_folder_ends_the_run_with_the_read_error(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root reads a file whatever its mode")
    root = write_files(tmp_path / "demo", {"SKILL.md": GOOD_SKILL, "scripts/locked.txt": "x\n"})
    locked = root / "scripts" / "locked.txt"
    locked.chmod(0)
    try:
        with pytest.raises(SkillIOError):
            lint_skill(parse_skill(root), context(), display="demo")
    finally:
        locked.chmod(0o644)


# --- findings: order, blocking and suppression ------------------------------------------------


def test_the_findings_are_sorted_by_file_line_column_and_rule_and_ties_keep_emission_order() -> (
    None
):
    first = rule(
        "SK-TST-002",
        findings=[
            finding("SK-TST-002", line=9),
            finding("SK-TST-002", line=3, col=5),
            finding("SK-TST-002", line=3, col=2, reason="b"),
            finding("SK-TST-002", line=3, col=2, reason="a"),
        ],
    )
    other = rule(
        "SK-TST-001",
        findings=[
            finding("SK-TST-001", line=3, col=2),
            finding("SK-TST-001", file="references/x.md", line=1),
        ],
    )
    result = lint_skill(parsed(), context(first, other), display="s")
    order = [
        (item.file, item.line, item.col, item.rule_id, dict(item.data)["reason"])
        for item in result.findings
    ]
    assert order == [
        ("s/SKILL.md", 3, 2, "SK-TST-001", "synthetic"),
        ("s/SKILL.md", 3, 2, "SK-TST-002", "b"),
        ("s/SKILL.md", 3, 2, "SK-TST-002", "a"),
        ("s/SKILL.md", 3, 5, "SK-TST-002", "synthetic"),
        ("s/SKILL.md", 9, 1, "SK-TST-002", "synthetic"),
        ("s/references/x.md", 1, 1, "SK-TST-001", "synthetic"),
    ]


def test_findings_of_one_line_come_in_column_order_before_rule_order() -> None:
    late_column = rule("SK-TST-001", findings=[finding("SK-TST-001", line=4, col=9)])
    early_column = rule("SK-TST-002", findings=[finding("SK-TST-002", line=4, col=2)])
    result = lint_skill(parsed(), context(late_column, early_column))
    assert [item.rule_id for item in result.findings] == ["SK-TST-002", "SK-TST-001"]


def test_a_finding_blocks_from_the_tier_of_its_rule() -> None:
    blocker = rule("SK-TST-001", "warn", "core", findings=[finding("SK-TST-001")])
    errorer = rule("SK-TST-002", "error", findings=[finding("SK-TST-002", "error")])
    quiet = rule("SK-TST-003", "warn", findings=[finding("SK-TST-003")])
    domain = lint_skill(parsed(), context(blocker, errorer, quiet, tier="domain"))
    core = lint_skill(parsed(), context(blocker, errorer, quiet, tier="core"))
    assert [item.blocking for item in domain.findings] == [False, True, False]
    assert [item.blocking for item in core.findings] == [True, True, False]
    assert (domain.summary.blocking, core.summary.blocking) == (1, 2)
    assert (domain.summary.gate, core.summary.gate) == ("fail", "fail")


def test_a_clean_run_passes_the_gate() -> None:
    result = lint_skill(parsed(), context(rule("SK-TST-001")))
    assert result.summary.gate == "pass"
    assert result.summary.nonblocking_pass_ratio == 1.0


def test_the_outcomes_hold_the_same_finished_findings_as_the_result() -> None:
    blocker = rule("SK-TST-001", "warn", "core", findings=[finding("SK-TST-001", line=7)])
    result = lint_skill(parsed(), context(blocker, tier="core"), display="s")
    (inside,) = check_of(result, "SK-TST-001").findings
    assert inside is result.findings[0]
    assert (inside.file, inside.blocking) == ("s/SKILL.md", True)


def test_a_comment_on_the_line_suppresses_a_warn_finding_which_then_passes_and_does_not_block() -> (
    None
):
    noisy = rule("SK-TST-002", "warn", "core", findings=[finding("SK-TST-002", line=8)])
    result = lint_skill(parsed(SUPPRESSED_SKILL), context(noisy, tier="core"))
    (found,) = result.findings
    assert (found.suppressed, found.blocking) == (True, False)
    assert check_of(result, "SK-TST-002").status == "pass"
    assert (result.summary.suppressed, result.summary.warnings, result.summary.gate) == (
        1,
        0,
        "pass",
    )
    assert result.ignored_comments == 0


def test_a_comment_for_another_line_suppresses_nothing() -> None:
    noisy = rule("SK-TST-002", "warn", "core", findings=[finding("SK-TST-002", line=9)])
    result = lint_skill(parsed(SUPPRESSED_SKILL), context(noisy, tier="core"))
    assert result.findings[0].suppressed is False
    assert result.summary.gate == "fail"


def test_at_always_on_a_comment_suppresses_nothing_and_is_counted() -> None:
    noisy = rule("SK-TST-002", "warn", "core", findings=[finding("SK-TST-002", line=8)])
    result = lint_skill(parsed(SUPPRESSED_SKILL), context(noisy, tier="always-on"))
    (found,) = result.findings
    assert (found.suppressed, found.blocking) == (False, True)
    assert result.ignored_comments == 1
    assert result.summary.gate == "fail"


def test_a_finding_in_the_file_the_parser_read_is_body_scoped_even_when_it_is_not_skill_md() -> (
    None
):
    # Line 9 has no comment. A finding in `skill.md` is body-scoped when that is the file the
    # parser read (needs a same-line comment), and file-scoped, as another file, when it is not.
    noisy = rule("SK-TST-002", findings=[finding("SK-TST-002", file="skill.md", line=9)])
    renamed = dataclasses.replace(parsed(SUPPRESSED_SKILL), skill_md_name="skill.md")
    assert lint_skill(renamed, context(noisy)).findings[0].suppressed is False
    assert lint_skill(parsed(SUPPRESSED_SKILL), context(noisy)).findings[0].suppressed is True


# --- limits -----------------------------------------------------------------------------------


def test_a_line_over_the_regex_limit_is_counted_not_reported_as_a_finding() -> None:
    long = "# Demo\n\n" + "x" * 10_001 + "\n"
    result = lint_skill(parsed(GOOD_SKILL + long), context(rule("SK-TST-001")))
    assert result.long_lines == 1
    assert lint_skill(parsed(), context(rule("SK-TST-001"))).long_lines == 0


def test_more_findings_than_the_cap_are_cut_and_the_coverage_is_partial() -> None:
    flood = [
        finding("SK-TST-001", line=1 + index % 50) for index in range(MAX_FINDINGS_PER_SKILL + 1)
    ]
    ctx = context(rule("SK-TST-001", findings=flood), rule("SK-TST-002"))
    result = lint_skill(parsed(), ctx)
    assert len(result.findings) == MAX_FINDINGS_PER_SKILL
    assert statuses(result) == {"SK-TST-001": "fail", "SK-TST-002": "skipped"}
    assert result.partial is True
    assert any("10,000" in note for note in result.notes)


def test_exactly_the_cap_is_complete() -> None:
    exact = [finding("SK-TST-001") for _ in range(MAX_FINDINGS_PER_SKILL)]
    result = lint_skill(parsed(), context(rule("SK-TST-001", findings=exact), rule("SK-TST-002")))
    assert len(result.findings) == MAX_FINDINGS_PER_SKILL
    assert statuses(result) == {"SK-TST-001": "fail", "SK-TST-002": "pass"}
    assert (result.partial, result.notes) == (False, ())


def test_the_note_of_a_cut_skill_names_its_path_and_the_cap() -> None:
    flood = [finding("SK-TST-001") for _ in range(MAX_FINDINGS_PER_SKILL + 1)]
    ctx = context(rule("SK-TST-001", findings=flood))
    result = lint_skill(parsed(), ctx, display="skills/demo")
    assert result.notes == (
        f"skills/demo: more than {MAX_FINDINGS_PER_SKILL:,} findings; the rest are not listed",
    )


def test_the_cap_counts_the_findings_of_all_the_rules_of_the_skill() -> None:
    first_share = MAX_FINDINGS_PER_SKILL * 6 // 10
    second_share = MAX_FINDINGS_PER_SKILL - first_share
    ctx = context(
        rule("SK-TST-001", findings=[finding("SK-TST-001")] * first_share),
        rule("SK-TST-002", findings=[finding("SK-TST-002")] * second_share),
        rule("SK-TST-003", findings=[finding("SK-TST-003")]),
    )
    result = lint_skill(parsed(), ctx)
    assert statuses(result) == {"SK-TST-001": "fail", "SK-TST-002": "fail", "SK-TST-003": "skipped"}
    assert len(result.findings) == MAX_FINDINGS_PER_SKILL
    assert result.partial is True


def test_a_rule_whose_findings_all_fall_past_the_cap_is_skipped() -> None:
    exact = [finding("SK-TST-001") for _ in range(MAX_FINDINGS_PER_SKILL)]
    ctx = context(
        rule("SK-TST-001", findings=exact), rule("SK-TST-002", findings=[finding("SK-TST-002")])
    )
    result = lint_skill(parsed(), ctx)
    assert statuses(result) == {"SK-TST-001": "fail", "SK-TST-002": "skipped"}
    assert result.partial is True
    assert len(result.findings) == MAX_FINDINGS_PER_SKILL


@pytest.mark.parametrize(
    "spent_ms, second",
    [(LINT_TIME_BUDGET_S * 1000 - 1, "pass"), (LINT_TIME_BUDGET_S * 1000, "skipped")],
)
def test_the_run_deadline_is_checked_between_rules(spent_ms: int, second: str) -> None:
    clock = StepClock()

    def slow(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        clock.advance(spent_ms)
        return ()

    ctx = context(rule("SK-TST-001", check=slow), rule("SK-TST-002"), clock=clock)
    result = lint_skill(parsed(), ctx)
    assert statuses(result) == {"SK-TST-001": "pass", "SK-TST-002": second}
    assert result.partial is (second == "skipped")
    assert any("time budget" in note for note in result.notes) is (second == "skipped")


def test_the_note_of_a_skill_that_ran_out_of_time_names_its_path_and_the_budget() -> None:
    clock = StepClock()

    def slow(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        clock.advance(LINT_TIME_BUDGET_S * 1000)
        return ()

    ctx = context(rule("SK-TST-001", check=slow), rule("SK-TST-002"), clock=clock)
    result = lint_skill(parsed(), ctx, display="skills/demo")
    assert result.notes == (
        f"skills/demo: the time budget of {LINT_TIME_BUDGET_S} s ended; rules were skipped",
    )


def test_a_skill_given_the_plan_of_a_run_is_held_to_the_deadline_of_that_run() -> None:
    clock = StepClock()
    ctx = context(rule("SK-TST-001"), rule("SK-TST-002"), clock=clock)
    plan = make_plan(ctx)
    clock.advance(LINT_TIME_BUDGET_S * 1000)
    result = lint_skill(parsed(), ctx, plan=plan)
    assert statuses(result) == {"SK-TST-001": "skipped", "SK-TST-002": "skipped"}
    assert result.partial is True


def test_the_clock_of_the_run_starts_with_the_run() -> None:
    clock = StepClock(CLOCK_START_MS)
    lint_skill(parsed(), context(rule("SK-TST-001"), clock=clock))
    assert clock.reads >= 1


# --- determinism ------------------------------------------------------------------------------


def test_two_runs_give_the_same_json() -> None:
    noisy = rule("SK-TST-001", findings=[finding("SK-TST-001", line=7), finding("SK-TST-001")])
    ctx = context(noisy, rule("SK-TST-002"))
    first = json.dumps(lint_skill(parsed(), ctx, display="s").to_dict())
    second = json.dumps(lint_skill(parsed(), ctx, display="s").to_dict())
    assert first == second


def test_the_order_the_rules_are_given_in_does_not_change_the_json() -> None:
    one = rule("SK-TST-001", findings=[finding("SK-TST-001", line=7)])
    two = rule("SK-TST-002", findings=[finding("SK-TST-002", line=7)])
    forward = json.dumps(lint_skill(parsed(), context(one, two)).to_dict())
    backward = json.dumps(lint_skill(parsed(), context(two, one)).to_dict())
    assert forward == backward


def test_a_generator_check_is_read_once_and_a_tuple_check_too() -> None:
    def generated(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        yield finding("SK-TST-001", line=2)
        yield finding("SK-TST-001", line=1)

    result = lint_skill(parsed(), context(rule("SK-TST-001", check=generated)))
    assert [item.line for item in result.findings] == [1, 2]
    again = lint_skill(parsed(), context(rule("SK-TST-001", check=emits([finding("SK-TST-001")]))))
    assert len(again.findings) == 1
