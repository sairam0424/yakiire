"""`rules.bounded`: what a rule may do with a hostile skill (S01 7, D-S01-13).

`capped` stops a rule that finds without end: it takes at most one finding more than the cap of a
skill, which is enough for the runner to see that the cap was reached, and it stops asking the rule
for more (a lazy rule does no more work). `whole_folder` skips a rule that reads the folder when the
folder was not listed whole or the read budget has already refused a file. `read_optional` reads one
file below the skill folder for a rule, through the budget the stages spent from.
"""

from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.core.lint.helpers import GOOD_SKILL, facts_for, facts_of, finding, write_files
from yakiire.core.lint.models import Finding, RuleSkipped, SkillFacts
from yakiire.core.lint.rules.bounded import (
    capped,
    located_body,
    located_folder,
    read_optional,
    whole_folder,
)
from yakiire.core.skillfmt.constants import MAX_FINDINGS_PER_SKILL
from yakiire.core.skillfmt.parser import parse_skill, parse_text
from yakiire.core.skillfmt.tree import ReadBudget, SkillTree, build_tree

OPEN_TREE = SkillTree(files=(), dirs=(), symlinks=(), special=(), truncated=False)
CUT_TREE = SkillTree(files=(), dirs=(), symlinks=(), special=(), truncated=True)


def _findings(count: int) -> Iterator[Finding]:
    for number in range(count):
        yield finding("SK-TST-001", line=number + 1)


# --- capped ----------------------------------------------------------------------------------


def test_a_rule_below_the_cap_keeps_every_finding_in_order() -> None:
    kept = capped(_findings(3))
    assert [item.line for item in kept] == [1, 2, 3]
    assert isinstance(kept, tuple)


def test_nothing_found_is_an_empty_tuple() -> None:
    assert capped(iter(())) == ()


@pytest.mark.parametrize("count", [MAX_FINDINGS_PER_SKILL - 1, MAX_FINDINGS_PER_SKILL])
def test_a_rule_at_or_below_the_cap_is_not_cut(count: int) -> None:
    assert len(capped(_findings(count))) == count


def test_a_rule_over_the_cap_gives_one_finding_more_than_the_cap() -> None:
    kept = capped(_findings(MAX_FINDINGS_PER_SKILL + 5))
    assert len(kept) == MAX_FINDINGS_PER_SKILL + 1
    assert kept[-1].line == MAX_FINDINGS_PER_SKILL + 1


def test_a_rule_that_never_stops_is_not_asked_for_more_than_it_is_kept() -> None:
    asked = 0

    def endless() -> Iterator[Finding]:
        nonlocal asked
        while True:
            asked += 1
            yield finding("SK-TST-001")

    assert len(capped(endless())) == MAX_FINDINGS_PER_SKILL + 1
    assert asked == MAX_FINDINGS_PER_SKILL + 1


# --- whole_folder ----------------------------------------------------------------------------


def test_a_folder_listed_whole_with_an_unspent_budget_is_fine() -> None:
    whole_folder(facts_of(GOOD_SKILL, tree=OPEN_TREE))


def test_a_folder_that_was_cut_at_the_entry_cap_skips_the_rule() -> None:
    with pytest.raises(RuleSkipped):
        whole_folder(facts_of(GOOD_SKILL, tree=CUT_TREE))


def test_a_budget_that_refused_a_file_skips_the_rule() -> None:
    facts = facts_of(GOOD_SKILL, tree=OPEN_TREE)
    facts.budget.refuse()
    with pytest.raises(RuleSkipped):
        whole_folder(facts)


def test_a_budget_that_is_merely_used_up_does_not_skip_the_rule() -> None:
    facts = facts_of(GOOD_SKILL, tree=OPEN_TREE)
    for _ in range(facts.budget.files_left):
        facts.budget.charge(0)
    assert facts.budget.files_left == 0
    whole_folder(facts)


# --- read_optional ---------------------------------------------------------------------------


def _folder_facts(
    tmp_path: Path, files: dict[str, str | bytes], *, budget: ReadBudget | None = None
) -> SkillFacts:
    root = write_files(tmp_path / "demo", {"SKILL.md": GOOD_SKILL, **files})
    skill = parse_skill(root)
    tree = build_tree(root)
    facts = facts_for(skill, tree)
    if budget is None:
        return facts
    return SkillFacts(facts.parsed, facts.tree, facts.stages, facts.display, budget)


def test_a_file_of_the_folder_is_read_as_text(tmp_path: Path) -> None:
    facts = _folder_facts(tmp_path, {"scripts/run.py": "print('hi')\n"})
    assert read_optional(facts, "scripts/run.py") == "print('hi')\n"


def test_the_text_keeps_its_line_ends_as_the_file_has_them(tmp_path: Path) -> None:
    facts = _folder_facts(tmp_path, {"references/a.md": b"one\r\ntwo\n"})
    assert read_optional(facts, "references/a.md") == "one\r\ntwo\n"


@pytest.mark.parametrize("data", [b"\xff\xfe", b"a\x00b", b"\x80"], ids=["utf8", "nul", "byte"])
def test_a_file_that_is_not_text_is_none(tmp_path: Path, data: bytes) -> None:
    facts = _folder_facts(tmp_path, {"scripts/blob": data})
    assert read_optional(facts, "scripts/blob") is None


def test_a_skill_with_no_folder_has_nothing_to_read() -> None:
    assert read_optional(facts_of(GOOD_SKILL), "scripts/run.py") is None


def test_a_file_the_budget_cannot_afford_is_none_and_marks_the_budget(tmp_path: Path) -> None:
    budget = ReadBudget(max_bytes=4, max_files=5)
    facts = _folder_facts(tmp_path, {"references/a.md": "more than four bytes"}, budget=budget)
    assert budget.exhausted is False
    assert read_optional(facts, "references/a.md") is None
    assert budget.exhausted is True


def test_a_read_is_charged_to_the_budget(tmp_path: Path) -> None:
    budget = ReadBudget(max_bytes=100, max_files=5)
    facts = _folder_facts(tmp_path, {"references/a.md": "12345"}, budget=budget)
    assert read_optional(facts, "references/a.md") == "12345"
    assert (budget.bytes_left, budget.files_left) == (95, 4)
    assert budget.exhausted is False


def test_a_second_file_over_the_file_limit_is_none(tmp_path: Path) -> None:
    budget = ReadBudget(max_bytes=100, max_files=1)
    facts = _folder_facts(tmp_path, {"a.md": "1", "b.md": "2"}, budget=budget)
    assert read_optional(facts, "a.md") == "1"
    assert read_optional(facts, "b.md") is None
    assert budget.exhausted is True


def test_a_link_is_not_read(tmp_path: Path) -> None:
    facts = _folder_facts(tmp_path, {"references/a.md": "x"})
    root = facts.parsed.root
    assert root is not None
    (root / "references" / "link.md").symlink_to("a.md")
    assert read_optional(facts, "references/link.md") is None


# --- located_body and located_folder ---------------------------------------------------------


def test_the_body_of_a_skill_and_its_first_line_are_given_together() -> None:
    skill = parse_text(GOOD_SKILL, dir_name="demo")
    assert located_body(skill) == ("\n# Demo\n\n1. Run the demo.\n", 5)


def test_a_skill_whose_frontmatter_is_never_closed_has_no_body_to_locate() -> None:
    with pytest.raises(RuleSkipped):
        located_body(parse_text("---\nname: demo\n", dir_name="demo"))


def test_an_empty_body_is_still_a_located_body() -> None:
    assert located_body(parse_text("---\nname: demo\n---\n", dir_name="demo")) == ("", 4)


def test_the_folder_comes_with_the_body_and_its_first_line(tmp_path: Path) -> None:
    root = write_files(tmp_path / "demo", {"SKILL.md": GOOD_SKILL})
    assert located_folder(parse_skill(root)) == (root, "\n# Demo\n\n1. Run the demo.\n", 5)


def test_a_skill_with_no_folder_has_nothing_to_look_in() -> None:
    with pytest.raises(RuleSkipped):
        located_folder(parse_text(GOOD_SKILL, dir_name="demo"))


def test_a_skill_with_a_folder_but_no_body_has_nothing_to_read(tmp_path: Path) -> None:
    root = write_files(tmp_path / "demo", {"SKILL.md": "---\nname: demo\n"})
    with pytest.raises(RuleSkipped):
        located_folder(parse_skill(root))
