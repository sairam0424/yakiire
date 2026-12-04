"""SK-LAY-001, SK-LAY-002 and SK-LAY-003: the layout of a skill folder (S01 5.4, plan S5).

LAY-001 and LAY-002 turn the diagnostics of the parser into findings, word for word: the parser
found the file by the names the folder lists (never by asking whether `SKILL.md` exists, which a
case-insensitive disk answers for `skill.md`), and read it through `core.safeio`. LAY-003 reads the
folder listing: a link that leads outside the folder is a warning (it blocks from tier core), a
link to nothing or a link loop is an error. A listing that was cut at the entry cap is not a
listing the rule can judge, so the rule is skipped.
"""

import os
from pathlib import Path

import pytest

from tests.core.lint.helpers import (
    GOOD_SKILL,
    check_of,
    context,
    copy_skill,
    facts_of,
    lint_folder,
    ran_statuses,
    shape,
    verdicts,
    write_file,
    write_files,
)
from tests.support.trees import write_tree
from yakiire.core.lint.engine import lint_skill
from yakiire.core.lint.models import LintContext, RuleSkipped
from yakiire.core.lint.rules.layout import RULES, lay_001, lay_002, lay_003
from yakiire.core.skillfmt.constants import MAX_FRONTMATTER_BYTES, MAX_SKILL_MD_BYTES
from yakiire.core.skillfmt.parser import parse_skill
from yakiire.core.skillfmt.tree import SkillTree, TreeLink, build_tree
from yakiire.core.terminal import printable

NEEDS_FIFO = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="this system has no named pipes")


def _skill(tmp_path: Path, name: str = "SKILL.md", text: str = GOOD_SKILL) -> Path:
    return write_files(tmp_path / "demo", {name: text})


# --- the rules as registered ------------------------------------------------------------------


def test_the_layout_rules_are_the_three_of_the_catalog_and_need_nothing() -> None:
    assert [(item.spec.id, item.needs) for item in RULES] == [
        ("SK-LAY-001", "none"),
        ("SK-LAY-002", "none"),
        ("SK-LAY-003", "none"),
    ]
    assert [item.check for item in RULES] == [lay_001, lay_002, lay_003]


# --- SK-LAY-001 -------------------------------------------------------------------------------


def test_a_skill_with_a_file_named_skill_md_passes_every_layout_rule(tmp_path: Path) -> None:
    result = lint_folder(copy_skill(tmp_path), "SK-LAY")
    assert result.findings == ()
    assert ran_statuses(result) == {
        "SK-LAY-001": "pass",
        "SK-LAY-002": "pass",
        "SK-LAY-003": "pass",
    }


def test_a_folder_without_a_skill_file_fails_with_missing(tmp_path: Path) -> None:
    root = tmp_path / "demo"
    root.mkdir()
    result = lint_folder(root, "SK-LAY")
    (item,) = result.findings
    assert shape(item) == (
        "SK-LAY-001",
        "error",
        "the skill folder has no SKILL.md",
        1,
        1,
        "add a file named SKILL.md, in capitals",
        {"reason": "missing"},
    )
    assert item.file == "skill/SKILL.md"
    assert item.blocking is True


def test_a_file_named_skill_md_in_lower_case_fails_with_a_rename_hint(tmp_path: Path) -> None:
    result = lint_folder(_skill(tmp_path, "skill.md"), "SK-LAY-001")
    (item,) = result.findings
    assert shape(item) == (
        "SK-LAY-001",
        "error",
        "the skill file must be named SKILL.md, in capitals",
        1,
        1,
        "rename skill.md to SKILL.md",
        {"reason": "lowercase_name", "name": "skill.md"},
    )
    assert item.file == "skill/skill.md"


def test_a_folder_named_skill_md_is_not_a_regular_file(tmp_path: Path) -> None:
    root = tmp_path / "demo"
    (root / "SKILL.md").mkdir(parents=True)
    result = lint_folder(root, "SK-LAY-001")
    (item,) = result.findings
    assert shape(item) == (
        "SK-LAY-001",
        "error",
        "SKILL.md is not a regular file",
        1,
        1,
        "make SKILL.md a plain file, or a link to one inside the skill folder",
        {"reason": "not_regular_file"},
    )


@NEEDS_FIFO
def test_a_pipe_named_skill_md_is_reported_and_never_opened(tmp_path: Path) -> None:
    root = tmp_path / "demo"
    root.mkdir()
    os.mkfifo(root / "SKILL.md")
    assert verdicts(lint_folder(root, "SK-LAY-001")) == [
        ("SK-LAY-001", "error", "not_regular_file")
    ]


def test_a_skill_file_that_is_a_link_to_a_file_outside_the_folder_escapes_the_root(
    tmp_path: Path,
) -> None:
    outside = write_files(tmp_path / "elsewhere", {"real.md": GOOD_SKILL}) / "real.md"
    root = tmp_path / "demo"
    root.mkdir()
    os.symlink(outside, root / "SKILL.md")
    result = lint_folder(root, "SK-LAY-001")
    (item,) = result.findings
    assert shape(item) == (
        "SK-LAY-001",
        "error",
        "SKILL.md is a link that leads outside the skill folder",
        1,
        1,
        "copy the file into the skill folder instead of linking to it",
        {"reason": "escapes_root"},
    )


def test_a_skill_file_that_is_a_link_to_a_file_inside_the_folder_passes(tmp_path: Path) -> None:
    root = write_files(tmp_path / "demo", {"docs/real.md": GOOD_SKILL})
    os.symlink("docs/real.md", root / "SKILL.md")
    assert lint_folder(root, "SK-LAY-001").findings == ()


def test_the_layout_findings_of_a_file_that_was_not_read_are_the_only_ones_the_rule_gives(
    tmp_path: Path,
) -> None:
    root = write_tree(tmp_path / "demo", {"SKILL.md": b"---\nname: a\n---\n\xff\n"})
    result = lint_folder(root, "SK-LAY-001", "SK-LAY-002")
    assert verdicts(result) == [("SK-LAY-002", "error", "not_utf8")]
    assert check_of(result, "SK-LAY-001").status == "pass"


# --- SK-LAY-002 -------------------------------------------------------------------------------


def test_a_skill_file_over_the_size_cap_fails_with_the_limit(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "demo", {"SKILL.md": b"x" * (MAX_SKILL_MD_BYTES + 1)})
    result = lint_folder(root, "SK-LAY-002")
    (item,) = result.findings
    assert shape(item) == (
        "SK-LAY-002",
        "error",
        "SKILL.md is larger than 1,048,576 bytes",
        1,
        1,
        None,
        {"reason": "file_too_large", "limit": MAX_SKILL_MD_BYTES},
    )
    assert item.blocking is True


def test_a_skill_file_of_exactly_the_cap_is_not_too_large(tmp_path: Path) -> None:
    head = "---\nname: demo\ndescription: d\n---\n"
    text = head + "x" * (MAX_SKILL_MD_BYTES - len(head))
    root = write_tree(tmp_path / "demo", {"SKILL.md": text.encode()})
    assert (root / "SKILL.md").stat().st_size == MAX_SKILL_MD_BYTES
    assert lint_folder(root, "SK-LAY-002").findings == ()


def test_a_skill_file_that_is_not_utf8_fails(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "demo", {"SKILL.md": b"---\nname: caf\xe9\n---\n"})
    (item,) = lint_folder(root, "SK-LAY-002").findings
    assert shape(item) == (
        "SK-LAY-002",
        "error",
        "SKILL.md is not valid UTF-8",
        1,
        1,
        None,
        {"reason": "not_utf8"},
    )


def test_a_skill_file_with_a_nul_byte_fails(tmp_path: Path) -> None:
    root = write_tree(tmp_path / "demo", {"SKILL.md": b"---\nname: a\x00b\n---\n"})
    (item,) = lint_folder(root, "SK-LAY-002").findings
    assert shape(item) == (
        "SK-LAY-002",
        "error",
        "SKILL.md contains a NUL byte",
        1,
        1,
        None,
        {"reason": "nul_byte"},
    )


def test_a_frontmatter_block_over_its_cap_fails_even_with_a_closing_line(tmp_path: Path) -> None:
    block = "name: demo\ndescription: " + "a" * MAX_FRONTMATTER_BYTES + "\n"
    root = write_tree(tmp_path / "demo", {"SKILL.md": f"---\n{block}---\nbody\n".encode()})
    (item,) = lint_folder(root, "SK-LAY-002").findings
    assert shape(item) == (
        "SK-LAY-002",
        "error",
        "the frontmatter is larger than 65,536 bytes",
        1,
        1,
        None,
        {"reason": "frontmatter_too_large", "limit": MAX_FRONTMATTER_BYTES},
    )


def test_a_skill_from_text_has_no_layout_problem() -> None:
    facts = facts_of(GOOD_SKILL)
    assert list(lay_001(facts, _ctx())) == []
    assert list(lay_002(facts, _ctx())) == []


# --- SK-LAY-003 -------------------------------------------------------------------------------


def test_a_link_to_a_file_inside_the_folder_passes(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    os.symlink("endpoints.md", root / "references" / "alias.md")
    assert lint_folder(root, "SK-LAY-003").findings == ()


def test_a_link_that_leads_outside_the_folder_is_a_warning_that_blocks_from_core(
    tmp_path: Path,
) -> None:
    root = copy_skill(tmp_path)
    os.symlink("../../outside.txt", root / "notes.txt")
    domain = lint_folder(root, "SK-LAY-003", tier="domain")
    core = lint_folder(root, "SK-LAY-003", tier="core")
    (item,) = core.findings
    assert shape(item) == (
        "SK-LAY-003",
        "warn",
        "the link notes.txt leads outside the skill folder",
        1,
        1,
        "copy the file into the skill folder instead of linking to it",
        {"reason": "escapes_root", "target": "../../outside.txt"},
    )
    assert item.file == "skill/notes.txt"
    assert [item.blocking for item in domain.findings] == [False]
    assert [item.blocking for item in core.findings] == [True]


def test_a_link_to_nothing_is_an_error_at_every_tier(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    os.symlink("missing.txt", root / "gone.txt")
    result = lint_folder(root, "SK-LAY-003", tier="domain")
    (item,) = result.findings
    assert shape(item) == (
        "SK-LAY-003",
        "error",
        "the link gone.txt points to nothing",
        1,
        1,
        "remove the link, or restore the file it points to",
        {"reason": "dangling", "target": "missing.txt"},
    )
    assert item.blocking is True


def test_two_links_that_point_at_each_other_are_a_loop(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    os.symlink("b.txt", root / "a.txt")
    os.symlink("a.txt", root / "b.txt")
    result = lint_folder(root, "SK-LAY-003")
    assert [
        (item.severity, item.message, item.hint, dict(item.data)) for item in result.findings
    ] == [
        (
            "error",
            "the link a.txt is part of a loop of links",
            "remove the link",
            {"reason": "loop", "target": "b.txt"},
        ),
        (
            "error",
            "the link b.txt is part of a loop of links",
            "remove the link",
            {"reason": "loop", "target": "a.txt"},
        ),
    ]


def test_every_bad_link_is_a_finding_of_its_own_in_path_order(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    os.symlink("missing", root / "z-gone")
    os.symlink("../x", root / "a-out")
    os.symlink("missing", root / "m-gone")
    result = lint_folder(root, "SK-LAY-003")
    assert [(item.file, dict(item.data)["reason"]) for item in result.findings] == [
        ("skill/a-out", "escapes_root"),
        ("skill/m-gone", "dangling"),
        ("skill/z-gone", "dangling"),
    ]


def test_a_link_is_named_in_the_message_as_the_folder_lists_it_and_cut_when_long(
    tmp_path: Path,
) -> None:
    root = copy_skill(tmp_path)
    long_name = "n" * 200
    os.symlink("missing", root / long_name)
    (item,) = lint_folder(root, "SK-LAY-003").findings
    assert item.message == f"the link {'n' * 80}... points to nothing"
    assert item.file == f"skill/{long_name}"


def test_a_name_with_a_control_character_stays_raw_in_the_finding_and_is_made_printable_later(
    tmp_path: Path,
) -> None:
    root = copy_skill(tmp_path)
    os.symlink("missing", root / "evil\x1b[31m")
    (item,) = lint_folder(root, "SK-LAY-003").findings
    assert "\x1b" in item.message
    assert "\x1b" not in printable(item.message)


def test_a_listing_cut_at_the_entry_cap_cannot_be_judged_and_the_rule_is_skipped() -> None:
    facts = facts_of(
        GOOD_SKILL,
        tree=SkillTree(
            files=(),
            dirs=(),
            symlinks=(TreeLink("gone", "missing", "dangling"),),
            special=(),
            truncated=True,
        ),
    )
    with pytest.raises(RuleSkipped):
        list(lay_003(facts, _ctx()))


def test_a_listing_with_no_links_gives_no_finding_whatever_else_it_holds() -> None:
    facts = facts_of(GOOD_SKILL)
    assert list(lay_003(facts, _ctx())) == []


def test_the_skipped_rule_shows_as_skipped_in_a_result_of_a_cut_listing(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    cut = build_tree(root, entry_cap=2)
    assert cut.truncated
    result = lint_skill(
        parse_skill(root), context(select=("SK-LAY-003",)), display="skill", tree=cut
    )
    assert check_of(result, "SK-LAY-003").status == "skipped"
    assert (result.internal_errors, result.findings) == ((), ())


def _ctx() -> LintContext:
    return context(select=("SK-LAY",))


@pytest.mark.parametrize("spelling", ["skill.md", "Skill.md", "SKILL.MD", "sKiLl.Md"])
def test_every_other_spelling_of_the_skill_file_is_named_in_the_finding(
    tmp_path: Path, spelling: str
) -> None:
    result = lint_folder(_skill(tmp_path, spelling), "SK-LAY-001")
    (item,) = result.findings
    assert dict(item.data) == {"reason": "lowercase_name", "name": spelling}
    assert item.hint == f"rename {spelling} to SKILL.md"
    assert item.file == f"skill/{spelling}"


def test_a_link_to_a_file_in_a_folder_of_the_skill_resolves_inside_it(tmp_path: Path) -> None:
    root = copy_skill(tmp_path)
    write_file(root, "docs/real.md", "# Real\n")
    os.symlink("real.md", root / "docs" / "alias.md")
    os.symlink("../docs/real.md", root / "references" / "alias.md")
    assert lint_folder(root, "SK-LAY-003").findings == ()
