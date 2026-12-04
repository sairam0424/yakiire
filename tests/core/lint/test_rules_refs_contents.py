"""SK-REF-003: a long reference opens with its contents (S01 5.4, oracle 19).

A Markdown file below `references/` of more than 100 lines opens, in its first 20 lines, with a
Contents heading or three list items; fenced lines do not count. The finding sits at line 1 of that
file and never blocks.
"""

import os
from pathlib import Path

import pytest

from tests.core.lint.folders import (
    Files,
    ctx_of,
    folder_facts,
    lines_of,
    lint_body,
    skill_folder,
)
from tests.core.lint.helpers import (
    check_of,
    lint_folder,
    shape,
    write_files,
)
from yakiire.core.lint.models import RuleSkipped, SkillResult
from yakiire.core.lint.rules.refs import ref_003
from yakiire.core.skillfmt.constants import REF_TOC_MIN_LINES

CONTENTS_HINT = "start the file with a Contents heading or a list of its sections"


# --- SK-REF-003: a long reference opens with its contents (oracle 19) -------------------------


def _reference(tmp_path: Path, text: str | bytes, rel: str = "references/big.md") -> SkillResult:
    return lint_body(tmp_path, "nothing to link\n", "SK-REF-003", files={rel: text})


def test_oracle_19_a_reference_of_101_lines_without_contents_is_a_warning(
    tmp_path: Path,
) -> None:
    result = _reference(tmp_path, lines_of(101))
    (item,) = result.findings
    assert shape(item) == (
        "SK-REF-003",
        "warn",
        "references/big.md has 101 lines and does not open with a contents list",
        1,
        1,
        CONTENTS_HINT,
        {"reason": "no_contents", "lines": 101, "limit": 100},
    )
    assert item.file == "skill/references/big.md"
    assert item.blocking is False


def test_oracle_19_a_reference_of_100_lines_passes(tmp_path: Path) -> None:
    result = _reference(tmp_path, lines_of(100))
    assert result.findings == ()
    assert check_of(result, "SK-REF-003").status == "pass"
    assert REF_TOC_MIN_LINES == 100


def test_the_lines_of_a_long_reference_are_counted_with_a_thousands_separator(
    tmp_path: Path,
) -> None:
    (item,) = _reference(tmp_path, lines_of(1234)).findings
    assert (
        item.message == "references/big.md has 1,234 lines and does not open with a contents list"
    )
    assert dict(item.data)["lines"] == 1234


def test_a_last_line_without_a_newline_is_a_line(tmp_path: Path) -> None:
    assert _reference(tmp_path, lines_of(100) + "last").findings != ()
    assert _reference(tmp_path / "b", lines_of(99) + "last").findings == ()


def test_the_lines_of_a_reference_with_crlf_are_the_same(tmp_path: Path) -> None:
    assert _reference(tmp_path, lines_of(101).replace("\n", "\r\n")).findings != ()
    assert _reference(tmp_path / "b", lines_of(100).replace("\n", "\r\n")).findings == ()


@pytest.mark.parametrize(
    "heading",
    [
        "# Contents",
        "## Table of contents",
        "### CONTENTS:",
        "#### contents ##",
        "###### Table Of Contents #",
    ],
)
def test_a_contents_heading_in_the_first_20_lines_passes(tmp_path: Path, heading: str) -> None:
    assert _reference(tmp_path, lines_of(120, f"intro\n{heading}\n")).findings == ()


@pytest.mark.parametrize(
    "line",
    [
        "Contents",
        "# Contents of the file",
        "#Contents",
        "# Discontents",
        "####### Contents",
        "    # Contents",
        "# Table of",
        "* Contents",
        "- [ ] Contents",
    ],
)
def test_a_line_that_is_not_a_contents_heading_does_not_pass_the_file(
    tmp_path: Path, line: str
) -> None:
    assert len(_reference(tmp_path, lines_of(120, f"{line}\n")).findings) == 1


@pytest.mark.parametrize(
    "items",
    [
        "- a\n- b\n- c\n",
        "* a\n* b\n* c\n",
        "+ a\n+ b\n+ c\n",
        "1. a\n2. b\n3. c\n",
        "1) a\n2) b\n3) c\n",
    ],
)
def test_three_list_items_in_the_first_20_lines_pass(tmp_path: Path, items: str) -> None:
    assert _reference(tmp_path, lines_of(120, items)).findings == ()


def test_three_list_items_need_not_be_next_to_each_other(tmp_path: Path) -> None:
    assert _reference(tmp_path, lines_of(120, "- a\ntext\n- b\n\n  - c\n")).findings == ()


def test_two_list_items_or_a_dash_with_no_text_do_not_pass_the_file(tmp_path: Path) -> None:
    assert len(_reference(tmp_path, lines_of(120, "- a\n- b\n")).findings) == 1
    assert len(_reference(tmp_path / "b", lines_of(120, "- a\n- b\n-\n- \n-x\n")).findings) == 1


def test_the_first_20_lines_are_the_window(tmp_path: Path) -> None:
    before = "x\n" * 17
    assert _reference(tmp_path, lines_of(120, before + "- a\n- b\n- c\n")).findings == ()
    assert (
        len(_reference(tmp_path / "b", lines_of(120, before + "x\n- a\n- b\n- c\n")).findings) == 1
    )
    assert _reference(tmp_path / "c", lines_of(120, "x\n" * 19 + "# Contents\n")).findings == ()
    assert len(_reference(tmp_path / "d", lines_of(120, "x\n" * 20 + "# Contents\n")).findings) == 1


def test_a_heading_and_items_inside_a_fenced_block_are_not_a_contents_list(tmp_path: Path) -> None:
    text = "```\n# Contents\n- a\n- b\n- c\n```\n"
    assert len(_reference(tmp_path, lines_of(120, text)).findings) == 1


@pytest.mark.parametrize(
    "rel",
    [
        "references/big.md",
        "references/deep/er/big.md",
        "references/BIG.MD",
        "references/big.Md",
    ],
)
def test_a_markdown_file_below_references_is_checked(tmp_path: Path, rel: str) -> None:
    (item,) = _reference(tmp_path, lines_of(120), rel).findings
    assert item.file == f"skill/{rel}"


@pytest.mark.parametrize(
    "rel",
    [
        "references/big.txt",
        "references/big",
        "docs/big.md",
        "big.md",
        "Reference/big.md",
        "references_old/big.md",
        "scripts/big.md",
    ],
)
def test_a_file_that_is_not_markdown_below_references_is_not_checked(
    tmp_path: Path, rel: str
) -> None:
    assert _reference(tmp_path, lines_of(500), rel).findings == ()


def test_a_reference_that_is_not_text_or_is_a_link_is_not_checked(tmp_path: Path) -> None:
    root = skill_folder(tmp_path, "x\n", {"references/bin.md": b"\xff\xfe" + b"\n" * 200})
    write_files(root, {"references/real.md": lines_of(200, "# Contents\n")})
    os.symlink("real.md", root / "references" / "alias.md")
    assert lint_folder(root, "SK-REF-003").findings == ()


def test_every_long_reference_gets_its_own_finding(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "references/b.md": lines_of(150),
        "references/a.md": lines_of(130),
        "references/c.md": lines_of(50),
    }
    result = lint_body(tmp_path, "x\n", "SK-REF-003", files=files)
    assert [(item.file, item.data["lines"]) for item in result.findings] == [
        ("skill/references/a.md", 130),
        ("skill/references/b.md", 150),
    ]


def test_a_reference_of_blank_lines_only_is_long_and_has_no_contents(tmp_path: Path) -> None:
    for number, blank in enumerate(("\n", " \n", "\t\n")):
        (item,) = _reference(tmp_path / str(number), blank * 101).findings
        assert dict(item.data)["lines"] == 101


def test_a_long_reference_is_checked_though_the_skill_file_is_broken(tmp_path: Path) -> None:
    root = write_files(
        tmp_path / "demo",
        {"SKILL.md": "not frontmatter\n", "references/big.md": lines_of(150)},
    )
    result = lint_folder(root, "SK-REF-003")
    assert [item.rule_id for item in result.findings] == ["SK-REF-003"]


def test_a_long_reference_without_contents_is_suppressed_by_a_comment_in_the_body(
    tmp_path: Path,
) -> None:
    body = '<!-- yakiire:ignore SK-REF-003 reason="a generated table" -->\n'
    result = lint_body(tmp_path, body, "SK-REF-003", files={"references/big.md": lines_of(150)})
    assert [item.suppressed for item in result.findings] == [True]
    assert check_of(result, "SK-REF-003").status == "pass"


def test_a_listing_that_was_cut_gives_no_verdict_on_the_contents(tmp_path: Path) -> None:
    root = skill_folder(tmp_path, "x\n", {"references/big.md": lines_of(150)})
    with pytest.raises(RuleSkipped):
        tuple(ref_003(folder_facts(root, cut=True), ctx_of("SK-REF-003")))


def test_a_budget_that_refuses_a_long_reference_gives_no_verdict_on_the_contents(
    tmp_path: Path,
) -> None:
    root = skill_folder(tmp_path, "x\n", {"references/big.md": lines_of(150)})
    facts = folder_facts(root)
    for _ in range(facts.budget.files_left):
        facts.budget.charge(0)
    with pytest.raises(RuleSkipped):
        tuple(ref_003(facts, ctx_of("SK-REF-003")))
    assert facts.budget.exhausted is True


def test_a_budget_that_is_already_refused_gives_no_verdict_before_a_read(tmp_path: Path) -> None:
    root = skill_folder(tmp_path, "x\n", {"references/big.md": lines_of(150)})
    facts = folder_facts(root)
    facts.budget.refuse()
    before = (facts.budget.files_left, facts.budget.bytes_left)
    with pytest.raises(RuleSkipped):
        tuple(ref_003(facts, ctx_of("SK-REF-003")))
    assert (facts.budget.files_left, facts.budget.bytes_left) == before


def test_list_items_next_to_a_fence_count_outside_it_and_not_inside_it(tmp_path: Path) -> None:
    text = lines_of(120, "- x\n```\n- a\n- b\n```\n- y\n- z\n")
    assert lint_body(tmp_path, "x\n", "SK-REF-003", files={"references/a.md": text}).findings == ()
    inside = lines_of(120, "- x\n```\n- a\n- b\n- c\n```\n- y\n")
    result = lint_body(tmp_path / "b", "x\n", "SK-REF-003", files={"references/a.md": inside})
    assert len(result.findings) == 1


def test_a_heading_right_after_a_fence_counts_and_one_inside_it_does_not(tmp_path: Path) -> None:
    after = lines_of(120, "```\nx\n```\n# Contents\n")
    assert lint_body(tmp_path, "x\n", "SK-REF-003", files={"references/a.md": after}).findings == ()
    inside = lines_of(120, "```\n# Contents\n```\n")
    result = lint_body(tmp_path / "b", "x\n", "SK-REF-003", files={"references/a.md": inside})
    assert len(result.findings) == 1


def test_a_contents_heading_and_list_items_are_read_in_a_file_with_crlf(tmp_path: Path) -> None:
    heading = lines_of(120, "# Contents\n").replace("\n", "\r\n")
    items = lines_of(120, "- a\n- b\n- c\n").replace("\n", "\r\n")
    for number, text in enumerate((heading, items)):
        files: Files = {"references/a.md": text}
        assert lint_body(tmp_path / str(number), "x\n", "SK-REF-003", files=files).findings == ()


def test_the_first_20_lines_of_a_file_with_crlf_are_20_lines_and_not_40(tmp_path: Path) -> None:
    near = ("x\n" * 14 + "# Contents\n" + "x\n" * 105).replace("\n", "\r\n")
    far = ("x\n" * 20 + "# Contents\n" + "x\n" * 99).replace("\n", "\r\n")
    assert lint_body(tmp_path, "x\n", "SK-REF-003", files={"references/a.md": near}).findings == ()
    result = lint_body(tmp_path / "b", "x\n", "SK-REF-003", files={"references/a.md": far})
    assert len(result.findings) == 1


def test_a_heading_on_the_last_line_of_the_window_inside_a_fence_that_goes_on_is_not_one(
    tmp_path: Path,
) -> None:
    text = "```\n" + "x\n" * 18 + "# Contents\n" + "x\n" * 4 + "```\n" + "x\n" * 100
    result = lint_body(tmp_path, "x\n", "SK-REF-003", files={"references/a.md": text})
    assert len(result.findings) == 1
    outside = "x\n" * 19 + "# Contents\n" + "x\n" * 100
    assert (
        lint_body(tmp_path / "b", "x\n", "SK-REF-003", files={"references/a.md": outside}).findings
        == ()
    )
