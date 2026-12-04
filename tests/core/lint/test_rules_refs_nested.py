"""SK-REF-002: one level of references (S01 5.4).

A Markdown file that the body names must not link another Markdown file of the skill, itself
excluded: a model that reads the first often reads the second only in part. A link is taken from the
folder of the file that holds it and a path from the skill folder. The rule reads other files of the
folder through the shared read budget and gives no verdict when the listing was cut or the budget
refused a file. A finding sits in the file that links, so a comment anywhere in the body suppresses
it.
"""

import os
from pathlib import Path

import pytest

from tests.core.lint.folders import (
    FM,
    Files,
    ctx_of,
    facts_without_folder,
    folder_facts,
    lint_body,
    skill_folder,
)
from tests.core.lint.helpers import (
    lint_folder,
    shape,
    skill_text,
)
from yakiire.core.lint.models import RuleSkipped, SkillResult
from yakiire.core.lint.rules.refs import ref_002
from yakiire.core.skillfmt.constants import Tier
from yakiire.core.skillfmt.tree import ReadBudget

NESTED_HINT = "link every reference from SKILL.md itself"


# --- SK-REF-002: one level of references -----------------------------------------------------


def _nested(tmp_path: Path, files: dict[str, str | bytes], body: str) -> SkillResult:
    return lint_body(tmp_path, body, "SK-REF-002", files=files)


def test_a_reference_that_links_another_reference_is_a_warning(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "references/a.md": "# A\n\nsee [b](references/b.md)\n",
        "references/b.md": "# B\n",
    }
    result = _nested(tmp_path, files, "read [a](references/a.md)\n")
    (item,) = result.findings
    assert shape(item) == (
        "SK-REF-002",
        "warn",
        "references/a.md links references/b.md, a second level of references",
        3,
        9,
        NESTED_HINT,
        {"reason": "nested_reference", "ref": "references/b.md"},
    )
    assert item.file == "skill/references/a.md"


def test_the_nested_link_is_taken_from_the_folder_of_the_reference(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "references/a.md": "see [b](b.md) and [c](sub/c.md) and [d](../docs/d.md)\n",
        "references/b.md": "# B\n",
        "references/sub/c.md": "# C\n",
        "docs/d.md": "# D\n",
    }
    result = _nested(tmp_path, files, "references/a.md\n")
    assert [item.data["ref"] for item in result.findings] == [
        "references/b.md",
        "references/sub/c.md",
        "docs/d.md",
    ]


def test_a_nested_path_is_taken_from_the_skill_folder(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "references/a.md": "see references/b.md\n",
        "references/b.md": "# B\n",
    }
    (item,) = _nested(tmp_path, files, "references/a.md\n").findings
    assert item.data["ref"] == "references/b.md"


def test_the_same_nested_file_twice_is_one_finding_at_the_first_place(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "references/a.md": "x\n[b](b.md) and [b](references/b.md) and b.md\nsee [b](./b.md)\n",
        "references/b.md": "# B\n",
    }
    (item,) = _nested(tmp_path, files, "references/a.md\n").findings
    assert (item.line, item.col) == (2, 5)


def test_a_reference_that_links_itself_or_an_anchor_is_fine(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "references/a.md": "[me](a.md) [me](./a.md#top) [me](../references/a.md) [up](#top)\n"
    }
    assert _nested(tmp_path, files, "references/a.md\n").findings == ()


def test_a_reference_that_links_a_file_that_is_not_markdown_or_not_there_is_fine(
    tmp_path: Path,
) -> None:
    files: dict[str, str | bytes] = {
        "references/a.md": "run scripts/x.py or [img](../assets/c.png) or [gone](gone.md)\n",
        "scripts/x.py": "print()",
        "assets/c.png": b"\x89PNG",
    }
    assert _nested(tmp_path, files, "references/a.md\n").findings == ()


def test_a_reference_that_links_a_url_or_a_path_outside_the_folder_is_fine(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "references/a.md": "[u](https://example.com/b.md) [o](../../other.md) [x](/abs/b.md)\n",
        "references/b.md": "# B\n",
    }
    assert _nested(tmp_path, files, "references/a.md\n").findings == ()


def test_a_markdown_file_that_the_body_does_not_name_is_not_read(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "references/orphan.md": "[b](b.md)\n",
        "references/b.md": "# B\n",
    }
    assert _nested(tmp_path, files, "no references here\n").findings == ()


def test_only_markdown_files_that_are_named_are_read(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "scripts/run.sh": "see references/b.md\n",
        "references/b.md": "# B\n",
        "notes.txt": "see references/b.md\n",
    }
    body = "run scripts/run.sh and notes.txt and references/b.md\n"
    assert _nested(tmp_path, files, body).findings == ()


def test_the_extension_of_a_markdown_file_is_matched_without_regard_to_case(
    tmp_path: Path,
) -> None:
    files: dict[str, str | bytes] = {
        "references/A.MD": "[b](B.Md)\n",
        "references/B.Md": "# B\n",
    }
    (item,) = _nested(tmp_path, files, "references/A.MD\n").findings
    assert (item.file, item.data["ref"]) == ("skill/references/A.MD", "references/B.Md")


def test_two_references_that_link_each_other_each_get_a_finding(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "references/a.md": "[b](b.md)\n",
        "references/b.md": "[a](a.md)\n",
    }
    result = _nested(tmp_path, files, "references/a.md and references/b.md\n")
    assert [item.file for item in result.findings] == [
        "skill/references/a.md",
        "skill/references/b.md",
    ]


def test_a_reference_that_is_not_text_or_is_a_link_is_not_read(tmp_path: Path) -> None:
    root = skill_folder(
        tmp_path,
        "references/bin.md and references/alias.md\n",
        {"references/bin.md": b"\xff\xfe[b](b.md)", "references/b.md": "# B\n"},
    )
    os.symlink("b.md", root / "references" / "alias.md")
    result = lint_folder(root, "SK-REF-002")
    assert result.findings == ()
    assert result.internal_errors == ()


def test_a_nested_link_in_a_reference_is_a_warning_that_blocks_from_core(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {
        "references/a.md": "[b](b.md)\n",
        "references/b.md": "# B\n",
    }
    expected: tuple[tuple[Tier, bool], ...] = (
        ("domain", False),
        ("core", True),
        ("always-on", True),
    )
    for tier, blocks in expected:
        result = lint_body(
            tmp_path / tier, "references/a.md\n", "SK-REF-002", files=files, tier=tier
        )
        assert [item.blocking for item in result.findings] == [blocks]


def test_a_nested_reference_is_suppressed_by_a_comment_anywhere_in_the_body(
    tmp_path: Path,
) -> None:
    files: dict[str, str | bytes] = {
        "references/a.md": "[b](b.md)\n",
        "references/b.md": "# B\n",
    }
    body = 'references/a.md\n\n<!-- yakiire:ignore SK-REF-002 reason="a short chain" -->\n'
    (item,) = _nested(tmp_path, files, body).findings
    assert item.suppressed is True


def _two_references(tmp_path: Path) -> Path:
    return skill_folder(
        tmp_path,
        "references/a.md\n",
        {"references/a.md": "[b](b.md)\n", "references/b.md": "# B\n"},
    )


def test_a_listing_that_was_cut_gives_no_verdict_on_the_nested_references(tmp_path: Path) -> None:
    facts = folder_facts(_two_references(tmp_path), cut=True)
    with pytest.raises(RuleSkipped):
        tuple(ref_002(facts, ctx_of("SK-REF-002")))


def test_a_budget_that_refuses_a_reference_gives_no_verdict_on_the_nested_references(
    tmp_path: Path,
) -> None:
    root = _two_references(tmp_path)
    facts = folder_facts(root, budget=ReadBudget(max_bytes=100, max_files=1))
    with pytest.raises(RuleSkipped):
        tuple(ref_002(facts, ctx_of("SK-REF-002")))


def test_a_budget_that_is_already_refused_gives_no_verdict_before_anything_is_read(
    tmp_path: Path,
) -> None:
    facts = folder_facts(_two_references(tmp_path))
    facts.budget.refuse()
    before = (facts.budget.files_left, facts.budget.bytes_left)
    with pytest.raises(RuleSkipped):
        tuple(ref_002(facts, ctx_of("SK-REF-002")))
    assert (facts.budget.files_left, facts.budget.bytes_left) == before


def test_a_skill_with_no_folder_gives_no_verdict_on_the_nested_references() -> None:
    facts = facts_without_folder(skill_text(FM, "references/a.md\n"))
    with pytest.raises(RuleSkipped):
        tuple(ref_002(facts, ctx_of("SK-REF-002")))


def test_the_skill_file_is_not_a_reference_even_when_the_body_links_it(tmp_path: Path) -> None:
    files: Files = {"references/b.md": "# B\n"}
    root = skill_folder(tmp_path, "[the top](SKILL.md) and [b](references/b.md)\n", files)
    assert lint_folder(root, "SK-REF-002").findings == ()
