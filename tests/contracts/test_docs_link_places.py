"""The three places where `lint` follows a link, and what a link that leaves does in each.

SECURITY.md says that `lint` follows a link in a child of a `skills` folder, in a `skills` folder
and in a `SKILL.md`, and only while the real path stays inside the repository (for the skill file,
inside the skill folder). What a link that leaves does is not the same in the three places, and a
sentence that says one thing for all three is false for one of them:

- a child of `skills`, or a `skills` folder, that is a link out of the repository is not entered,
  a note says so and the coverage is partial (exit status 3);
- a `SKILL.md` that is a link out of its folder is not opened, and the coverage stays complete: it
  is an error (`SK-LAY-001`) and a warning (`SK-LAY-003`), so the gate fails (exit status 1).

Each fact is run on a folder built here, and the sentences that state them are looked for in the
place where a reader meets them.
"""

import os
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import Sandbox, lint_skill_paths, skill_text
from tests.contracts.test_docs_scoped import (
    HOSTILE,
    LINT,
    README,
    SECURITY,
    Scoped,
    check,
    in_section,
)
from tests.contracts.test_docs_support import read_doc, squash

GATE_FAILED: Final = 1
PARTIAL_COVERAGE: Final = 3
CLEAN: Final = 0
ESCAPES_NOTE: Final = "SK-LAY-003 escapes_root"
FILE_LINK_ERROR: Final = "error SK-LAY-001 SKILL.md is a link that leads outside the skill folder"
FILE_LINK_WARNING: Final = "warn SK-LAY-003 the link SKILL.md leads outside the skill folder"


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox.create(tmp_path, monkeypatch)


def _repo(box: Sandbox, name: str) -> Path:
    """A repository `name` (a `.git` folder marks its root) with one skill that has no blocker."""
    box.write({f"{name}/skills/good/SKILL.md": skill_text("good")})
    (box.work / name / ".git").mkdir()
    return box.work / name


def _link(link: Path, target: Path) -> None:
    """`link` as a relative link to `target`, which has to be there."""
    assert target.exists()
    link.symlink_to(os.path.relpath(target, link.parent))


# --- what a link that leaves the repository does in the two folder places ----------------------


def test_a_child_of_skills_that_is_a_link_out_of_the_repository_is_not_entered(
    box: Sandbox,
) -> None:
    repo = _repo(box, "child")
    box.write({"outside/leave/SKILL.md": skill_text("leave")})
    _link(repo / "skills" / "leave", box.work / "outside" / "leave")
    ran = box.run("lint", "check", "child", "--json")
    assert ran.exit_code == PARTIAL_COVERAGE
    assert ran.document["coverage"] == "partial"
    assert f"note: {ESCAPES_NOTE}: child/skills/leave leads outside the repository" in ran.stderr
    assert lint_skill_paths(ran) == ("child/skills/good",)


def test_a_skills_folder_that_is_a_link_out_of_the_repository_is_not_entered(
    box: Sandbox,
) -> None:
    repo = _repo(box, "folder")
    box.write({"outside/skills/far/SKILL.md": skill_text("far")})
    (repo / "plug" / ".claude").mkdir(parents=True)
    _link(repo / "plug" / ".claude" / "skills", box.work / "outside" / "skills")
    ran = box.run("lint", "check", "folder", "--json")
    assert ran.exit_code == PARTIAL_COVERAGE
    assert ran.document["coverage"] == "partial"
    assert f"note: {ESCAPES_NOTE}: folder/plug/.claude/skills leads outside" in ran.stderr
    assert lint_skill_paths(ran) == ("folder/skills/good",)


# --- what it does to a skill file that is a link ------------------------------------------------


def _repo_with_a_linked_skill_file(box: Sandbox, name: str, target: Path) -> None:
    repo = _repo(box, name)
    (repo / "skills" / "linked").mkdir()
    _link(repo / "skills" / "linked" / "SKILL.md", target)


def test_a_skill_file_that_is_a_link_out_of_its_folder_is_an_error_not_a_partial_coverage(
    box: Sandbox,
) -> None:
    box.write({"real-linked.md": skill_text("linked")})
    _repo_with_a_linked_skill_file(box, "file", box.work / "real-linked.md")
    text = box.run("lint", "check", "file")
    assert text.exit_code == GATE_FAILED
    assert FILE_LINK_ERROR in text.stdout and FILE_LINK_WARNING in text.stdout
    assert "gate FAIL" in text.stdout.splitlines()[-1]
    assert "escapes_root" not in text.stderr
    assert box.run("lint", "check", "file", "--json").document["coverage"] == "complete"


def test_a_skill_file_that_leaves_its_folder_for_the_repository_is_the_same_error(
    box: Sandbox,
) -> None:
    box.write({"inside/shared.md": skill_text("linked")})
    _repo_with_a_linked_skill_file(box, "inside", box.work / "inside" / "shared.md")
    ran = box.run("lint", "check", "inside")
    assert ran.exit_code == GATE_FAILED and FILE_LINK_ERROR in ran.stdout
    assert box.run("lint", "check", "inside", "--json").document["coverage"] == "complete"


def test_a_skill_file_that_is_a_link_to_a_file_in_its_folder_is_followed(box: Sandbox) -> None:
    repo = _repo(box, "same")
    box.write({"same/skills/linked/real.md": skill_text("linked")})
    _link(repo / "skills" / "linked" / "SKILL.md", repo / "skills" / "linked" / "real.md")
    ran = box.run("lint", "check", "same")
    assert ran.exit_code == CLEAN
    assert "SK-LAY-001" not in ran.stdout and "SK-LAY-003" not in ran.stdout


# --- the sentences ------------------------------------------------------------------------------

WRONG_FOR_ALL_THREE: Final = (
    "A link that leaves it is not entered, is reported (`SK-LAY-003`, `escapes_root`) and "
    "makes the coverage partial."
)
CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        SECURITY,
        HOSTILE,
        "A child of a `skills` folder, or a `skills` folder, that is a link leading out of the "
        "repository is not entered, is reported (`SK-LAY-003`, `escapes_root`) and makes the "
        "coverage partial (exit status 3, or 1 when a gate failed as well).",
        "a link to a skill folder that leaves the repository is a partial coverage",
    ),
    in_section(
        SECURITY,
        HOSTILE,
        "A `SKILL.md` that is a link leaving the skill folder is not opened and does not make "
        "the coverage partial: it is an error (`SK-LAY-001`) and a warning (`SK-LAY-003`), so the "
        "gate fails (exit status 1).",
        "a skill file that is a link out of its folder is an error",
    ),
    in_section(
        README,
        LINT,
        "a link to a skill or to a `skills` folder that leaves the repository was not followed "
        "(`SK-LAY-003`)",
        "the cause of exit status 3 that a link is",
    ),
    in_section(
        README,
        "Limits you should know",
        "a `lint` link to a skill that leaves the repository",
        "the limits that make a result partial",
    ),
)


@pytest.mark.parametrize("claim", CLAIMS, ids=lambda claim: f"{claim.document}: {claim.why}")
def test_each_sentence_about_a_link_that_leaves_is_in_its_place(claim: Scoped) -> None:
    assert check((claim,)) == []


def test_no_sentence_says_that_a_link_that_leaves_is_a_partial_coverage_in_all_three_places() -> (
    None
):
    assert WRONG_FOR_ALL_THREE not in squash(read_doc(SECURITY))
