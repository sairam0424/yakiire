"""Which folders of a plugin are skills, and what a scan of the plugin does with them.

The rules (`yakiire.security.plugin`, `skill_folders`): a skill is a folder directly below the
`skills` folder of the plugin root (the name is matched in any letter case, as a case-insensitive
disk loads it) whose name does not start with a dot and which holds an entry named `SKILL.md` (any
letter case; a regular file, a link, a pipe or a device: it is the name that counts). Folders are
taken in the order of the bytes of their names, at most 500; one more is `skills_truncated`.

The first half asks the function about listings made by hand (nothing on disk), so each rule has
its own case and the boundary of 500 costs nothing; the second half scans real trees, which is
what lets the lint check and `scan plugin` agree about the same folder (the contract tests).
"""

import dataclasses
import os
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

from tests.security.fixtures import skill
from tests.security.plugin_fixtures import CLEAN_MANIFEST, MANIFEST, named_skill
from tests.security.scan_helpers import INJECTION
from tests.support.trees import FileSpec, write_tree
from yakiire.security.models import MAX_SKILLS_PER_DIR
from yakiire.security.plugin import SKILLS_FOLDER, SkillFolders, skill_folders
from yakiire.security.scanner import scan_plugin
from yakiire.security.tree import Listing, Member


def listing_of(
    *members: str, symlinks: tuple[str, ...] = (), special: tuple[str, ...] = ()
) -> Listing:
    """A listing of regular files `members` (and links, pipes) that exists only in memory."""
    files = tuple(Member(rel, f"/nowhere/{rel}", 1, 1, False) for rel in members)
    return Listing(files, symlinks, special, (), ())


def folders(*members: str, limit: int = MAX_SKILLS_PER_DIR) -> SkillFolders:
    return skill_folders(listing_of(*members), limit)


# --- the rules, on listings made by hand ----------------------------------------------------------


def test_the_cap_is_five_hundred_and_the_folder_is_skills() -> None:
    assert MAX_SKILLS_PER_DIR == 500
    assert SKILLS_FOLDER == "skills"


def test_a_folder_below_skills_that_holds_a_skill_file_is_a_skill() -> None:
    assert folders("skills/one/SKILL.md") == SkillFolders(("skills/one",), False)


def test_the_folders_come_in_the_order_of_the_bytes_of_their_names() -> None:
    found = folders(
        "skills/b/SKILL.md",
        "skills/A/SKILL.md",
        "skills/_c/SKILL.md",
        "skills/a/SKILL.md",
        "skills/é/SKILL.md",
    )
    assert found.paths == (
        "skills/A",
        "skills/_c",
        "skills/a",
        "skills/b",
        "skills/é",
    )


@pytest.mark.skipif(sys.platform == "win32", reason="a name is not made of bytes on Windows")
def test_the_order_is_that_of_the_bytes_of_the_names_not_of_their_characters() -> None:
    """A name with a byte that is not UTF-8 reads as a lone surrogate (U+DCF0 for the byte F0).
    As characters it comes before U+FF5E (the bytes EF BD 9E); as bytes it comes after."""
    odd = os.fsdecode(b"\xf0")
    assert odd == "\udcf0"
    found = folders(f"skills/{odd}/SKILL.md", "skills/\uff5e/SKILL.md")
    assert found.paths == ("skills/\uff5e", f"skills/{odd}")


def test_a_folder_with_other_files_but_no_skill_file_is_not_a_skill() -> None:
    assert folders("skills/x/README.md", "skills/x/scripts/run.sh") == SkillFolders((), False)


def test_a_folder_that_starts_with_a_dot_is_not_a_skill() -> None:
    found = folders("skills/.hidden/SKILL.md", "skills/..x/SKILL.md", "skills/ok/SKILL.md")
    assert found.paths == ("skills/ok",)


def test_a_dot_inside_the_name_is_fine() -> None:
    assert folders("skills/a.b/SKILL.md", "skills/c./SKILL.md").paths == (
        "skills/a.b",
        "skills/c.",
    )


@pytest.mark.parametrize("name", ["SKILL.md", "skill.md", "Skill.MD", "sKiLl.Md"])
def test_the_skill_file_is_matched_in_any_letter_case(name: str) -> None:
    assert folders(f"skills/x/{name}").paths == ("skills/x",)


@pytest.mark.parametrize(
    "name", ["SKILL.mdx", "SKILL.md.bak", "SKILL", "SKILLS.md", "my-SKILL.md", "SKILL.md "]
)
def test_a_file_with_another_name_is_not_a_skill_file(name: str) -> None:
    assert folders(f"skills/x/{name}") == SkillFolders((), False)


@pytest.mark.parametrize("top", ["skills", "Skills", "SKILLS", "sKiLlS"])
def test_the_skills_folder_is_matched_in_any_letter_case(top: str) -> None:
    assert folders(f"{top}/x/SKILL.md").paths == (f"{top}/x",)


@pytest.mark.parametrize("top", ["skill", "skills2", "my-skills", "Xskills", "skills."])
def test_a_folder_with_another_name_is_not_the_skills_folder(top: str) -> None:
    assert folders(f"{top}/x/SKILL.md") == SkillFolders((), False)


@pytest.mark.parametrize(
    "member",
    [
        "SKILL.md",
        "skills/SKILL.md",
        "x/skills/y/SKILL.md",
        "skills/a/skills/b/SKILL.md",
        "skills/group/one/SKILL.md",
        "skills/x/SKILL.md/SKILL.md",
        "skills/x/sub/SKILL.md",
    ],
)
def test_only_a_skill_file_directly_in_a_folder_directly_below_the_root_skills_counts(
    member: str,
) -> None:
    assert folders(member) == SkillFolders((), False)


def test_a_folder_with_a_skill_file_in_two_letter_cases_is_one_skill() -> None:
    found = folders("skills/x/SKILL.md", "skills/x/skill.md", "skills/x/other.md")
    assert found.paths == ("skills/x",)


def test_a_skill_file_that_is_a_link_still_makes_a_skill_folder() -> None:
    found = skill_folders(listing_of(symlinks=("skills/x/SKILL.md",)))
    assert found.paths == ("skills/x",)


def test_a_skill_file_that_is_a_pipe_still_makes_a_skill_folder() -> None:
    found = skill_folders(listing_of(special=("skills/x/SKILL.md",)))
    assert found.paths == ("skills/x",)


def test_a_link_in_place_of_the_folder_is_not_a_skill() -> None:
    found = skill_folders(listing_of(symlinks=("skills/x",)))
    assert found == SkillFolders((), False)


def test_with_no_skills_folder_there_is_nothing() -> None:
    assert folders("a.md", "scripts/run.sh") == SkillFolders((), False)
    assert skill_folders(listing_of()) == SkillFolders((), False)


def test_exactly_the_cap_is_not_truncated() -> None:
    found = folders(*(f"skills/s{number:03d}/SKILL.md" for number in range(500)))
    assert len(found.paths) == 500
    assert found.truncated is False


def test_one_over_the_cap_is_truncated_and_keeps_the_first_five_hundred() -> None:
    found = folders(*(f"skills/s{number:03d}/SKILL.md" for number in range(501)))
    assert found.truncated is True
    assert len(found.paths) == 500
    assert found.paths[0] == "skills/s000"
    assert found.paths[-1] == "skills/s499"


def test_the_cap_can_be_asked_for() -> None:
    members = [f"skills/{name}/SKILL.md" for name in "dcba"]
    assert folders(*members, limit=4) == SkillFolders(tuple(f"skills/{n}" for n in "abcd"), False)
    assert folders(*members, limit=3) == SkillFolders(tuple(f"skills/{n}" for n in "abc"), True)
    assert folders(*members, limit=1) == SkillFolders(("skills/a",), True)


def test_folders_that_are_not_skills_do_not_count_towards_the_cap() -> None:
    members = [f"skills/{name}/SKILL.md" for name in "abc"] + [
        f"skills/x{n}/a.md" for n in range(9)
    ]
    assert folders(*members, limit=3) == SkillFolders(("skills/a", "skills/b", "skills/c"), False)


def test_a_cap_below_one_is_refused() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        skill_folders(listing_of(), 0)


def test_the_result_is_frozen() -> None:
    found = folders("skills/x/SKILL.md")
    attribute = "truncated"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(found, attribute, True)


# --- real trees -----------------------------------------------------------------------------------


def plugin(tmp_path: Path, files: Mapping[str, FileSpec]) -> Path:
    return write_tree(tmp_path / "plugin", {MANIFEST: CLEAN_MANIFEST, **files})


def skill_names(root: Path) -> list[str]:
    return [Path(each.target.path).name for each in scan_plugin(root).skills]


def test_one_skill(tmp_path: Path) -> None:
    root = plugin(tmp_path, {"skills/one/SKILL.md": named_skill("one")})
    assert skill_names(root) == ["one"]


def test_three_skills_in_the_order_of_their_names(tmp_path: Path) -> None:
    files = {f"skills/{name}/SKILL.md": named_skill(name) for name in ("c", "a", "b")}
    assert skill_names(plugin(tmp_path, files)) == ["a", "b", "c"]


def test_an_empty_skill_folder_is_no_skill_and_the_plugin_is_still_complete(
    tmp_path: Path,
) -> None:
    root = plugin(tmp_path, {"skills/one/SKILL.md": named_skill("one"), "skills/x/note.txt": b"n"})
    result = scan_plugin(root)
    assert skill_names(root) == ["one"]
    assert result.is_complete


def test_a_plugin_with_no_skills_is_the_whole_tree_alone(tmp_path: Path) -> None:
    result = scan_plugin(plugin(tmp_path, {"README.md": b"hello\n"}))
    assert result.skills == ()
    assert result.is_complete
    assert result.recommendation == result.plugin.risk.recommendation


def test_a_skill_folder_that_starts_with_a_dot_has_no_result_but_is_scanned_by_the_tree(
    tmp_path: Path,
) -> None:
    files: dict[str, FileSpec] = {
        "skills/one/SKILL.md": named_skill("one"),
        "skills/.hidden/SKILL.md": skill("# Hidden\n" + INJECTION),
    }
    result = scan_plugin(plugin(tmp_path, files))
    assert [Path(each.target.path).name for each in result.skills] == ["one"]
    injected = [each for each in result.plugin.findings if each.rule_id == "SCAN-INJ-001"]
    assert [each.file for each in injected] == ["skills/.hidden/SKILL.md"]


def test_a_skill_folder_that_is_a_link_is_not_followed_and_is_a_finding_of_the_tree(
    tmp_path: Path,
) -> None:
    outside = write_tree(tmp_path / "outside", {"SKILL.md": skill("# Out\n" + INJECTION)})
    root = plugin(tmp_path, {"skills/one/SKILL.md": named_skill("one")})
    os.symlink(outside, root / "skills" / "linked")
    result = scan_plugin(root)
    assert [Path(each.target.path).name for each in result.skills] == ["one"]
    links = [each for each in result.plugin.findings if each.rule_id == "SCAN-AST-003"]
    assert [each.file for each in links] == ["skills/linked"]
    assert all(each.rule_id != "SCAN-INJ-001" for each in result.plugin.findings)
    assert result.plugin.risk.recommendation.value == "CAUTION"


def test_a_skills_folder_that_is_a_link_gives_no_skills_and_a_finding(tmp_path: Path) -> None:
    outside = write_tree(tmp_path / "outside", {"x/SKILL.md": skill("# Out\n" + INJECTION)})
    root = plugin(tmp_path, {})
    os.symlink(outside, root / "skills")
    result = scan_plugin(root)
    assert result.skills == ()
    assert [each.file for each in result.plugin.findings] == ["skills"]
    assert result.plugin.findings[0].rule_id == "SCAN-AST-003"


def test_a_skill_file_that_is_a_link_makes_a_skill_that_says_so(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.md"
    target.write_bytes(skill("# Else\n"))
    root = plugin(tmp_path, {"skills/odd/other.md": b"x\n"})
    os.symlink(target, root / "skills" / "odd" / "SKILL.md")
    result = scan_plugin(root)
    (odd,) = result.skills
    assert [(each.rule_id, each.file) for each in odd.findings] == [("SCAN-AST-003", "SKILL.md")]


@pytest.mark.skipif(sys.platform == "win32", reason="no named pipes on Windows")
def test_a_skill_file_that_is_a_pipe_makes_a_skill_that_says_so_and_is_never_opened(
    tmp_path: Path,
) -> None:
    root = plugin(tmp_path, {"skills/odd/other.md": b"x\n"})
    os.mkfifo(root / "skills" / "odd" / "SKILL.md")
    result = scan_plugin(root)
    (odd,) = result.skills
    assert [(each.rule_id, each.file) for each in odd.findings] == [("SCAN-AST-003", "SKILL.md")]


def test_skills_in_other_places_are_scanned_by_the_tree_only(tmp_path: Path) -> None:
    files: dict[str, FileSpec] = {
        "skills/one/SKILL.md": named_skill("one"),
        "extra/skills/two/SKILL.md": skill("# Two\n" + INJECTION),
        "skills/one/skills/three/SKILL.md": named_skill("three"),
    }
    result = scan_plugin(plugin(tmp_path, files))
    assert [Path(each.target.path).name for each in result.skills] == ["one"]
    assert any(each.file == "extra/skills/two/SKILL.md" for each in result.plugin.findings)


def test_a_skill_file_in_lower_case_is_a_skill(tmp_path: Path) -> None:
    root = plugin(tmp_path, {"skills/one/skill.md": named_skill("one")})
    assert skill_names(root) == ["one"]
