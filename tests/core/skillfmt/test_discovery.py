"""Discovery: which folders under a path are skills, and which are plugin roots (S01 5.2 step 1).

A path is one skill when it holds a child named SKILL.md in any capitalisation; otherwise the walk
looks for folders named `skills` and takes their children. Links are the delicate part (oracle 22):
a per-skill link and a whole-directory link both lead to one skill, found once, with the other path
as an alias. A link is entered only when its real path lies inside the repository (the nearest
folder with a `.git`, else the path given); one that leaves it is not entered, is reported as
SK-LAY-003 `escapes_root`, and makes the coverage partial. Nothing outside is asked about.
"""

from pathlib import Path

import pytest

import yakiire.core.skillfmt.discovery as discovery_module
import yakiire.core.skillfmt.tree as tree_module
from tests.core.skillfmt.parser_helpers import IS_ROOT, ROOT_REASON
from tests.core.skillfmt.walk_helpers import fifo, link, record_os, touched_under
from tests.support.paths import FIXTURES, REPO_ROOT
from tests.support.trees import write_tree
from yakiire.core.skillfmt.constants import DISCOVERY_ENTRY_CAP
from yakiire.core.skillfmt.discovery import discover_skills
from yakiire.core.skillfmt.errors import SkillIOError, UsageError
from yakiire.core.skillfmt.models import Discovery

SKILL = b"---\nname: x\ndescription: Use when testing.\n---\n"


def _skills(base: Path, *rels: str, file: str = "SKILL.md") -> None:
    for rel in rels:
        write_tree(base / rel, {file: SKILL})


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    return repo


def _found(result: Discovery, base: Path) -> list[str]:
    return [ref.path.relative_to(base).as_posix() for ref in result.skills]


def _plugins(result: Discovery, base: Path) -> list[str]:
    return [ref.path.relative_to(base).as_posix() for ref in result.plugins]


def _notes(result: Discovery) -> str:
    return "\n".join(result.notes)


# --- the committed fixtures --------------------------------------------------------------------


def test_a_skill_folder_is_one_skill_shown_the_way_the_report_shows_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(REPO_ROOT)
    found = discover_skills(Path("tests/fixtures/skills/plug-skill"))
    (ref,) = found.skills
    assert ref.path == Path("tests/fixtures/skills/plug-skill")
    assert ref.display == "tests/fixtures/skills/plug-skill"
    assert ref.real == (FIXTURES / "skills" / "plug-skill").resolve()
    assert (ref.aliases, found.plugins, found.partial, found.notes) == ((), (), False, ())


def test_a_folder_named_skills_gives_each_child_that_holds_a_skill(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(REPO_ROOT)
    found = discover_skills(Path("tests/fixtures/skills"))
    assert [ref.display for ref in found.skills] == [
        "tests/fixtures/skills/checking-api-health",
        "tests/fixtures/skills/plug-skill",
    ]
    assert found.partial is False


def test_a_plugin_root_is_found_with_the_skill_it_holds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO_ROOT)
    found = discover_skills(Path("tests/fixtures/plugins/minimal"))
    assert [ref.display for ref in found.plugins] == ["tests/fixtures/plugins/minimal"]
    assert [ref.display for ref in found.skills] == [
        "tests/fixtures/plugins/minimal/skills/plug-skill"
    ]


def test_a_whole_fixture_tree_is_walked_down_to_every_skill(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(REPO_ROOT)
    found = discover_skills(Path("tests/fixtures"))
    assert [ref.display for ref in found.skills] == [
        "tests/fixtures/plugins/minimal/skills/plug-skill",
        "tests/fixtures/skills/checking-api-health",
        "tests/fixtures/skills/plug-skill",
    ]
    assert [ref.display for ref in found.plugins] == ["tests/fixtures/plugins/minimal"]
    assert (found.partial, found.notes) == (False, ())


# --- what is a skill ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["SKILL.md", "skill.md", "Skill.md", "SKILL.MD"])
def test_a_folder_with_the_skill_file_in_any_capitalisation_is_a_skill(
    tmp_path: Path, name: str
) -> None:
    folder = write_tree(tmp_path / "pdf", {name: SKILL})
    assert [ref.path for ref in discover_skills(folder).skills] == [folder]


@pytest.mark.parametrize("name", ["SKILL.md", "skill.md"])
def test_a_child_of_a_skills_folder_with_the_skill_file_is_a_skill(
    tmp_path: Path, name: str
) -> None:
    _skills(tmp_path, "skills/pdf", file=name)
    assert _found(discover_skills(tmp_path), tmp_path) == ["skills/pdf"]


def test_the_children_of_a_skills_folder_are_sorted_by_name_and_hidden_ones_are_not_skills(
    tmp_path: Path,
) -> None:
    _skills(tmp_path, "skills/b", "skills/Zed", "skills/a", "skills/_z", "skills/.hidden")
    write_tree(tmp_path / "skills" / "notes", {"README.md": b"x"})
    write_tree(tmp_path / "skills", {"loose.md": SKILL})
    found = discover_skills(tmp_path)
    assert _found(found, tmp_path) == ["skills/Zed", "skills/_z", "skills/a", "skills/b"]


def test_a_child_that_is_a_file_or_a_pipe_named_like_a_skill_folder_is_not_one(
    tmp_path: Path,
) -> None:
    write_tree(tmp_path / "skills", {"file": SKILL})
    fifo(tmp_path / "skills" / "pipe")
    assert discover_skills(tmp_path).skills == ()


def test_a_folder_named_like_the_skill_file_is_still_found_so_the_layout_rule_can_say_why(
    tmp_path: Path,
) -> None:
    (tmp_path / "skills" / "odd" / "SKILL.md").mkdir(parents=True)
    assert _found(discover_skills(tmp_path), tmp_path) == ["skills/odd"]


def test_a_skill_is_not_walked_into(tmp_path: Path) -> None:
    _skills(tmp_path, "skills/a", "skills/a/skills/inner", "skills/a/refs/skills/deep")
    assert _found(discover_skills(tmp_path), tmp_path) == ["skills/a"]


def test_the_path_given_as_a_skill_is_not_walked_into(tmp_path: Path) -> None:
    _skills(tmp_path, ".", "skills/inner")
    assert _found(discover_skills(tmp_path), tmp_path) == ["."]


def test_a_skills_folder_nested_anywhere_is_found(tmp_path: Path) -> None:
    _skills(tmp_path, "a/skills/x", "b/c/skills/y", "skills/group/skills/z")
    assert _found(discover_skills(tmp_path), tmp_path) == [
        "a/skills/x",
        "b/c/skills/y",
        "skills/group/skills/z",
    ]


def test_the_path_itself_may_be_the_skills_folder(tmp_path: Path) -> None:
    _skills(tmp_path / "skills", "one", "two")
    assert _found(discover_skills(tmp_path / "skills"), tmp_path) == ["skills/one", "skills/two"]


def test_a_folder_that_is_not_named_skills_does_not_yield_its_children(tmp_path: Path) -> None:
    _skills(tmp_path, "agents/one", "Skills/two")
    assert _found(discover_skills(tmp_path), tmp_path) == []


@pytest.mark.parametrize("skipped", ["node_modules", ".venv", "__pycache__", "__PYCACHE__", ".git"])
def test_the_walk_skips_dependency_and_cache_folders(tmp_path: Path, skipped: str) -> None:
    _skills(tmp_path, "skills/real", f"{skipped}/skills/hidden", f"pkg/{skipped}/skills/deep")
    assert _found(discover_skills(tmp_path), tmp_path) == ["skills/real"]


def test_a_git_lookalike_folder_is_walked(tmp_path: Path) -> None:
    _skills(tmp_path, ".GIT/skills/a", ".gitx/skills/b")
    assert _found(discover_skills(tmp_path), tmp_path) == [".GIT/skills/a", ".gitx/skills/b"]


def test_nothing_found_is_an_empty_discovery_and_not_an_error(tmp_path: Path) -> None:
    write_tree(tmp_path, {"README.md": b"x"})
    found = discover_skills(tmp_path)
    assert found == Discovery(skills=())


def test_a_run_gives_the_same_answer_again(tmp_path: Path) -> None:
    _skills(tmp_path, "skills/b", "skills/a", "x/skills/c")
    assert discover_skills(tmp_path) == discover_skills(tmp_path)


# --- the cap -----------------------------------------------------------------------------------


def test_the_default_cap_is_five_hundred_skills_per_skills_folder() -> None:
    assert DISCOVERY_ENTRY_CAP == 500


def test_one_skill_over_the_cap_gives_the_first_five_hundred_and_a_partial_discovery(
    tmp_path: Path,
) -> None:
    _skills(tmp_path, *(f"skills/s{n:03d}" for n in range(DISCOVERY_ENTRY_CAP + 1)))
    found = discover_skills(tmp_path)
    assert len(found.skills) == DISCOVERY_ENTRY_CAP
    assert found.skills[0].path.name == "s000"
    assert found.skills[-1].path.name == f"s{DISCOVERY_ENTRY_CAP - 1:03d}"
    assert found.partial is True
    assert f"more than {DISCOVERY_ENTRY_CAP}" in _notes(found)


def test_exactly_the_cap_is_complete(tmp_path: Path) -> None:
    _skills(tmp_path, *(f"skills/s{n:03d}" for n in range(DISCOVERY_ENTRY_CAP)))
    found = discover_skills(tmp_path)
    assert (len(found.skills), found.partial, found.notes) == (DISCOVERY_ENTRY_CAP, False, ())


def test_the_cap_is_per_skills_folder_and_a_parameter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _skills(tmp_path, "a/skills/1", "a/skills/2", "a/skills/3", "b/skills/1", "b/skills/2")
    monkeypatch.chdir(tmp_path)
    found = discover_skills(tmp_path, entry_cap=2)
    assert _found(found, tmp_path) == ["a/skills/1", "a/skills/2", "b/skills/1", "b/skills/2"]
    assert found.partial is True
    (note,) = found.notes
    assert note.startswith("a/skills: ")
    assert "more than 2 skills" in note


def test_folders_without_a_skill_do_not_use_up_the_cap(tmp_path: Path) -> None:
    write_tree(tmp_path / "skills", {f"docs{n}/readme.md": b"x" for n in range(5)})
    _skills(tmp_path, "skills/z1", "skills/z2")
    found = discover_skills(tmp_path, entry_cap=2)
    assert (_found(found, tmp_path), found.partial) == (["skills/z1", "skills/z2"], False)


def test_the_walk_stops_at_its_own_ceiling_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_tree(tmp_path / "wide", {f"f{n}": b"" for n in range(30)})
    _skills(tmp_path, "z/skills/late")
    monkeypatch.setattr(discovery_module, "WALK_ENTRY_CAP", 10)
    found = discover_skills(tmp_path)
    assert found.partial is True
    assert "stopped" in _notes(found)


def test_a_ceiling_that_is_not_reached_is_not_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_tree(tmp_path, {"a": b"", "b": b"", "c": b"", "d": b""})
    monkeypatch.setattr(discovery_module, "WALK_ENTRY_CAP", 4)
    assert discover_skills(tmp_path).partial is False
    monkeypatch.setattr(discovery_module, "WALK_ENTRY_CAP", 3)
    assert discover_skills(tmp_path).partial is True


# --- links: oracle 22 --------------------------------------------------------------------------


def test_a_per_skill_link_and_its_target_are_one_skill_and_one_alias(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    _skills(repo, ".agents/skills/x")
    link(repo / ".claude" / "skills" / "x", "../../.agents/skills/x")
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    (ref,) = found.skills
    assert ref.path == repo / ".agents/skills/x"
    assert (ref.display, ref.aliases) == (".agents/skills/x", (".claude/skills/x",))
    assert ref.real == (repo / ".agents/skills/x").resolve()
    assert (found.partial, found.notes) == (False, ())


def test_a_whole_directory_link_gives_the_same_one_skill_and_one_alias(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    _skills(repo, ".agents/skills/x")
    link(repo / ".claude" / "skills", "../.agents/skills")
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    (ref,) = found.skills
    assert (ref.display, ref.aliases) == (".agents/skills/x", (".claude/skills/x",))
    assert (found.partial, found.notes) == (False, ())


def test_the_canonical_path_is_the_one_that_used_no_link_even_when_a_link_sorts_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    _skills(repo, "zzz/skills/x", "zzz2/skills/y")
    link(repo / ".claude" / "skills" / "x", "../../zzz/skills/x")
    link(repo / ".codex" / "skills", "../zzz2/skills")
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    assert [(ref.display, ref.aliases) for ref in found.skills] == [
        ("zzz/skills/x", (".claude/skills/x",)),
        ("zzz2/skills/y", (".codex/skills/y",)),
    ]


def test_when_only_links_lead_to_the_skill_the_first_sorted_one_is_canonical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    _skills(repo, "store/x")
    link(repo / ".codex" / "skills" / "x", "../../store/x")
    link(repo / ".claude" / "skills" / "x", "../../store/x")
    link(repo / ".agents" / "skills" / "x", "../../store/x")
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    (ref,) = found.skills
    assert ref.display == ".agents/skills/x"
    assert ref.aliases == (".claude/skills/x", ".codex/skills/x")
    assert ref.real == (repo / "store" / "x").resolve()


def test_aliases_are_sorted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path)
    _skills(repo, "a/skills/x")
    for name in ("z", "m", "c"):
        link(repo / f".{name}" / "skills" / "x", "../../a/skills/x")
    monkeypatch.chdir(repo)
    (ref,) = discover_skills(repo).skills
    assert ref.aliases == (".c/skills/x", ".m/skills/x", ".z/skills/x")


def test_a_link_to_a_folder_without_a_skill_is_ignored_without_a_word(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    write_tree(repo / "docs", {"readme.md": b"x"})
    link(repo / "skills" / "docs", "../docs")
    found = discover_skills(repo)
    assert (found.skills, found.partial, found.notes) == ((), False, ())


def test_a_link_to_a_file_in_a_skills_folder_is_not_a_skill(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    write_tree(repo, {"SKILL.md": SKILL})
    link(repo / "skills" / "x", "../SKILL.md")
    assert discover_skills(repo / "skills").skills == ()


def test_a_link_that_leads_back_into_its_own_skills_folder_makes_no_second_skill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    _skills(repo, "skills/a")
    link(repo / "skills" / "again", "a")
    link(repo / "skills" / "up", "../skills")
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    assert _found(found, repo) == ["skills/a"]
    assert found.skills[0].aliases == ("skills/again",)
    assert (found.partial, found.notes) == (False, ())


def test_a_directory_link_met_while_walking_is_not_followed(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _skills(repo, "node_modules/pkg/skills/hidden")
    link(repo / "docs", "node_modules/pkg")
    link(repo / "also" / "pkg", "../node_modules/pkg")
    assert discover_skills(repo).skills == ()


# --- links: loops and dangling -----------------------------------------------------------------


def test_loops_and_dangling_links_are_skipped_with_a_note_and_do_not_hang(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path)
    _skills(repo, "skills/real")
    link(repo / "skills" / "gone", "../nowhere")
    link(repo / "skills" / "a", "b")
    link(repo / "skills" / "b", "a")
    link(repo / "skills" / "self", "self")
    found = discover_skills(repo)
    assert _found(found, repo) == ["skills/real"]
    assert found.partial is False
    notes = _notes(found)
    assert "gone" in notes and "dangling" in notes
    assert "loop" in notes
    assert len(found.notes) == 4


def test_a_skills_folder_that_is_a_loop_or_dangling_is_skipped_with_a_note(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path)
    link(repo / "a" / "skills", "../b/skills")
    link(repo / "b" / "skills", "../a/skills")
    link(repo / "c" / "skills", "../missing")
    found = discover_skills(repo)
    assert (found.skills, found.partial) == ((), False)
    assert len(found.notes) == 3


# --- links: leaving the repository -------------------------------------------------------------


def _outside_skill(tmp_path: Path) -> Path:
    return write_tree(tmp_path / "outside" / "x", {"SKILL.md": SKILL})


def test_a_per_skill_link_that_leaves_the_repository_is_not_entered(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    outside = _outside_skill(tmp_path)
    _skills(repo, "skills/real")
    link(repo / "skills" / "evil", outside)
    link(repo / "skills" / "evil-too", "../../outside/x")
    found = discover_skills(repo)
    assert _found(found, repo) == ["skills/real"]
    assert found.partial is True
    assert _notes(found).count("SK-LAY-003 escapes_root") == 2
    assert "evil" in _notes(found)


def test_a_skills_folder_link_that_leaves_the_repository_is_not_entered(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    write_tree(tmp_path / "outside" / "skills", {"x/SKILL.md": SKILL})
    link(repo / ".claude" / "skills", "../../outside/skills")
    found = discover_skills(repo)
    assert (found.skills, found.partial) == ((), True)
    assert "SK-LAY-003 escapes_root" in _notes(found)


def test_a_link_that_leaves_through_another_link_is_not_entered(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    _outside_skill(tmp_path)
    link(repo / "hop", "../outside/x")
    link(repo / "skills" / "x", "../hop")
    found = discover_skills(repo)
    assert (found.skills, found.partial) == ((), True)


def test_nothing_outside_the_repository_is_asked_about(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path)
    outside = _outside_skill(tmp_path)
    link(repo / "skills" / "evil", "../../outside/x")
    link(repo / "skills" / "abs", outside)
    link(repo / ".claude" / "skills", "../../outside")
    touched = record_os(monkeypatch, discovery_module, tree_module)
    found = discover_skills(repo)
    assert found.partial is True
    assert touched_under(touched, tmp_path / "outside") == []


def test_without_a_git_folder_the_path_given_is_the_boundary(tmp_path: Path) -> None:
    root = tmp_path / "work"
    _skills(root, "skills/inside")
    _skills(tmp_path, "sibling/x")
    link(root / "skills" / "sib", "../../sibling/x")
    found = discover_skills(root)
    assert (_found(found, root), found.partial) == (["skills/inside"], True)


def test_a_link_inside_the_repository_but_outside_the_path_given_is_followed(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path)
    _skills(repo, "shared/x")
    link(repo / "app" / "skills" / "x", "../../shared/x")
    found = discover_skills(repo / "app")
    (ref,) = found.skills
    assert ref.path == repo / "app" / "skills" / "x"
    assert ref.real == (repo / "shared" / "x").resolve()
    assert found.partial is False


def test_the_boundary_is_the_nearest_git_folder_above_the_path(tmp_path: Path) -> None:
    outer = _repo(tmp_path)
    inner = outer / "packages" / "tool"
    (inner / ".git").mkdir(parents=True)
    _skills(outer, "shared/x")
    link(inner / "skills" / "x", "../../../shared/x")
    found = discover_skills(inner)
    assert (found.skills, found.partial) == ((), True)


def test_a_git_file_marks_the_repository_too(tmp_path: Path) -> None:
    repo = tmp_path / "worktree"
    write_tree(repo, {".git": b"gitdir: ../elsewhere\n"})
    _skills(repo, "shared/x")
    link(repo / "app" / "skills" / "x", "../../shared/x")
    found = discover_skills(repo / "app")
    assert [ref.real for ref in found.skills] == [(repo / "shared" / "x").resolve()]


# --- plugin roots ------------------------------------------------------------------------------


def _plugin(folder: Path, manifest: bytes = b'{"name": "p"}') -> Path:
    return write_tree(folder, {".claude-plugin/plugin.json": manifest})


def test_the_path_itself_may_be_a_plugin_root(tmp_path: Path) -> None:
    _plugin(tmp_path / "plug")
    found = discover_skills(tmp_path / "plug")
    assert _plugins(found, tmp_path) == ["plug"]
    assert found.skills == ()


def test_a_plugin_root_is_found_anywhere_in_the_walk_and_the_walk_goes_on(tmp_path: Path) -> None:
    _plugin(tmp_path / "plugins" / "b")
    _plugin(tmp_path / "plugins" / "a")
    _skills(tmp_path, "plugins/a/skills/one", "plugins/b/skills/two")
    found = discover_skills(tmp_path)
    assert _plugins(found, tmp_path) == ["plugins/a", "plugins/b"]
    assert _found(found, tmp_path) == ["plugins/a/skills/one", "plugins/b/skills/two"]


def test_a_skill_folder_that_is_also_a_plugin_root_is_both(tmp_path: Path) -> None:
    folder = _plugin(tmp_path / "both")
    _skills(tmp_path, "both")
    found = discover_skills(folder)
    assert _found(found, tmp_path) == ["both"]
    assert _plugins(found, tmp_path) == ["both"]


def test_a_plugin_folder_without_a_manifest_is_not_a_plugin_root(tmp_path: Path) -> None:
    write_tree(tmp_path / "p1", {".claude-plugin/marketplace.json": b"{}"})
    (tmp_path / "p2" / ".claude-plugin" / "plugin.json").mkdir(parents=True)
    write_tree(tmp_path / "p3", {"plugin.json": b"{}"})
    assert discover_skills(tmp_path).plugins == ()


def test_a_plugin_manifest_that_is_a_link_still_marks_the_root(tmp_path: Path) -> None:
    write_tree(tmp_path / "plug" / ".claude-plugin", {"real.json": b"{}"})
    link(tmp_path / "plug" / ".claude-plugin" / "plugin.json", "real.json")
    assert _plugins(discover_skills(tmp_path), tmp_path) == ["plug"]


def test_a_plugin_inside_a_skipped_folder_is_not_found(tmp_path: Path) -> None:
    _plugin(tmp_path / "node_modules" / "dep")
    assert discover_skills(tmp_path).plugins == ()


# --- the path given ----------------------------------------------------------------------------


def test_a_path_that_does_not_exist_is_a_usage_error(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="no such folder"):
        discover_skills(tmp_path / "missing")


def test_a_file_is_not_a_folder(tmp_path: Path) -> None:
    write_tree(tmp_path, {"SKILL.md": SKILL})
    with pytest.raises(UsageError, match="not a folder"):
        discover_skills(tmp_path / "SKILL.md")


def test_a_usage_error_shows_the_path_with_control_characters_escaped(tmp_path: Path) -> None:
    with pytest.raises(UsageError) as caught:
        discover_skills(tmp_path / "bad\x1b[2Jname")
    assert "\x1b" not in str(caught.value)
    assert "bad\\x1b[2Jname" in str(caught.value)


@pytest.mark.skipif(IS_ROOT, reason=ROOT_REASON)
def test_a_folder_that_cannot_be_listed_is_a_read_error_naming_it(tmp_path: Path) -> None:
    _skills(tmp_path, "skills/a")
    (tmp_path / "locked").mkdir()
    (tmp_path / "locked").chmod(0o000)
    try:
        with pytest.raises(SkillIOError, match="locked"):
            discover_skills(tmp_path)
    finally:
        (tmp_path / "locked").chmod(0o755)


def test_the_path_may_be_given_as_a_link_to_the_skill(tmp_path: Path) -> None:
    folder = write_tree(tmp_path / "real", {"SKILL.md": SKILL})
    alias = link(tmp_path / "alias", folder)
    (ref,) = discover_skills(alias).skills
    assert (ref.path, ref.real) == (alias, folder.resolve())


# --- how paths are shown -----------------------------------------------------------------------


def test_a_path_outside_the_working_folder_is_shown_below_the_home_folder_when_it_is_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    folder = write_tree(home / "work" / "pdf", {"SKILL.md": SKILL})
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(elsewhere)
    (ref,) = discover_skills(folder).skills
    assert ref.display == "~/work/pdf"


def test_a_path_with_neither_is_shown_absolute_with_forward_slashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = write_tree(tmp_path / "pdf", {"SKILL.md": SKILL})
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "no-such-home"))
    monkeypatch.chdir(elsewhere)
    (ref,) = discover_skills(folder).skills
    assert ref.display == folder.as_posix()
