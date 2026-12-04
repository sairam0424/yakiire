"""Discovery sorts what it returns by the text of the path, whatever order it was met in (S01 5.2).

The walk goes down a folder's entries in name order, depth first, and a link can lead to a skill
before the skill's own folder has been reached. So the order of the walk is not the order of the
answer: the answer is sorted by the path text (which puts `-` before `/`, unlike the walk, which
puts the shorter name first), and the same tree must always give the same bytes. Each test builds
a layout in which the walk order and the sorted order differ.
"""

from pathlib import Path

import pytest

from tests.core.skillfmt.link_graph_helpers import make_repo, make_skills
from tests.core.skillfmt.walk_helpers import link
from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills

MANIFEST = b'{"name": "p"}'


def test_skills_come_back_sorted_by_their_canonical_path_not_in_the_order_the_walk_met_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "zzz/skills/x", "mmm/skills/y")
    link(repo / ".a" / "skills" / "x", "../../zzz/skills/x")  # met first: `.a` sorts before `mmm`
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    assert [(ref.display, ref.aliases) for ref in found.skills] == [
        ("mmm/skills/y", ()),
        ("zzz/skills/x", (".a/skills/x",)),
    ]


def test_skills_are_sorted_by_the_text_of_the_path_not_part_by_part(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "a/skills/x", "a-b/skills/y")  # by text `a-b/` comes first; by part `a`
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    assert [ref.display for ref in found.skills] == ["a-b/skills/y", "a/skills/x"]


def test_the_canonical_path_among_links_is_the_first_by_path_text_not_the_first_the_walk_met(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "store/x")
    link(repo / "a" / "skills" / "x", "../../store/x")  # the walk meets `a` before `a-b` ...
    link(repo / "a-b" / "skills" / "x", "../../store/x")  # ... but `-` sorts before `/`
    monkeypatch.chdir(repo)
    (ref,) = discover_skills(repo).skills
    assert (ref.display, ref.aliases) == ("a-b/skills/x", ("a/skills/x",))
    assert ref.path == repo / "a-b" / "skills" / "x"


def test_plugin_roots_are_sorted_by_path_text_not_in_the_order_the_walk_met_them(
    tmp_path: Path,
) -> None:
    repo = make_repo(tmp_path)
    for folder in ("a", "a/sub", "a-b"):  # the walk goes into `a/sub` before it meets `a-b`
        write_tree(repo / folder, {".claude-plugin/plugin.json": MANIFEST})
    found = discover_skills(repo)
    assert [ref.path for ref in found.plugins] == [repo / "a", repo / "a-b", repo / "a" / "sub"]


def test_aliases_are_sorted_by_how_they_are_shown_not_by_their_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "aaa/skills/x")
    link(repo / "sub" / "skills" / "x", "../../aaa/skills/x")  # shown relative: `skills/x`
    link(repo / "zzz" / "skills" / "x", "../../aaa/skills/x")  # shown absolute, below `sub` by path
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.chdir(repo / "sub")
    (ref,) = discover_skills(repo).skills
    assert ref.display == (repo / "aaa" / "skills" / "x").as_posix()
    assert ref.aliases == ((repo / "zzz" / "skills" / "x").as_posix(), "skills/x")


def test_skills_are_sorted_by_the_path_they_are_reported_under_not_by_the_folder_they_are(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "store/zz", "store/aa")
    link(repo / "a" / "skills" / "p", "../../store/zz")
    link(repo / "b" / "skills" / "q", "../../store/aa")
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    assert [(ref.display, ref.real.name) for ref in found.skills] == [
        ("a/skills/p", "zz"),
        ("b/skills/q", "aa"),
    ]


def test_a_plugin_root_is_reported_under_the_path_it_was_given_by(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plug = write_tree(tmp_path / "plug", {".claude-plugin/plugin.json": MANIFEST})
    alias = link(tmp_path / "alias", plug)
    monkeypatch.chdir(tmp_path)
    found = discover_skills(alias)
    assert [(ref.path, ref.display) for ref in found.plugins] == [(alias, "alias")]
