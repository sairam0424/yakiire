"""A folder that many links lead to is looked at once, and one skill keeps a bounded list of paths
(S01 5.2).

The walk lists a skill folder (or a folder with no skill in it) the first time a link leads to it
and remembers the answer, so the number of links to it does not change the number of folders
listed. A `skills` folder that links lead to is walked again under each path, because each path is
an alias, and it is counted against the ceiling. One skill keeps at most `entry_cap` paths that
used a link (500 by default) however many folders hold such a link; the path that used no link is
always kept. The number of links on the way down is bounded too. The tests count the folders
listed and never time anything.
"""

from pathlib import Path

import pytest

import yakiire.core.skillfmt.discovery as discovery_module
from tests.core.skillfmt.link_graph_helpers import link_chain, make_repo, make_skills, scandir_log
from tests.core.skillfmt.walk_helpers import link
from tests.support.trees import write_tree
from yakiire.core.skillfmt.constants import DISCOVERY_ENTRY_CAP
from yakiire.core.skillfmt.discovery import discover_skills

SKILL_FOLDER_FILES = 30  # a skill is a folder with files in it, which a link must not list again
LEVELS = 30
ALIAS_CAP = 10


def test_five_hundred_links_to_one_skill_are_one_skill_with_sorted_aliases_listed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "store/x")
    write_tree(repo / "store" / "x", {f"f{n}": b"" for n in range(SKILL_FOLDER_FILES)})
    for number in range(DISCOVERY_ENTRY_CAP):
        link(repo / "skills" / f"l{number:03d}", "../store/x")
    monkeypatch.chdir(repo)
    listed = scandir_log(monkeypatch, discovery_module)
    found = discover_skills(repo)
    (ref,) = found.skills
    assert ref.display == "skills/l000"
    assert ref.aliases == tuple(f"skills/l{number:03d}" for number in range(1, DISCOVERY_ENTRY_CAP))
    assert ref.real == (repo / "store" / "x").resolve()
    assert (found.partial, found.notes) == (False, ())
    assert listed.count(str(ref.real)) == 2  # once for the first link, once for its own path
    assert len(listed) <= 10


def test_a_folder_without_a_skill_that_links_lead_to_is_listed_once_by_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    write_tree(repo / "zdocs", {"readme.md": b"x"})
    for name in ("p", "q", "r"):
        link(repo / name / "skills" / "d", "../../zdocs")
    monkeypatch.chdir(repo)
    listed = scandir_log(monkeypatch, discovery_module)
    found = discover_skills(repo)
    assert (found.skills, found.partial, found.notes) == ((), False, ())
    assert listed.count(str((repo / "zdocs").resolve())) == 2  # a link, then its own path


def test_one_skill_keeps_at_most_the_cap_of_paths_that_used_a_link_and_the_walk_says_so_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "a/skills/x")
    for folder in ("p", "q", "r"):
        for number in range(6):
            link(repo / folder / "skills" / f"l{number}", "../../a/skills/x")
    monkeypatch.chdir(repo)
    found = discover_skills(repo, entry_cap=ALIAS_CAP)
    (ref,) = found.skills
    assert ref.display == "a/skills/x"
    assert ref.aliases == (
        *(f"p/skills/l{number}" for number in range(6)),
        *(f"q/skills/l{number}" for number in range(4)),
    )
    assert found.partial is True
    assert found.notes == (
        f"q/skills/l4: more than {ALIAS_CAP} links lead to one skill; the others were not listed",
    )


def test_the_path_that_used_no_link_is_kept_even_when_links_reached_the_cap_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "z/skills/x")
    for folder in ("a", "b", "c"):
        link(repo / folder / "skills" / "l", "../../z/skills/x")
    monkeypatch.chdir(repo)
    found = discover_skills(repo, entry_cap=2)
    (ref,) = found.skills
    assert (ref.display, ref.aliases) == ("z/skills/x", ("a/skills/l", "b/skills/l"))
    assert found.partial is True
    assert len(found.notes) == 1


def test_links_to_two_skills_are_counted_for_each_skill_on_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "z/skills/x", "z/skills/y")
    for folder in ("a", "b"):
        link(repo / folder / "skills" / "lx", "../../z/skills/x")
        link(repo / folder / "skills" / "ly", "../../z/skills/y")
    monkeypatch.chdir(repo)
    found = discover_skills(repo, entry_cap=2)
    assert [(ref.display, len(ref.aliases)) for ref in found.skills] == [
        ("z/skills/x", 2),
        ("z/skills/y", 2),
    ]
    assert (found.partial, found.notes) == (False, ())


def _diamond(repo: Path) -> None:
    """30 levels; each level holds a skill and two links to the next level, and two other
    folders each hold a link to the first level."""
    for number in range(LEVELS):
        level = repo / f"l{number:02d}" / "skills"
        make_skills(level, f"s{number:02d}")
        if number + 1 < LEVELS:
            for name in ("skills", "twin"):
                link(level / name, f"../../l{number + 1:02d}/skills")
    for name in ("in1", "in2"):
        link(repo / name / "skills", "../l00/skills")


def test_a_chain_of_thirty_levels_with_two_links_each_is_walked_in_bounded_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    _diamond(repo)
    monkeypatch.chdir(repo)
    listed = scandir_log(monkeypatch, discovery_module)
    found = discover_skills(repo)
    assert [ref.display for ref in found.skills] == [
        f"l{number:02d}/skills/s{number:02d}" for number in range(LEVELS)
    ]
    assert [len(ref.aliases) for ref in found.skills] == [
        number + 2 for number in range(LEVELS)
    ]  # the two entries and every level above it
    assert (found.partial, found.notes) == (False, ())
    assert all(listed.count(str(ref.real)) <= 2 for ref in found.skills)
    assert len(listed) <= 700


def test_the_aliases_of_one_skill_of_the_chain_are_the_paths_down_to_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    _diamond(repo)
    monkeypatch.chdir(repo)
    depth = 3
    found = discover_skills(repo)
    ref = found.skills[depth]
    assert ref.display == "l03/skills/s03"
    assert ref.aliases == (
        "in1/skills" + "/skills" * depth + "/s03",
        "in2/skills" + "/skills" * depth + "/s03",
        *(f"l{level:02d}/skills" + "/skills" * (depth - level) + "/s03" for level in range(depth)),
    )


def test_a_chain_of_as_many_links_as_allowed_is_followed_to_its_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hops = discovery_module.MAX_LINK_HOPS
    repo = make_repo(tmp_path)
    link_chain(repo, hops)
    monkeypatch.chdir(repo)
    listed = scandir_log(monkeypatch, discovery_module)
    found = discover_skills(repo)
    (ref,) = found.skills
    assert ref.display == "entry/skills" + "/skills" * (hops - 1) + "/deep"
    assert (found.partial, found.notes) == (False, ())
    assert len(listed) <= hops * 3 + 10


def test_a_chain_one_link_longer_is_cut_with_one_note_and_the_coverage_is_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hops = discovery_module.MAX_LINK_HOPS
    repo = make_repo(tmp_path)
    link_chain(repo, hops + 1)
    link(repo / "entry2" / "skills", "../node_modules/c0")
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    assert found.skills == ()
    assert found.partial is True
    assert found.notes == (
        "entry/skills" + "/skills" * hops + f": more than {hops} links on the way down "
        "(link_depth); skipped",
    )


def test_a_way_down_may_cross_sixty_four_links() -> None:
    assert discovery_module.MAX_LINK_HOPS == 64
