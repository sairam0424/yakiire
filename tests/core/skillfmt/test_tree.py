"""The skill tree: one lstat walk of a skill folder, and the capped text reader beside it (S01 7).

The walk lists regular files, folders, links and special files without ever following a link, and a
link is judged by where it ends: inside the folder, outside it, nowhere (dangling) or in a cycle
(loop). A link whose written target already leaves the folder is judged without asking the file
system about anything outside. The walk is capped at `folderhash.MAX_FILES` entries, then the tree
says it is truncated. `read_text` is the one way a rule reads an optional file: through
`core.safeio`, strict UTF-8, no NUL, within a size cap and an optional shared read budget.
"""

import dataclasses
import inspect
import os
import sys
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path

import pytest

import yakiire.core.skillfmt.tree as tree_module
from tests.core.skillfmt.parser_helpers import (
    IS_ROOT,
    ROOT_REASON,
    count_opens,
    count_reads,
)
from tests.core.skillfmt.walk_helpers import fifo, link, record_os, touched_under
from tests.support.adversarial import fake_os
from tests.support.paths import FIXTURES
from tests.support.trees import write_tree
from yakiire.core.folderhash import MAX_FILES
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.tree import (
    READ_BUDGET_BYTES,
    READ_BUDGET_FILES,
    TREE_ENTRY_CAP,
    ReadBudget,
    SkillTree,
    TreeFile,
    TreeLink,
    build_tree,
    read_text,
)

MAX_SKILL_MD_BYTES = 1_048_576
MIB = 1024 * 1024
BYTE_ORDER_MARK = "\ufeff"


def _skill(tmp_path: Path, files: dict[str, bytes] | None = None) -> Path:
    return write_tree(tmp_path / "skill", {"SKILL.md": b"---\n---\n", **(files or {})})


def _links(tree: SkillTree) -> dict[str, tuple[str, str]]:
    return {entry.rel: (entry.target, entry.status) for entry in tree.symlinks}


# --- what is listed ----------------------------------------------------------------------------


def test_the_plug_skill_is_one_file() -> None:
    tree = build_tree(FIXTURES / "skills" / "plug-skill")
    assert tree.files == (TreeFile("SKILL.md", 264),)
    assert (tree.dirs, tree.symlinks, tree.special, tree.truncated) == ((), (), (), False)


def test_the_clean_fixture_lists_its_files_sorted_by_path_bytes() -> None:
    tree = build_tree(FIXTURES / "skills" / "checking-api-health")
    assert [(file.rel, file.size) for file in tree.files] == [
        ("SKILL.md", 1251),
        ("references/endpoints.md", 32),
        ("scripts/check_url.py", 12),
        ("scripts/report.py", 12),
        ("scripts/smoke.py", 12),
    ]
    assert tree.dirs == ("references", "scripts")
    assert (tree.symlinks, tree.special, tree.truncated) == ((), (), False)


def test_files_are_sorted_by_their_whole_path_not_by_the_order_of_the_walk(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"b.txt": b"b", "a/x.txt": b"x"})
    assert [file.rel for file in build_tree(skill).files] == ["SKILL.md", "a/x.txt", "b.txt"]


def test_a_dot_sorts_before_a_slash_so_a_file_comes_before_the_folder_of_the_same_stem(
    tmp_path: Path,
) -> None:
    skill = _skill(tmp_path, {"a/inner.txt": b"i", "a.txt": b"f"})
    assert [file.rel for file in build_tree(skill).files] == ["SKILL.md", "a.txt", "a/inner.txt"]


def test_has_file_and_has_dir_ask_for_an_exact_relative_path(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"scripts/run.sh": b"echo", "empty/.keep": b""})
    tree = build_tree(skill)
    assert tree.has_file("scripts/run.sh") and tree.has_file("SKILL.md")
    assert not tree.has_file("scripts") and not tree.has_file("scripts/")
    assert not tree.has_file("run.sh") and not tree.has_file("Scripts/run.sh")
    assert tree.has_dir("scripts") and tree.has_dir("empty")
    assert not tree.has_dir("scripts/run.sh") and not tree.has_dir("") and not tree.has_dir("nope")


def test_an_empty_folder_is_a_folder_and_not_a_file(tmp_path: Path) -> None:
    skill = _skill(tmp_path)
    (skill / "assets").mkdir()
    tree = build_tree(skill)
    assert tree.dirs == ("assets",)
    assert [file.rel for file in tree.files] == ["SKILL.md"]


def test_the_root_may_be_given_as_a_link_to_the_skill_folder(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"scripts/run.sh": b"x"})
    alias = link(tmp_path / "alias", skill)
    tree = build_tree(alias)
    assert [file.rel for file in tree.files] == ["SKILL.md", "scripts/run.sh"]
    assert tree.dirs == ("scripts",)


def test_a_name_with_a_control_character_is_kept_as_it_is_and_never_escaped_here(
    tmp_path: Path,
) -> None:
    name = "a\x1b[2Jb.txt"
    skill = _skill(tmp_path)
    try:
        (skill / name).write_bytes(b"x")
    except OSError as error:
        pytest.skip(f"this file system refuses the name: {error}")
    assert name in [file.rel for file in build_tree(skill).files]


# --- .git --------------------------------------------------------------------------------------


def test_a_git_folder_is_skipped_at_any_depth(tmp_path: Path) -> None:
    skill = _skill(
        tmp_path,
        {
            ".git/config": b"[core]",
            ".git/objects/ab/cd": b"x",
            "vendor/.git/HEAD": b"ref",
            "k": b"",
        },
    )
    tree = build_tree(skill)
    assert [file.rel for file in tree.files] == ["SKILL.md", "k"]
    assert tree.dirs == ("vendor",)


def test_a_folder_whose_name_only_differs_in_case_from_git_is_walked(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {".GIT/config": b"x"})
    tree = build_tree(skill)
    assert ".GIT/config" in [file.rel for file in tree.files]
    assert ".GIT" in tree.dirs


def test_a_git_file_is_an_ordinary_file(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {".git": b"gitdir: ../elsewhere\n"})
    assert ".git" in [file.rel for file in build_tree(skill).files]


# --- links -------------------------------------------------------------------------------------


def test_every_kind_of_link_gets_the_status_of_where_it_ends(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"scripts/run.sh": b"echo"})
    outside = write_tree(tmp_path / "outside", {"secret.txt": b"s"})
    link(skill / "inside_file", "SKILL.md")
    link(skill / "inside_dir", "scripts")
    link(skill / "up", ".")
    link(skill / "scripts" / "sibling", "run.sh")
    link(skill / "absolute_inside", skill / "SKILL.md")
    link(skill / "out_relative", "../outside/secret.txt")
    link(skill / "out_absolute", outside / "secret.txt")
    link(skill / "out_dir", outside)
    link(skill / "dangling", "missing.md")
    link(skill / "loop_a", "loop_b")
    link(skill / "loop_b", "loop_a")
    link(skill / "self", "self")
    assert _links(build_tree(skill)) == {
        "absolute_inside": (str(skill / "SKILL.md"), "inside"),
        "dangling": ("missing.md", "dangling"),
        "inside_dir": ("scripts", "inside"),
        "inside_file": ("SKILL.md", "inside"),
        "loop_a": ("loop_b", "loop"),
        "loop_b": ("loop_a", "loop"),
        "out_absolute": (str(outside / "secret.txt"), "escapes_root"),
        "out_dir": (str(outside), "escapes_root"),
        "out_relative": ("../outside/secret.txt", "escapes_root"),
        "scripts/sibling": ("run.sh", "inside"),
        "self": ("self", "loop"),
        "up": (".", "inside"),
    }


def test_the_links_are_listed_sorted_by_path_with_the_text_that_was_written(
    tmp_path: Path,
) -> None:
    skill = _skill(tmp_path)
    link(skill / "z", "SKILL.md")
    link(skill / "a", "./SKILL.md")
    tree = build_tree(skill)
    assert tree.symlinks == (
        TreeLink("a", "./SKILL.md", "inside"),
        TreeLink("z", "SKILL.md", "inside"),
    )


def test_a_link_that_reaches_the_outside_through_another_link_is_an_escape(
    tmp_path: Path,
) -> None:
    skill = _skill(tmp_path)
    write_tree(tmp_path / "outside", {"x.txt": b"x"})
    link(skill / "hop", "../outside/x.txt")
    link(skill / "chain", "hop")
    assert _links(build_tree(skill))["chain"] == ("hop", "escapes_root")


def test_a_link_to_a_folder_is_not_followed_and_nothing_below_it_is_listed(
    tmp_path: Path,
) -> None:
    skill = _skill(tmp_path)
    write_tree(tmp_path / "outside", {"a.txt": b"a", "deep/b.txt": b"b"})
    link(skill / "out_dir", "../outside")
    link(skill / "scripts", "../outside")
    tree = build_tree(skill)
    assert [file.rel for file in tree.files] == ["SKILL.md"]
    assert tree.dirs == ()
    assert not tree.has_file("out_dir/a.txt") and not tree.has_dir("out_dir")


def test_a_link_with_a_target_outside_is_judged_without_asking_about_the_outside(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    outside = write_tree(tmp_path / "outside", {"x.txt": b"x"})
    link(skill / "relative", "../outside/x.txt")
    link(skill / "absolute", outside / "x.txt")
    link(skill / "far", "../../../../../../etc/passwd")
    touched = record_os(monkeypatch, tree_module)
    assert {entry.status for entry in build_tree(skill).symlinks} == {"escapes_root"}
    assert touched_under(touched, outside) == []
    assert not [path for path in touched if "passwd" in path]


def test_a_link_inside_the_folder_is_resolved_by_the_file_system_and_nothing_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    link(skill / "inside", "SKILL.md")
    touched = record_os(monkeypatch, tree_module)
    build_tree(skill)
    assert touched
    assert all(path.startswith(str(skill)) for path in touched)


# --- special files -----------------------------------------------------------------------------


def test_a_named_pipe_is_a_special_file_and_is_never_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    fifo(skill / "pipe")
    opened = count_opens(monkeypatch)
    tree = build_tree(skill)
    assert tree.special == ("pipe",)
    assert [file.rel for file in tree.files] == ["SKILL.md"]
    assert opened == []


# --- the cap -----------------------------------------------------------------------------------


def test_the_default_cap_is_the_folder_hash_file_limit() -> None:
    assert TREE_ENTRY_CAP == MAX_FILES == 10_000


def _flat(tmp_path: Path, count: int) -> Path:
    folder = tmp_path / "flat"
    folder.mkdir()
    for index in range(count):
        (folder / f"f{index:03d}.txt").write_bytes(b"")
    return folder


def test_exactly_the_cap_is_not_truncated(tmp_path: Path) -> None:
    tree = build_tree(_flat(tmp_path, 5), entry_cap=5)
    assert (len(tree.files), tree.truncated) == (5, False)


def test_one_entry_over_the_cap_truncates_to_the_first_entries_by_name(tmp_path: Path) -> None:
    tree = build_tree(_flat(tmp_path, 6), entry_cap=5)
    assert tree.truncated is True
    assert [file.rel for file in tree.files] == [
        "f000.txt",
        "f001.txt",
        "f002.txt",
        "f003.txt",
        "f004.txt",
    ]


def test_folders_and_links_count_against_the_cap_like_files(tmp_path: Path) -> None:
    folder = tmp_path / "mixed"
    write_tree(folder, {"a.txt": b""})
    (folder / "b").mkdir()
    link(folder / "c", "a.txt")
    exact = build_tree(folder, entry_cap=3)
    assert (exact.truncated, len(exact.files), len(exact.dirs), len(exact.symlinks)) == (
        False,
        1,
        1,
        1,
    )
    assert build_tree(folder, entry_cap=2).truncated is True


def test_what_a_truncated_tree_keeps_is_the_same_on_every_run(tmp_path: Path) -> None:
    folder = write_tree(tmp_path / "t", {f"d{n}/f.txt": b"" for n in range(6)})
    first = build_tree(folder, entry_cap=7)
    again = build_tree(folder, entry_cap=7)
    assert first.truncated is True
    assert (first.files, first.dirs) == (again.files, again.dirs)
    # the walk lists one folder's entries together, in name order, then goes into the first folder
    assert first.dirs == ("d0", "d1", "d2", "d3", "d4", "d5")
    assert [file.rel for file in first.files] == ["d0/f.txt"]


def _counted(entries: Iterator[os.DirEntry[str]], pulled: list[str]) -> Iterator[os.DirEntry[str]]:
    for entry in entries:
        pulled.append(entry.name)
        yield entry


def _counting_scandir(
    pulled: list[str],
) -> Callable[[str], AbstractContextManager[Iterator[os.DirEntry[str]]]]:
    @contextmanager
    def scandir(path: str) -> Iterator[Iterator[os.DirEntry[str]]]:
        with os.scandir(path) as scanner:
            yield _counted(scanner, pulled)

    return scandir


def test_a_folder_far_over_the_cap_is_not_listed_in_full(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = _flat(tmp_path, 60)
    pulled: list[str] = []
    monkeypatch.setattr(tree_module, "os", fake_os(scandir=_counting_scandir(pulled)))
    tree = build_tree(folder, entry_cap=5)
    assert tree.truncated is True
    assert len(tree.files) == 5
    assert len(pulled) == 6  # one more than the cap says the folder is too big, and no more


def test_a_tree_with_one_file_over_the_default_cap_is_truncated(tmp_path: Path) -> None:
    tree = build_tree(_flat(tmp_path, TREE_ENTRY_CAP + 1))
    assert tree.truncated is True
    assert len(tree.files) == TREE_ENTRY_CAP


def test_a_deep_chain_of_folders_does_not_recurse(tmp_path: Path) -> None:
    depth = 150
    folder = tmp_path / "deep"
    leaf = folder.joinpath(*["d"] * depth)
    leaf.mkdir(parents=True)
    (leaf / "end.txt").write_bytes(b"x")
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(len(inspect.stack()) + 60)
    try:
        tree = build_tree(folder)
    finally:
        sys.setrecursionlimit(limit)
    assert tree.truncated is False
    assert [file.rel for file in tree.files] == ["/".join(["d"] * depth) + "/end.txt"]
    assert len(tree.dirs) == depth


# --- errors and the shape of the value ---------------------------------------------------------


def test_a_folder_that_is_not_there_is_a_read_error_naming_it(tmp_path: Path) -> None:
    with pytest.raises(SkillIOError, match="missing"):
        build_tree(tmp_path / "missing")


def test_a_file_given_as_the_root_is_a_read_error(tmp_path: Path) -> None:
    plain = write_tree(tmp_path / "x", {"f": b""}) / "f"
    with pytest.raises(SkillIOError):
        build_tree(plain)


@pytest.mark.skipif(IS_ROOT, reason=ROOT_REASON)
def test_a_folder_that_cannot_be_listed_is_a_read_error_naming_it(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"locked/f.txt": b"x"})
    (skill / "locked").chmod(0o000)
    try:
        with pytest.raises(SkillIOError, match="locked"):
            build_tree(skill)
    finally:
        (skill / "locked").chmod(0o755)


def test_the_tree_is_a_frozen_value_with_no_instance_dictionary(tmp_path: Path) -> None:
    tree = build_tree(_skill(tmp_path))
    assert not hasattr(tree, "__dict__")
    for name in ("files", "dirs", "symlinks", "special", "truncated"):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(tree, name, None)


def test_the_listings_are_tuples_so_nothing_can_be_added_to_them(tmp_path: Path) -> None:
    tree = build_tree(_skill(tmp_path, {"d/f": b""}))
    assert all(
        isinstance(part, tuple) for part in (tree.files, tree.dirs, tree.symlinks, tree.special)
    )


# --- read_text ---------------------------------------------------------------------------------


def test_read_text_returns_the_text_of_a_file(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"scripts/run.py": "print('héllo')\n".encode()})
    assert read_text(skill, "scripts/run.py") == "print('héllo')\n"


def test_read_text_keeps_line_ends_and_a_byte_order_mark_as_they_are(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"a.txt": b"\xef\xbb\xbfone\r\ntwo\r\n"})
    assert read_text(skill, "a.txt") == BYTE_ORDER_MARK + "one\r\ntwo\r\n"


@pytest.mark.parametrize(
    "content",
    [b"\xff\xfe\x00\x01", b"caf\xe9", b"a\x00b", b"\x00"],
    ids=["bin", "latin1", "nul", "one-nul"],
)
def test_read_text_gives_none_for_what_is_not_text(tmp_path: Path, content: bytes) -> None:
    assert read_text(_skill(tmp_path, {"b.bin": content}), "b.bin") is None


def test_read_text_of_an_empty_file_is_the_empty_string(tmp_path: Path) -> None:
    assert read_text(_skill(tmp_path, {"e.txt": b""}), "e.txt") == ""


def test_read_text_default_cap_is_one_mebibyte(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(
        tmp_path,
        {"fits.txt": b"a" * MAX_SKILL_MD_BYTES, "over.txt": b"a" * (MAX_SKILL_MD_BYTES + 1)},
    )
    assert read_text(skill, "fits.txt") == "a" * MAX_SKILL_MD_BYTES
    reads = count_reads(monkeypatch)
    assert read_text(skill, "over.txt") is None
    assert reads == []


def test_read_text_takes_the_cap_of_the_caller(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"f.txt": b"x" * 10})
    assert read_text(skill, "f.txt", 10) == "x" * 10
    assert read_text(skill, "f.txt", 9) is None


def test_read_text_of_a_link_a_folder_or_a_pipe_is_none(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"real.txt": b"x", "scripts/f": b"y"})
    link(skill / "alias.txt", "real.txt")
    fifo(skill / "pipe")
    assert read_text(skill, "alias.txt") is None
    assert read_text(skill, "scripts") is None
    assert read_text(skill, "pipe") is None


def test_read_text_does_not_read_through_a_folder_link_that_leaves_the_skill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path)
    write_tree(tmp_path / "outside", {"secret.txt": b"top secret"})
    link(skill / "scripts", "../outside")
    opened = count_opens(monkeypatch)
    assert read_text(skill, "scripts/secret.txt") is None
    assert not [path for path in opened if "secret" in path]


def test_read_text_reads_through_a_folder_link_that_stays_inside(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"real/f.txt": b"inside"})
    link(skill / "alias", "real")
    assert read_text(skill, "alias/f.txt") == "inside"


@pytest.mark.parametrize("rel", ["", "/etc/passwd", "../x", "a/../b", "a/..", ".."])
def test_read_text_refuses_a_path_that_is_not_below_the_folder(tmp_path: Path, rel: str) -> None:
    with pytest.raises(ValueError, match="not a path inside"):
        read_text(_skill(tmp_path), rel)


@pytest.mark.parametrize("rel", ["a\x00b", "\x00", "scripts/run\x00.sh", "ok.txt\x00"])
def test_read_text_refuses_a_path_with_a_nul_byte_before_it_opens_anything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rel: str
) -> None:
    skill = _skill(tmp_path, {"ok.txt": b"fine"})
    opened = count_opens(monkeypatch)
    with pytest.raises(ValueError, match="not a path inside"):
        read_text(skill, rel)
    assert opened == []


def test_read_text_of_a_file_that_is_not_there_is_a_read_error(tmp_path: Path) -> None:
    with pytest.raises(SkillIOError, match="gone.txt"):
        read_text(_skill(tmp_path), "gone.txt")


@pytest.mark.skipif(IS_ROOT, reason=ROOT_REASON)
def test_read_text_of_a_file_the_system_refuses_is_a_read_error(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"locked.txt": b"x"})
    (skill / "locked.txt").chmod(0o000)
    try:
        with pytest.raises(SkillIOError, match="locked.txt"):
            read_text(skill, "locked.txt")
    finally:
        (skill / "locked.txt").chmod(0o644)


# --- the read budget ---------------------------------------------------------------------------


def test_the_budget_is_sixteen_mebibytes_and_five_hundred_files() -> None:
    assert (READ_BUDGET_BYTES, READ_BUDGET_FILES) == (16 * MIB, 500)
    fresh = ReadBudget()
    assert (fresh.bytes_left, fresh.files_left, fresh.exhausted) == (16 * MIB, 500, False)


def test_a_read_spends_one_file_and_its_bytes(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"a.txt": b"12345"})
    budget = ReadBudget(max_bytes=100, max_files=3)
    assert read_text(skill, "a.txt", budget=budget) == "12345"
    assert (budget.bytes_left, budget.files_left, budget.exhausted) == (95, 2, False)


def test_a_file_that_is_not_text_still_spends_what_was_read(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"b.bin": b"\xff\xfe\xfd"})
    budget = ReadBudget(max_bytes=10, max_files=3)
    assert read_text(skill, "b.bin", budget=budget) is None
    assert (budget.bytes_left, budget.files_left, budget.exhausted) == (7, 2, False)


def test_the_read_after_the_last_file_is_refused_and_the_budget_says_so(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"a.txt": b"a", "b.txt": b"b", "c.txt": b"c"})
    budget = ReadBudget(max_bytes=100, max_files=2)
    assert read_text(skill, "a.txt", budget=budget) == "a"
    assert read_text(skill, "b.txt", budget=budget) == "b"
    assert budget.exhausted is False  # nothing has been refused yet
    assert read_text(skill, "c.txt", budget=budget) is None
    assert budget.exhausted is True


def test_a_file_that_does_not_fit_the_bytes_left_is_refused_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _skill(tmp_path, {"a.txt": b"123456", "b.txt": b"12345", "c.txt": b"1"})
    budget = ReadBudget(max_bytes=10, max_files=10)
    assert read_text(skill, "a.txt", budget=budget) == "123456"
    reads = count_reads(monkeypatch)
    assert read_text(skill, "b.txt", budget=budget) is None  # 5 bytes, 4 left
    assert reads == []
    assert budget.exhausted is True
    assert budget.bytes_left == 4  # a refused file spends nothing


def test_a_read_that_uses_the_budget_up_exactly_is_not_a_refusal(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"a.txt": b"123456", "b.txt": b"1234"})
    budget = ReadBudget(max_bytes=10, max_files=10)
    assert read_text(skill, "a.txt", budget=budget) == "123456"
    assert read_text(skill, "b.txt", budget=budget) == "1234"
    assert (budget.bytes_left, budget.exhausted) == (0, False)
    assert read_text(skill, "a.txt", budget=budget) is None
    assert budget.exhausted is True


def test_a_file_over_its_own_cap_is_not_a_budget_refusal(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {"big.txt": b"x" * 20})
    budget = ReadBudget(max_bytes=1000, max_files=10)
    assert read_text(skill, "big.txt", 10, budget=budget) is None
    assert (budget.exhausted, budget.bytes_left, budget.files_left) == (False, 1000, 10)


def test_without_a_budget_nothing_is_counted(tmp_path: Path) -> None:
    skill = _skill(tmp_path, {f"f{n}.txt": b"x" for n in range(5)})
    assert [read_text(skill, f"f{n}.txt") for n in range(5)] == ["x"] * 5


@pytest.mark.parametrize("kwargs", [{"max_bytes": -1}, {"max_files": -1}])
def test_a_negative_budget_is_a_programming_error(kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError, match="negative"):
        ReadBudget(**kwargs)
