"""parse_skill finds the skill file by the names the folder lists and never opens what is not
a plain file.

The name comes from the directory listing, not from asking whether `SKILL.md` exists (on macOS
that answers yes for `skill.md`). A directory, a pipe or a link that dangles, loops or leaves the
folder is reported as SK-LAY-001 and is never read; a link that stays inside is read through its
resolved path.
"""

import os
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

import yakiire.core.skillfmt.parser as parser_module
from tests.core.skillfmt.parser_helpers import (
    SIMPLE,
    count_opens,
    count_reads,
    ids,
    make_skill,
    only,
)
from tests.support.adversarial import fake_os
from tests.support.trees import write_tree
from yakiire.core.skillfmt.parser import parse_skill

# --- parse_skill: the folder -----------------------------------------------------------------


def test_a_skill_folder_is_parsed_like_its_text(tmp_path: Path) -> None:
    folder = make_skill(tmp_path, SIMPLE)
    parsed = parse_skill(folder)
    assert parsed.diagnostics == ()
    assert dict(parsed.frontmatter or {}) == {"name": "pdf", "description": "Reads PDFs."}
    assert parsed.body == "\n# PDF\n"
    assert parsed.text == SIMPLE
    assert (parsed.root, parsed.real_root) == (folder, folder.resolve())
    assert (parsed.dir_name, parsed.skill_md_name) == ("pdf", "SKILL.md")


def test_the_dir_name_is_the_spelling_that_was_given_never_the_resolved_one(
    tmp_path: Path,
) -> None:
    real = make_skill(tmp_path, SIMPLE, folder="real-name")
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    parsed = parse_skill(alias)
    assert parsed.dir_name == "alias"
    assert parsed.root == alias
    assert parsed.real_root == real.resolve()
    assert parsed.diagnostics == ()


def test_the_dir_name_is_the_base_of_the_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = make_skill(tmp_path, SIMPLE, folder="pdf")
    monkeypatch.chdir(folder)
    assert parse_skill(Path(".")).dir_name == "pdf"
    monkeypatch.chdir(tmp_path)
    assert parse_skill(Path("pdf/../pdf")).dir_name == "pdf"


def test_a_folder_without_skill_md_has_nothing_to_parse(tmp_path: Path) -> None:
    folder = write_tree(tmp_path / "pdf", {"notes.md": b"hello"})
    parsed = parse_skill(folder)
    diagnostic = only(parsed)
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-LAY-001", "missing")
    assert (diagnostic.line, diagnostic.col) == (1, 1)
    assert (parsed.text, parsed.frontmatter, parsed.body, parsed.skill_md_name) == (
        "",
        None,
        None,
        None,
    )


@pytest.mark.parametrize("name", ["skill.md", "Skill.md", "SKILL.MD"])
def test_a_differently_spelled_skill_md_is_reported_by_the_name_the_directory_lists(
    tmp_path: Path, name: str
) -> None:
    parsed = parse_skill(make_skill(tmp_path, SIMPLE, name=name))
    diagnostic = only(parsed)
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-LAY-001", "lowercase_name")
    assert diagnostic.hint is not None and "SKILL.md" in diagnostic.hint
    assert parsed.skill_md_name == name
    assert dict(parsed.frontmatter or {}) == {"name": "pdf", "description": "Reads PDFs."}


def test_the_exact_name_wins_when_both_spellings_exist(tmp_path: Path) -> None:
    folder = tmp_path / "pdf"
    write_tree(folder, {"SKILL.md": SIMPLE.encode()})
    write_tree(folder, {"skill.md": b"other"})
    if len(os.listdir(folder)) < 2:
        pytest.skip("case-insensitive filesystem: SKILL.md and skill.md are one file")
    parsed = parse_skill(folder)
    assert parsed.diagnostics == ()
    assert parsed.skill_md_name == "SKILL.md"


class _Listing:
    """What `os.scandir` returns, holding the names a test chooses (a case-sensitive disk)."""

    def __init__(self, names: list[str]) -> None:
        self._entries = [SimpleNamespace(name=name) for name in names]

    def __enter__(self) -> "_Listing":
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None

    def __iter__(self) -> Iterator[SimpleNamespace]:
        return iter(self._entries)


def _list_as(monkeypatch: pytest.MonkeyPatch, names: list[str]) -> None:
    monkeypatch.setattr(parser_module, "os", fake_os(scandir=lambda _path: _Listing(names)))


def test_a_listing_with_the_exact_name_among_others_picks_the_exact_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = make_skill(tmp_path, SIMPLE)
    _list_as(monkeypatch, ["skill.md", "Skill.md", "SKILL.md", "notes.md"])
    parsed = parse_skill(folder)
    assert parsed.diagnostics == ()
    assert parsed.skill_md_name == "SKILL.md"


def test_the_exact_name_wins_even_where_another_spelling_sorts_before_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`SKILL.MD` sorts before `SKILL.md` ('M' is below 'm'), so sorting alone is not enough."""
    folder = make_skill(tmp_path, SIMPLE)
    _list_as(monkeypatch, ["SKILL.MD", "SKILL.md"])
    parsed = parse_skill(folder)
    assert parsed.diagnostics == ()
    assert parsed.skill_md_name == "SKILL.md"


def test_a_listing_without_the_exact_name_picks_the_first_spelling_in_sorted_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = make_skill(tmp_path, SIMPLE, name="Skill.md")
    _list_as(monkeypatch, ["skill.md", "Skill.md"])
    parsed = parse_skill(folder)
    assert parsed.skill_md_name == "Skill.md"
    assert only(parsed).data == {"name": "Skill.md"}


def test_a_directory_named_skill_md_is_not_a_regular_file(tmp_path: Path) -> None:
    folder = tmp_path / "pdf"
    (folder / "SKILL.md").mkdir(parents=True)
    diagnostic = only(parse_skill(folder))
    assert (diagnostic.rule_id, diagnostic.reason) == ("SK-LAY-001", "not_regular_file")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this system")
def test_a_named_pipe_named_skill_md_is_refused_without_being_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "pdf"
    folder.mkdir()
    os.mkfifo(folder / "SKILL.md")
    opened = count_opens(monkeypatch)
    parsed = parse_skill(folder)
    assert ids(parsed) == [("SK-LAY-001", "not_regular_file")]
    assert parsed.text == ""
    assert opened == []


# --- parse_skill: symbolic links -------------------------------------------------------------


def test_a_link_to_a_file_beside_it_is_read_through_the_link(tmp_path: Path) -> None:
    folder = write_tree(tmp_path / "pdf", {"real.md": SIMPLE.encode()})
    (folder / "SKILL.md").symlink_to("real.md")
    parsed = parse_skill(folder)
    assert parsed.diagnostics == ()
    assert parsed.text == SIMPLE
    assert parsed.skill_md_name == "SKILL.md"


def test_a_link_that_leaves_the_folder_is_refused_and_the_target_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside.md"
    outside.write_text(SIMPLE, encoding="utf-8")
    folder = tmp_path / "pdf"
    folder.mkdir()
    (folder / "SKILL.md").symlink_to(outside)
    reads = count_reads(monkeypatch)
    parsed = parse_skill(folder)
    assert ids(parsed) == [("SK-LAY-001", "escapes_root")]
    assert parsed.text == ""
    assert reads == []


def test_a_link_to_a_file_of_a_sibling_skill_is_a_link_that_leaves_the_folder(
    tmp_path: Path,
) -> None:
    sibling = make_skill(tmp_path, SIMPLE, folder="other")
    folder = tmp_path / "pdf"
    folder.mkdir()
    (folder / "SKILL.md").symlink_to(sibling / "SKILL.md")
    assert ids(parse_skill(folder)) == [("SK-LAY-001", "escapes_root")]


@pytest.mark.skipif(not Path("/dev/zero").exists(), reason="no /dev/zero on this system")
def test_a_link_to_dev_zero_is_never_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "pdf"
    folder.mkdir()
    (folder / "SKILL.md").symlink_to("/dev/zero")
    reads = count_reads(monkeypatch)
    assert ids(parse_skill(folder)) == [("SK-LAY-001", "escapes_root")]
    assert reads == []


def test_a_link_to_a_directory_inside_the_folder_is_not_a_regular_file(tmp_path: Path) -> None:
    folder = tmp_path / "pdf"
    (folder / "docs").mkdir(parents=True)
    (folder / "SKILL.md").symlink_to("docs", target_is_directory=True)
    assert ids(parse_skill(folder)) == [("SK-LAY-001", "not_regular_file")]


def test_a_dangling_link_and_a_link_loop_are_not_regular_files(tmp_path: Path) -> None:
    dangling = tmp_path / "dangling"
    dangling.mkdir()
    (dangling / "SKILL.md").symlink_to("nowhere.md")
    assert ids(parse_skill(dangling)) == [("SK-LAY-001", "not_regular_file")]
    loop = tmp_path / "loop"
    loop.mkdir()
    (loop / "SKILL.md").symlink_to("SKILL.md")
    assert ids(parse_skill(loop)) == [("SK-LAY-001", "not_regular_file")]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this system")
def test_a_link_to_a_named_pipe_is_not_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "pdf"
    folder.mkdir()
    os.mkfifo(folder / "pipe")
    (folder / "SKILL.md").symlink_to("pipe")
    opened = count_opens(monkeypatch)
    assert ids(parse_skill(folder)) == [("SK-LAY-001", "not_regular_file")]
    assert opened == []


def test_a_link_to_a_directory_inside_the_folder_is_not_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "pdf"
    (folder / "docs").mkdir(parents=True)
    (folder / "SKILL.md").symlink_to("docs", target_is_directory=True)
    opened = count_opens(monkeypatch)
    assert ids(parse_skill(folder)) == [("SK-LAY-001", "not_regular_file")]
    assert opened == []
