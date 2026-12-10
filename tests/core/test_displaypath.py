"""The path shown in a report: relative to the cwd, else under ~, else absolute; purely lexical."""

from pathlib import Path

import pytest

from yakiire.core.displaypath import display_path

CWD = Path("/work/proj")
HOME = Path("/home/ann")


def show(path: Path | str, *, home: Path | None = HOME, cwd: Path = CWD) -> str:
    return display_path(path, cwd=cwd, home=home)


def test_a_path_under_the_cwd_is_shown_relative_to_it() -> None:
    assert show(CWD / "skills" / "a" / "SKILL.md") == "skills/a/SKILL.md"
    assert show("/work/proj/skills/a") == "skills/a"


def test_the_cwd_itself_is_a_dot() -> None:
    assert show(CWD) == "."
    assert show("/work/proj/") == "."
    assert show("") == "."


def test_a_relative_path_is_taken_from_the_cwd() -> None:
    assert show("skills/a") == "skills/a"
    assert show("./skills/a") == "skills/a"
    assert show(Path("skills") / "a") == "skills/a"


def test_a_relative_path_that_climbs_out_of_the_cwd_becomes_absolute() -> None:
    assert show("../other/x") == "/work/other/x"


def test_a_path_under_home_but_not_the_cwd_is_shown_with_a_tilde() -> None:
    assert show("/home/ann/.claude/skills/x") == "~/.claude/skills/x"
    assert show(HOME / "notes") == "~/notes"


def test_home_itself_is_a_tilde() -> None:
    assert show(HOME) == "~"
    assert show("/home/ann/") == "~"


def test_the_cwd_wins_when_it_is_inside_home() -> None:
    cwd = HOME / "proj"
    assert show(cwd / "a", cwd=cwd) == "a"
    assert show(HOME / "other" / "a", cwd=cwd) == "~/other/a"


def test_a_path_outside_both_is_absolute_posix() -> None:
    assert show("/etc/hosts") == "/etc/hosts"
    assert show(Path("/opt") / "x" / "y") == "/opt/x/y"


def test_without_a_home_a_home_path_stays_absolute() -> None:
    assert show("/home/ann/notes", home=None) == "/home/ann/notes"


def test_a_sibling_with_the_same_prefix_is_not_under_the_cwd() -> None:
    assert show("/work/proj2/x") == "/work/proj2/x"
    assert show("/home/ann2/x") == "/home/ann2/x"


def test_dot_dot_segments_are_collapsed_lexically() -> None:
    assert show("/work/proj/a/../b") == "b"
    assert show("/work/proj/../x") == "/work/x"
    assert show("/work/proj/../../etc/passwd") == "/etc/passwd"
    assert show("/home/ann/a/../../bob/x") == "/home/bob/x"


def test_a_dot_dot_cannot_escape_into_the_cwd_label() -> None:
    """`proj/../../x` leaves the cwd, so it must not be shown as a relative path."""
    assert show("/work/proj/../../x") == "/x"


def test_nothing_on_the_filesystem_is_consulted(tmp_path: Path) -> None:
    """A symlink is not resolved: the report shows the name the user typed."""
    target = tmp_path / "real"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target)
    assert display_path(link / "x", cwd=tmp_path, home=None) == "link/x"
    assert display_path(tmp_path / "missing" / "x", cwd=tmp_path, home=None) == "missing/x"


def test_control_characters_are_passed_through_for_the_caller_to_escape() -> None:
    assert show("/work/proj/a\x1b[2Jb") == "a\x1b[2Jb"


def test_a_relative_cwd_or_home_is_a_bug_in_the_caller() -> None:
    with pytest.raises(ValueError, match="cwd"):
        display_path("x", cwd=Path("relative"), home=None)
    with pytest.raises(ValueError, match="home"):
        display_path("x", cwd=CWD, home=Path("relative"))
