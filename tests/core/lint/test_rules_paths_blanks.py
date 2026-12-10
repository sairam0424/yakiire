"""`rules.paths` on blanks at the edge of a name (S01 5.4).

A blank is a character of a name like any other: a folder can be called ` demo ` and a file `a.md `,
and `resolve`, `locate` and `locate_directory` must keep the blanks, never trim them (the path the
author wrote is the path that is looked up). One space, one tab and a run of both are held for the
text, the base folder, the prefix and the folder of the skill.
"""

import os
from pathlib import Path

import pytest

from tests.core.lint.helpers import write_files
from yakiire.core.lint.rules.paths import (
    SKILL_DIR_PREFIX,
    Resolved,
    locate,
    locate_directory,
    resolve,
)

BLANKS = [" ", "\t", " \t "]
BLANK_IDS = ["a space", "a tab", "mixed"]


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_path_keeps_the_blanks_around_it(blank: str) -> None:
    assert resolve(f"{blank}a.md{blank}") == Resolved(f"{blank}a.md{blank}", outside=False)
    assert resolve(f"docs/{blank}") == Resolved(f"docs/{blank}", outside=False)


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_base_folder_keeps_the_blanks_around_it(blank: str) -> None:
    assert resolve("a.md", f"{blank}refs{blank}") == Resolved(
        f"{blank}refs{blank}/a.md", outside=False
    )


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_blank_before_the_skill_dir_prefix_is_not_the_prefix(blank: str) -> None:
    assert resolve(f"{blank}{SKILL_DIR_PREFIX}a.md", "refs") == Resolved(
        f"refs/{blank}{SKILL_DIR_PREFIX}a.md", outside=False
    )


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_the_blanks_after_the_skill_dir_prefix_name_belong_to_the_path(blank: str) -> None:
    assert resolve(f"{SKILL_DIR_PREFIX}a.md{blank}", "refs") == Resolved(
        f"a.md{blank}", outside=False
    )
    assert resolve(f"{SKILL_DIR_PREFIX}{blank}a.md") == Resolved(f"{blank}a.md", outside=False)


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_blank_before_a_slash_is_not_an_absolute_path(blank: str) -> None:
    assert resolve(f"{blank}/etc/passwd") == Resolved(f"{blank}/etc/passwd", outside=False)


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_an_absolute_path_keeps_the_blanks_after_it(blank: str) -> None:
    assert resolve(f"/etc/passwd{blank}") == Resolved(f"/etc/passwd{blank}", outside=True)


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_blank_next_to_dots_makes_a_name_and_not_the_parent_folder(blank: str) -> None:
    assert resolve(f"{blank}..") == Resolved(f"{blank}..", outside=False)
    assert resolve(f"..{blank}") == Resolved(f"..{blank}", outside=False)
    assert resolve(f"{blank}../x") == Resolved(f"{blank}../x", outside=False)
    assert resolve(f"..{blank}/x") == Resolved(f"..{blank}/x", outside=False)
    assert resolve(f"../{blank}x") == Resolved(f"../{blank}x", outside=True)
    assert resolve(f"..{blank}", "a/b") == Resolved(f"a/b/..{blank}", outside=False)


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_skill_folder_with_blanks_in_its_name_is_looked_in(tmp_path: Path, blank: str) -> None:
    root = write_files(tmp_path / f"{blank}skill{blank}", {"a.md": "x", "docs/b.md": "x"})
    assert locate(root, resolve("a.md")) == "present"
    assert locate(root, resolve("docs/b.md")) == "present"
    assert locate(root, resolve("docs/none.md")) == "absent"
    assert locate_directory(root, resolve("docs")) == "present"
    assert locate_directory(root, resolve("a.md")) == "absent"


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_folder_and_a_file_with_blanks_around_their_names_are_found_by_those_names(
    tmp_path: Path, blank: str
) -> None:
    root = write_files(tmp_path / "skill", {f"{blank}d{blank}/{blank}f.md{blank}": "x"})
    assert locate(root, resolve(f"{blank}d{blank}/{blank}f.md{blank}")) == "present"
    assert locate(root, resolve(f"{blank}d{blank}/{blank}f.md")) == "absent"
    assert locate(root, resolve(f"d/{blank}f.md{blank}")) == "absent"
    assert locate_directory(root, resolve(f"{blank}d{blank}")) == "present"
    assert locate_directory(root, resolve("d")) == "absent"


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_path_through_a_link_out_of_a_folder_with_blanks_in_its_name_is_outside(
    tmp_path: Path, blank: str
) -> None:
    root = write_files(tmp_path / f"{blank}skill{blank}", {"a.md": "x"})
    write_files(tmp_path / "elsewhere", {"b.md": "x"})
    os.symlink(tmp_path / "elsewhere", root / "out")
    assert locate(root, resolve("out/b.md")) == "outside"
    assert locate_directory(root, resolve("out")) == "outside"
