"""`rules.paths`: where a path written in a skill leads, and whether anything is there (S01 5.4,
SK-REF-001, SK-REF-004 and SK-PLG-001).

A path is first normalised by its text alone (`resolve`): `.` and `..` collapse, a leading
`${CLAUDE_SKILL_DIR}/` is the skill folder, an absolute path or one that climbs out of the folder is
`outside`. The result that leaves the folder is never looked up (`locate` answers `outside` without
asking the file system anything). Inside the folder `locate` asks `lstat` about the last component
(a link counts as there, even one that leads nowhere) and `os.path.realpath` about the folder that
holds it, so that a path that goes through a link out of the skill folder is `outside` and not
`present`. `locate_directory` is the same question for a folder, followed through links.
"""

import os
from pathlib import Path
from typing import Any

import pytest

from tests.core.lint.helpers import write_files
from yakiire.core.lint.rules.paths import (
    SKILL_DIR_PREFIX,
    Resolved,
    locate,
    locate_directory,
    resolve,
)

LONG_NAME = "a" * 300


def _tree(tmp_path: Path) -> Path:
    root = write_files(
        tmp_path / "skill",
        {
            "SKILL.md": "x",
            "scripts/run.py": "print()",
            "references/a.md": "# a",
            "references/deep/b.md": "# b",
        },
    )
    write_files(tmp_path / "elsewhere", {"secret.md": "outside", "inner/x.md": "x"})
    return root


# --- resolve ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "rel"),
    [
        ("scripts/a.py", "scripts/a.py"),
        ("./scripts/a.py", "scripts/a.py"),
        ("scripts//a.py", "scripts/a.py"),
        ("scripts/./a.py", "scripts/a.py"),
        ("scripts/../references/a.md", "references/a.md"),
        ("${CLAUDE_SKILL_DIR}/scripts/a.py", "scripts/a.py"),
        ("a/b/../../c", "c"),
        ("..x", "..x"),
        ("a/..b", "a/..b"),
        ("scripts/..", "."),
        (".", "."),
        ("./", "."),
        ("", "."),
    ],
)
def test_a_path_that_stays_in_the_folder_is_normalised_by_its_text(path: str, rel: str) -> None:
    assert resolve(path) == Resolved(rel, outside=False)


@pytest.mark.parametrize(
    ("path", "rel"),
    [
        ("..", ".."),
        ("../x.md", "../x.md"),
        ("scripts/../../x", "../x"),
        ("a/../../../x", "../../x"),
        ("${CLAUDE_SKILL_DIR}/../x", "../x"),
        ("/etc/passwd", "/etc/passwd"),
        ("//host/share", "//host/share"),
        ("/", "/"),
    ],
)
def test_a_path_that_climbs_out_of_the_folder_or_is_absolute_is_outside(
    path: str, rel: str
) -> None:
    assert resolve(path) == Resolved(rel, outside=True)


def test_the_skill_dir_prefix_is_the_variable_and_a_slash() -> None:
    assert SKILL_DIR_PREFIX == "${CLAUDE_SKILL_DIR}/"
    assert resolve("${CLAUDE_SKILL_DIR}") == Resolved("${CLAUDE_SKILL_DIR}", outside=False)
    assert resolve("x/${CLAUDE_SKILL_DIR}/y") == Resolved("x/${CLAUDE_SKILL_DIR}/y", outside=False)


@pytest.mark.parametrize(
    ("path", "base", "rel", "outside"),
    [
        ("b.md", "references", "references/b.md", False),
        ("../b.md", "references", "b.md", False),
        ("../../b.md", "references", "../b.md", True),
        ("sub/c.md", "references/deep", "references/deep/sub/c.md", False),
        ("../..", "references/deep", ".", False),
        ("/x", "references", "/x", True),
        ("${CLAUDE_SKILL_DIR}/scripts/a.py", "references", "scripts/a.py", False),
        ("", "references", "references", False),
    ],
)
def test_a_path_is_taken_from_the_folder_of_the_file_that_holds_it(
    path: str, base: str, rel: str, outside: bool
) -> None:
    assert resolve(path, base) == Resolved(rel, outside)


# --- locate ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rel", ["SKILL.md", "scripts/run.py", "references/deep/b.md", "references", "references/deep"]
)
def test_a_file_or_a_folder_of_the_skill_is_present(tmp_path: Path, rel: str) -> None:
    assert locate(_tree(tmp_path), resolve(rel)) == "present"


@pytest.mark.parametrize("rel", ["missing.md", "scripts/missing.py", "references/deep/none.md"])
def test_nothing_there_is_absent(tmp_path: Path, rel: str) -> None:
    assert locate(_tree(tmp_path), resolve(rel)) == "absent"


def test_the_skill_folder_itself_is_present_without_any_lookup(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    assert locate(root, resolve(".")) == "present"
    assert locate(tmp_path / "does-not-exist", resolve(".")) == "present"


def test_a_path_outside_is_outside_and_the_file_system_is_not_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _tree(tmp_path)
    asked: list[str] = []
    real_lstat, real_stat = os.lstat, os.stat

    def lstat_spy(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        asked.append(os.fspath(path))
        return real_lstat(path, *args, **kwargs)

    def stat_spy(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        asked.append(os.fspath(path))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat_spy)
    monkeypatch.setattr(os, "stat", stat_spy)
    for written in ("../elsewhere/secret.md", "scripts/../../elsewhere/secret.md", "/etc/passwd"):
        assert locate(root, resolve(written)) == "outside"
        assert locate_directory(root, resolve(written)) == "outside"
    assert asked == []


def test_a_link_counts_as_present_even_when_it_leads_nowhere(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    os.symlink("nowhere.md", root / "gone.md")
    os.symlink("a.md", root / "references" / "alias.md")
    assert locate(root, resolve("gone.md")) == "present"
    assert locate(root, resolve("references/alias.md")) == "present"


def test_a_path_through_a_link_that_leaves_the_folder_is_outside_not_present(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path)
    os.symlink(tmp_path / "elsewhere", root / "references" / "escape")
    assert locate(root, resolve("references/escape/secret.md")) == "outside"
    assert locate(root, resolve("references/escape/none.md")) == "outside"
    assert locate(root, resolve("references/escape/inner/x.md")) == "outside"


def test_a_path_through_a_link_that_stays_in_the_folder_is_present(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    os.symlink("deep", root / "references" / "shortcut")
    assert locate(root, resolve("references/shortcut/b.md")) == "present"
    assert locate(root, resolve("references/shortcut/none.md")) == "absent"


def test_a_path_through_a_file_is_absent(tmp_path: Path) -> None:
    assert locate(_tree(tmp_path), resolve("SKILL.md/inside")) == "absent"


def test_a_name_the_system_cannot_look_up_is_absent(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    assert locate(root, resolve(f"references/{LONG_NAME}")) == "absent"
    assert locate(root, Resolved("references/a\x00b.md", outside=False)) == "absent"
    assert locate_directory(root, Resolved("references/a\x00b", outside=False)) == "absent"


def test_a_loop_of_links_is_not_followed(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    os.symlink("loop", root / "loop")
    assert locate(root, resolve("loop")) == "present"
    assert locate(root, resolve("loop/x")) == "absent"
    assert locate_directory(root, resolve("loop")) == "absent"


def test_the_root_may_itself_be_a_link(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    alias = tmp_path / "alias"
    os.symlink(root, alias)
    assert locate(alias, resolve("scripts/run.py")) == "present"
    assert locate(alias, resolve("scripts/none.py")) == "absent"


# --- locate_directory ------------------------------------------------------------------------


def test_a_folder_is_present_and_a_file_is_not_a_folder(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    assert locate_directory(root, resolve("references")) == "present"
    assert locate_directory(root, resolve("references/deep")) == "present"
    assert locate_directory(root, resolve("references/a.md")) == "absent"
    assert locate_directory(root, resolve("missing")) == "absent"
    assert locate_directory(root, resolve(".")) == "present"


def test_a_link_to_a_folder_of_the_skill_is_a_folder(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    os.symlink("references/deep", root / "evals")
    assert locate_directory(root, resolve("evals")) == "present"


def test_a_link_to_a_folder_outside_is_outside_and_a_dangling_link_is_absent(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path)
    os.symlink(tmp_path / "elsewhere", root / "evals")
    os.symlink("nowhere", root / "gone")
    assert locate_directory(root, resolve("evals")) == "outside"
    assert locate_directory(root, resolve("gone")) == "absent"
