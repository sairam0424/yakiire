"""The folders `yakiire-lint.toml` is looked for in: the path itself when it is a folder, else its
folder, then each parent up to the root.

A file or a missing path is never asked for a config file of its own (`SKILL.md/yakiire-lint.toml`):
its folder is the first one looked in. `load_config` alone would not show that (a disk that answers
"not a directory" for `SKILL.md/yakiire-lint.toml` is tolerated, so the search goes on), so the
helper is called directly. That tolerance is itself pinned through `load_config`: a path below a
regular file is searched on up to the parents instead of ending the search with an error.
"""

from pathlib import Path

import pytest

from yakiire.core.lint.config import CONFIG_FILE_NAME, _folders_up, load_config
from yakiire.core.skillfmt.errors import UsageError


def test_a_folder_is_looked_in_first_and_then_each_parent(tmp_path: Path) -> None:
    folder = tmp_path / "skills" / "demo"
    folder.mkdir(parents=True)
    found = _folders_up(folder)
    assert found[:3] == (folder, tmp_path / "skills", tmp_path)
    assert found[-1] == Path(folder.anchor)


def test_a_file_is_replaced_by_its_folder(tmp_path: Path) -> None:
    folder = tmp_path / "demo"
    folder.mkdir()
    (folder / "SKILL.md").write_text("x")
    found = _folders_up(folder / "SKILL.md")
    assert found[0] == folder
    assert folder / "SKILL.md" not in found


def test_a_path_that_does_not_exist_is_replaced_by_its_folder(tmp_path: Path) -> None:
    found = _folders_up(tmp_path / "missing")
    assert found[0] == tmp_path
    assert tmp_path / "missing" not in found


def test_a_dotted_path_is_folded_without_asking_the_disk(tmp_path: Path) -> None:
    folder = tmp_path / "demo"
    folder.mkdir()
    assert _folders_up(folder / "x" / ".." / ".")[0] == folder


def _config_in(folder: Path) -> Path:
    path = folder / CONFIG_FILE_NAME
    path.write_text('tier = "core"\n', encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("blocker", "searched"),
    [("file.txt", "file.txt/missing"), ("a/file.txt", "a/file.txt/b/c")],
)
def test_a_path_below_a_file_is_searched_on_up_to_the_parents(
    tmp_path: Path, blocker: str, searched: str
) -> None:
    written = _config_in(tmp_path)
    (tmp_path / blocker).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / blocker).write_text("x", encoding="utf-8")
    found = load_config(tmp_path / searched, None)
    assert found is not None
    assert found.source == written and found.tier == "core"


def test_a_path_below_a_file_with_no_config_above_it_gives_none(tmp_path: Path) -> None:
    (tmp_path / "file.txt").write_text("x", encoding="utf-8")
    assert load_config(tmp_path / "file.txt" / "missing", None) is None


def test_a_named_file_below_a_file_is_a_usage_error_naming_it(tmp_path: Path) -> None:
    (tmp_path / "file.txt").write_text("x", encoding="utf-8")
    with pytest.raises(UsageError, match=r"cannot read the config file .*file\.txt"):
        load_config(tmp_path, tmp_path / "file.txt" / "named.toml")
