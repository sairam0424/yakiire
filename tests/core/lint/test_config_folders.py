"""The folders `yakiire-lint.toml` is looked for in: the path itself when it is a folder, else its
folder, then each parent up to the root.

A file or a missing path is never asked for a config file of its own (`SKILL.md/yakiire-lint.toml`):
its folder is the first one looked in. `load_config` cannot show the difference (the disk answers
"not a folder" and the search goes on), so the helper is called directly.
"""

from pathlib import Path

from yakiire.core.lint.config import _folders_up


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
