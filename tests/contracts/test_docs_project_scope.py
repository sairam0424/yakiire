"""The README paragraph about project scope: what it says is written there, and when."""

from pathlib import Path
from typing import Final

_README: Final = Path(__file__).resolve().parents[2] / "README.md"


def _paragraph() -> str:
    lines = _README.read_text(encoding="utf-8").splitlines()
    (found,) = [line for line in lines if line.startswith("In project scope (`--scope p")]
    return found


def test_the_paragraph_names_the_kept_copy_of_a_changed_skill() -> None:
    assert (
        "the other lines of the file are kept and no `.gitignore` of yours is changed."
        in _paragraph()
    )
    assert (
        "When a `skill remove`, a `plugin remove` or `install --prune` takes away a skill folder "
        "that you changed, "
        "yakiire moves it to `.yakiire/removed/` in the project folder instead of deleting it, "
        "and writes a `.gitignore` of `*` there if there is none, so that git does not list the "
        "copy." in _paragraph()
    )


def test_the_paragraph_says_that_only_the_block_needs_a_git_repository() -> None:
    assert _paragraph().endswith(
        "A run in user scope and a `--dry-run` neither run git in your project's repository nor "
        "write there. A run that changes nothing in the project runs no git there, and writes "
        "nothing there except, at most, `.yakiire/lock.json`. Outside a git repository no block "
        "is written."
    )


def test_the_paragraph_names_both_lock_json_files() -> None:
    assert (
        "`install`, `plugin add`, `plugin remove`, `skill add`, `skill remove` and `agent run` "
        "also write `.yakiire/lock.json` at the root of the repository; `lock.json` in the state "
        "folder is for user-scope installs (next paragraph)."
    ) in _paragraph()


def test_the_paragraph_says_where_sync_writes_right_after_the_files_it_writes() -> None:
    assert (
        "they stay after a removal. `sync` does this in the project folder recorded for the item, "
        "wherever you run it from. When a `skill remove`, a `plugin remove` or `install --prune` "
    ) in _paragraph()
    assert "does not list the copy. After a removal the block lists " in _paragraph()
