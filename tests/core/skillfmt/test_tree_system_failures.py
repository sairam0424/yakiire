"""What the tree walk does when the operating system refuses it an entry (S01 7).

Beside the listing of a folder (pinned in `test_tree_io_failure`), the walk asks the system two more
things about each entry: its kind and size, and, for a link, the text written in it. A refusal of
either is never swallowed: the person who runs the lint reads `cannot read <path>: <what the
system said>` (a SkillIOError), with the path of the entry.
"""

import errno
import os
from contextlib import nullcontext
from pathlib import Path
from typing import Any, NoReturn

import pytest

import yakiire.core.skillfmt.tree as tree_module
from tests.core.skillfmt.walk_helpers import link
from tests.support.adversarial import fake_os
from tests.support.trees import write_tree
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.tree import build_tree

REASON = os.strerror(errno.EACCES)


def _refusal(path: str | os.PathLike[str]) -> PermissionError:
    return PermissionError(errno.EACCES, REASON, os.fsdecode(path))


class _EntryThatCannotBeStatted:
    """A directory entry like the real one, except that it will not say what kind it is."""

    def __init__(self, real: os.DirEntry[str]) -> None:
        self._real = real

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def stat(self, *, follow_symlinks: bool = True) -> NoReturn:
        raise _refusal(self._real.path)


def _scandir_of_entries_that_cannot_be_statted(path: str) -> Any:
    with os.scandir(path) as scanner:
        entries = [_EntryThatCannotBeStatted(entry) for entry in scanner]
    return nullcontext(iter(entries))


def test_an_entry_the_system_will_not_describe_is_a_read_error_naming_the_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = write_tree(tmp_path / "skill", {"SKILL.md": b"x"})
    monkeypatch.setattr(
        tree_module, "os", fake_os(scandir=_scandir_of_entries_that_cannot_be_statted)
    )
    with pytest.raises(SkillIOError) as caught:
        build_tree(skill)
    assert (caught.value.path, caught.value.reason) == (
        os.path.join(os.path.realpath(skill), "SKILL.md"),
        REASON,
    )


def test_a_link_the_system_will_not_read_is_a_read_error_naming_the_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = write_tree(tmp_path / "skill", {"SKILL.md": b"x"})
    link(skill / "ref", "SKILL.md")

    def readlink(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> NoReturn:
        raise _refusal(path)

    monkeypatch.setattr(tree_module, "os", fake_os(readlink=readlink))
    with pytest.raises(SkillIOError) as caught:
        build_tree(skill)
    assert (caught.value.path, caught.value.reason) == (
        os.path.join(os.path.realpath(skill), "ref"),
        REASON,
    )
