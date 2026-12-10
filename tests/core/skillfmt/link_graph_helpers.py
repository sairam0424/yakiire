"""What the link-graph discovery tests share: a repository to build in, a counter of the folders
the walk lists, and the graphs that an attacker draws to make a walk run for ever or for long.

`scandir_log` swaps `os` in the module under test for a copy that notes the folder of every
`scandir` call and then passes the call on. The walk lists a folder once per visit, so the number
of calls is the amount of work done, and a test bounds the work by that count (never by time).
"""

import os
import types
from pathlib import Path
from typing import Any, Self

import pytest

from tests.core.skillfmt.walk_helpers import link
from tests.support.adversarial import fake_os
from tests.support.trees import write_tree

SKILL = b"---\nname: x\ndescription: Use when testing.\n---\n"
LOWERED_CEILING = 400  # a walk that never ends would stop here instead of after 200,000 entries


def make_repo(tmp_path: Path) -> Path:
    """A folder `repo` below `tmp_path` that is marked as a repository."""
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    return repo


def make_skills(base: Path, *rels: str) -> None:
    """Each folder `base/rel` becomes a skill (it gets a skill file)."""
    for rel in rels:
        write_tree(base / rel, {"SKILL.md": SKILL})


def scandir_log(monkeypatch: pytest.MonkeyPatch, module: types.ModuleType) -> list[str]:
    """Replace `os` in `module` by one that records every folder it is asked to list.

    The returned list fills as the test runs. Nothing is faked: the call goes on to the real one.
    """
    listed: list[str] = []
    real_scandir = os.scandir

    def watcher(path: str | bytes | os.PathLike[str], *args: Any, **kwargs: Any) -> Any:
        listed.append(os.fsdecode(path))
        return real_scandir(path, *args, **kwargs)

    monkeypatch.setattr(module, "os", fake_os(scandir=watcher))
    return listed


def link_chain(repo: Path, length: int) -> None:
    """A chain of `length` folders below `node_modules` (which the walk itself never enters), each
    holding a link named `skills` to the next one, and a skill in the last one.

    `entry/skills` is a link named `skills` to the first folder, so the walk reaches the chain
    through exactly one link, and each folder of the chain is one more link on the way down.
    """
    for number in range(length - 1):
        link(repo / "node_modules" / f"c{number}" / "skills", f"../c{number + 1}")
    make_skills(repo / "node_modules" / f"c{length - 1}", "deep")
    link(repo / "entry" / "skills", "../node_modules/c0")


class _CountedListing:
    """The entries of a folder in name order, counting how many the walk pulled out."""

    def __init__(self, entries: list[os.DirEntry[str]], pulls: list[int]) -> None:
        self._entries = sorted(entries, key=lambda entry: entry.name)
        self._pulls = pulls
        self._taken = 0

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._pulls.append(self._taken)

    def __iter__(self) -> Self:
        return self

    def __next__(self) -> os.DirEntry[str]:
        if self._taken >= len(self._entries):
            raise StopIteration
        self._taken += 1
        return self._entries[self._taken - 1]


def pull_log(monkeypatch: pytest.MonkeyPatch, module: types.ModuleType) -> list[int]:
    """Replace `os` in `module` by one that lists each folder in name order and records, per
    folder, how many entries the code pulled out of the listing (a folder is recorded when the
    code is done with its listing). The returned list fills as the test runs."""
    pulls: list[int] = []
    real_scandir = os.scandir

    def counted(path: str | os.PathLike[str]) -> _CountedListing:
        with real_scandir(path) as scanner:
            return _CountedListing(list(scanner), pulls)

    monkeypatch.setattr(module, "os", fake_os(scandir=counted))
    return pulls
