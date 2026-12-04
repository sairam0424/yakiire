"""What the walk does when the operating system refuses it something (S01 5.2).

A refusal is never swallowed and never turns into a different error: whichever call the system
refuses, the person who runs the lint reads `cannot read <path>: <what the system said>` (a
SkillIOError, exit 2). The calls are the look at the path given, the question whether an entry is
a folder, the read of a link, and the look at a plugin manifest. Each test makes exactly one of
them fail and lets everything else run for real.
"""

import errno
import os
from contextlib import nullcontext
from pathlib import Path
from typing import Any, NoReturn

import pytest

import yakiire.core.skillfmt.discovery as discovery_module
from tests.core.skillfmt.link_graph_helpers import make_repo, make_skills
from tests.core.skillfmt.walk_helpers import link
from tests.support.adversarial import fake_os
from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills
from yakiire.core.skillfmt.errors import SkillIOError

REASON = os.strerror(errno.EACCES)


def _refusal(path: str | os.PathLike[str]) -> PermissionError:
    return PermissionError(errno.EACCES, REASON, os.fsdecode(path))


class _EntryThatCannotSay:
    """A directory entry like the real one, except that it will not say whether it is a folder."""

    def __init__(self, real: os.DirEntry[str]) -> None:
        self._real = real

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def is_dir(self, *, follow_symlinks: bool = True) -> NoReturn:
        raise _refusal(self._real.path)


def _scandir_of_entries_that_cannot_say(path: str) -> Any:
    with os.scandir(path) as scanner:
        entries = [_EntryThatCannotSay(entry) for entry in scanner]
    return nullcontext(iter(entries))


def test_a_path_the_system_will_not_look_at_is_a_read_error_with_the_words_of_the_system(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)

    def stat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> NoReturn:
        raise _refusal(path)

    monkeypatch.setattr(discovery_module, "os", fake_os(stat=stat))
    with pytest.raises(SkillIOError) as caught:
        discover_skills(repo)
    assert (caught.value.path, caught.value.reason) == (str(repo), REASON)


def test_an_entry_that_cannot_be_asked_whether_it_is_a_folder_is_a_read_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    (repo / "sub").mkdir()
    monkeypatch.setattr(
        discovery_module, "os", fake_os(scandir=_scandir_of_entries_that_cannot_say)
    )
    with pytest.raises(SkillIOError) as caught:
        discover_skills(repo)
    assert (caught.value.path, caught.value.reason) == (
        os.path.join(os.path.realpath(repo), "sub"),
        REASON,
    )


def test_a_link_the_system_will_not_read_is_a_read_error_naming_the_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    make_skills(repo, "store/x")
    link(repo / "skills" / "x", "../store/x")

    def readlink(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> NoReturn:
        raise _refusal(path)

    monkeypatch.setattr(discovery_module, "os", fake_os(readlink=readlink))
    with pytest.raises(SkillIOError) as caught:
        discover_skills(repo)
    assert (caught.value.path, caught.value.reason) == (
        os.path.join(os.path.realpath(repo), "skills", "x"),
        REASON,
    )


def test_a_manifest_the_system_will_not_look_at_is_a_read_error_naming_the_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_tree(tmp_path / "plug", {".claude-plugin/plugin.json": b"{}"})
    real_lstat = os.lstat

    def lstat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        if os.fsdecode(path).endswith("plugin.json"):
            raise _refusal(path)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(discovery_module, "os", fake_os(lstat=lstat))
    with pytest.raises(SkillIOError) as caught:
        discover_skills(root)
    assert (caught.value.path, caught.value.reason) == (
        os.path.join(os.path.realpath(root), ".claude-plugin", "plugin.json"),
        REASON,
    )


def test_a_folder_the_system_will_not_list_is_named_the_way_it_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_repo(tmp_path)
    monkeypatch.chdir(tmp_path)

    def scandir(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> NoReturn:
        raise _refusal(path)

    monkeypatch.setattr(discovery_module, "os", fake_os(scandir=scandir))
    with pytest.raises(SkillIOError) as caught:
        discover_skills(Path("repo"))
    assert (caught.value.path, caught.value.reason) == ("repo", REASON)


def test_a_manifest_the_system_will_not_look_at_is_named_by_its_real_path_whatever_the_given_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_tree(tmp_path / "plug", {".claude-plugin/plugin.json": b"{}"})
    monkeypatch.chdir(tmp_path)
    real_lstat = os.lstat

    def lstat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        if os.fsdecode(path).endswith("plugin.json"):
            raise _refusal(path)
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(discovery_module, "os", fake_os(lstat=lstat))
    with pytest.raises(SkillIOError) as caught:
        discover_skills(Path("plug"))
    assert caught.value.path == os.path.join(
        os.path.realpath(tmp_path / "plug"), ".claude-plugin", "plugin.json"
    )
