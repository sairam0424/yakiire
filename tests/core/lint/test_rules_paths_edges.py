"""The edges of `locate` and `locate_directory` that a lookup the system refuses leaves (S01 5.4).

The folder of the skill is a folder without anyone asking the file system, as it is a file or a
folder for `locate`; and an error of the operating system while the folder holding a path is
resolved means that nothing can be there, so the answer is `absent` and never an exception.
"""

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any, NoReturn

import pytest

from yakiire.core.lint.rules.paths import Resolved, locate, locate_directory, resolve


def _refuse(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> NoReturn:
    raise PermissionError(13, "refused", os.fspath(path))


def test_the_skill_folder_is_a_folder_without_any_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []
    real_stat, real_lstat = os.stat, os.lstat

    def stat_spy(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        asked.append(os.fspath(path))
        return real_stat(path, *args, **kwargs)

    def lstat_spy(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        asked.append(os.fspath(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat_spy)
    monkeypatch.setattr(os, "lstat", lstat_spy)
    gone = tmp_path / "does-not-exist"
    assert locate_directory(gone, resolve(".")) == "present"
    assert locate_directory(gone, Resolved(".", outside=False)) == "present"
    assert asked == []


@pytest.mark.parametrize("function", [locate, locate_directory], ids=["locate", "directory"])
def test_a_refusal_of_the_system_while_the_path_is_resolved_is_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    function: Callable[[Path, Resolved], str],
) -> None:
    (tmp_path / "evals").mkdir()
    monkeypatch.setattr(os.path, "realpath", _refuse)
    assert function(tmp_path, resolve("evals")) == "absent"
