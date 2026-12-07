"""What the tree, discovery and stage tests share: links, pipes, and a recorder of what the code
under test asks the operating system about.

`record_os` swaps the `os` module inside the modules under test for a copy that notes every path it
is asked to list, stat, read a link of or resolve, then passes the call on to the real function.
Nothing is faked: a test uses it to show that a path outside the folder was never touched.
"""

import os
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.support.adversarial import fake_os

FILE_SYSTEM_CALLS = ("stat", "lstat", "scandir", "readlink")


def link(path: Path, target: str | Path) -> Path:
    """Make `path` a symbolic link to `target` (written exactly as given); returns `path`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(target, path)
    except OSError as error:
        pytest.skip(f"this platform cannot make a symbolic link: {error}")
    return path


def fifo(path: Path) -> Path:
    """Make `path` a named pipe, or skip the test where the platform has none."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if not hasattr(os, "mkfifo"):
        pytest.skip("this platform has no named pipes")
    os.mkfifo(path)
    return path


def _watching(function: Callable[..., Any], touched: list[str]) -> Callable[..., Any]:
    def watcher(path: str | bytes | os.PathLike[str], *args: Any, **kwargs: Any) -> Any:
        touched.append(os.fsdecode(path))
        return function(path, *args, **kwargs)

    return watcher


def record_os(monkeypatch: pytest.MonkeyPatch, *modules: types.ModuleType) -> list[str]:
    """Replace `os` in each module by one that records the path of every stat, lstat, scandir,
    readlink and realpath call. The returned list fills as the test runs."""
    touched: list[str] = []
    path_namespace = types.SimpleNamespace(
        **{name: getattr(os.path, name) for name in dir(os.path)}
    )
    path_namespace.realpath = _watching(os.path.realpath, touched)
    overrides = {name: _watching(getattr(os, name), touched) for name in FILE_SYSTEM_CALLS}
    patched = fake_os(path=path_namespace, **overrides)
    for module in modules:
        monkeypatch.setattr(module, "os", patched)
    return touched


def touched_under(touched: list[str], folder: Path) -> list[str]:
    """The recorded paths that are `folder` or lie below it."""
    base = str(folder)
    return [path for path in touched if path == base or path.startswith(base + os.sep)]
