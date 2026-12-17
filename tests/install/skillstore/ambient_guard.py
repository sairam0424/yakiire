"""The ambient guard: library code that reads the real process state fails under the temp world.

`default_roots` and `core.config.home_dir` read the real home, the cwd, TMPDIR and the
environment. Under `world` every `yakiire.*` module that holds one of them (the defining module
and every `from x import y` copy) gets a guard that raises unless the test opts in with
`ambient_allowed()`, so an un-injected library call cannot hide behind the harness variables.
"""

import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from types import ModuleType
from typing import Any, Final

import pytest

from yakiire.core import config as config_module
from yakiire.install import roots as roots_module

ORIGINALS: Final[dict[str, Callable[..., object]]] = {
    "default_roots": roots_module.default_roots,
    "home_dir": config_module.home_dir,
}
_OPT_IN: Final[list[int]] = [0]


class AmbientAccessError(AssertionError):
    """A library call read the real process state instead of an injected Roots."""


@contextmanager
def ambient_allowed() -> Iterator[None]:
    """Let the guarded functions reach the real ones inside the block (a test that checks them)."""
    _OPT_IN[0] += 1
    try:
        yield
    finally:
        _OPT_IN[0] -= 1


class _Guard:
    def __init__(self, name: str, original: Callable[..., object]) -> None:
        self._name = name
        self._original = original

    def __call__(self, *args: Any, **kwargs: Any) -> object:
        if _OPT_IN[0] <= 0:
            raise AmbientAccessError(
                f"{self._name}() read the real process state under the temp world: "
                "pass an injected Roots, or wrap the call in ambient_allowed()"
            )
        return self._original(*args, **kwargs)


def _holders() -> Iterator[tuple[ModuleType, str, Callable[..., object]]]:
    for module_name, module in list(sys.modules.items()):
        if module is None or not module_name.startswith("yakiire"):
            continue
        for name, original in ORIGINALS.items():
            if getattr(module, name, None) is original:
                yield module, name, original


def guard_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace every copy of the guarded functions in the library with a guard (undone later)."""
    for module, name, original in list(_holders()):
        monkeypatch.setattr(module, name, _Guard(name, original))
