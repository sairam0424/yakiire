"""Clean the ambient git and YAKIIRE_* variables out of the process of a git test (LENS-7).

A developer shell or a CI job can carry `GIT_DIR`, `GIT_INDEX_FILE`, `GIT_WORK_TREE` or any
`YAKIIRE_*` variable; a test that starts git in a throwaway repository must not see them. Every
temporary-repository helper of this folder passes an explicit environment, and this module is the
second line of defence for the code under test, which reads the real environment.

- `clean_ambient` removes those names from a mutable mapping and returns the names it removed,
  sorted, so a caller (or a test) can see what was there.
- `scrub` applies it to `os.environ` through `monkeypatch.delenv`, so the process is restored at
  the end of the test.
- `clean_git_env` is the function-scoped pytest fixture over `scrub`. `conftest.py` is a judge
  file the guards refuse, so a test module binds it itself:

      clean_git_env = m3env.clean_git_env
      pytestmark = pytest.mark.usefixtures("no_network", "clean_git_env")
"""

import os
from collections.abc import MutableMapping
from typing import Final

import pytest

__all__ = ["AMBIENT_GIT_NAMES", "AMBIENT_PREFIX", "clean_ambient", "clean_git_env", "scrub"]

AMBIENT_GIT_NAMES: Final = ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE")
AMBIENT_PREFIX: Final = "YAKIIRE_"


def clean_ambient(environ: MutableMapping[str, str]) -> tuple[str, ...]:
    """Remove the ambient git names and every `YAKIIRE_*` name from `environ`; return them."""
    removed = tuple(
        sorted(
            name for name in environ if name in AMBIENT_GIT_NAMES or name.startswith(AMBIENT_PREFIX)
        )
    )
    for name in removed:
        del environ[name]
    return removed


def scrub(monkeypatch: pytest.MonkeyPatch) -> tuple[str, ...]:
    """`clean_ambient` for `os.environ`, undone when the test ends; returns the removed names."""
    names = clean_ambient(dict(os.environ))
    for name in names:
        monkeypatch.delenv(name, raising=False)
    return names


@pytest.fixture
def clean_git_env(monkeypatch: pytest.MonkeyPatch) -> tuple[str, ...]:
    """The names `scrub` removed for this test (usually none)."""
    return scrub(monkeypatch)
