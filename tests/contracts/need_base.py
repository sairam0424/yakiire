"""The skips of the guards that read git: the diff base of a checkout, or a skip that says why not.

`need_base` is what IC-20 and the static guards call before they diff: with a base it returns it
(the guards put `DiffBase.label` in their assertion messages), with none (git missing, no
repository, a shallow or foreign checkout with none of `origin/main`, `main` or the tag) it skips
and prints what was missing. `need_main_base` is for the readings of A2 to A4 that are written
against `main` and mean nothing against the tag.
"""

from pathlib import Path

import pytest

from tests.contracts.diff_base import DiffBase, resolve_diff_base


def need_base(repo: Path) -> DiffBase:
    resolution = resolve_diff_base(repo)
    if resolution.base is None:
        pytest.skip(resolution.reason)
    return resolution.base


def need_main_base(repo: Path) -> DiffBase:
    base = need_base(repo)
    if not base.is_main:
        pytest.skip(f"A2 to A4 are read against main, and the diff base is {base.label}")
    return base
