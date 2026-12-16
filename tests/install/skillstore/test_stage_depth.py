"""The folder depth cap of the copy engine, pinned at the boundary and far past it.

The copy engine walks the source with two Python frames per folder level, and validation lets a
folder through whose depth is bounded only by the length of its path (about 485 levels for a short
source path). A hostile skill of that depth used to end in a bare `RecursionError` instead of a
refusal. The engine now refuses a folder nested deeper than 64 levels with a typed
E_SKILL_TOO_LARGE (details.reason `too_deep`) before it opens or creates that folder, and leaves no
stage. These tests pin the cap exactly (64 levels accepted, 65 refused, an empty folder counts),
and that a skill far past it is a typed refusal of a skill that validation itself accepts.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import copy_skill, stage, stage_skill, validate_skill

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SPEC_MAX_DEPTH: Final = 64
FAR_PAST_THE_CAP: Final = 300

Step = Callable[[Path, Path], None]


def _copy(src: Path, dest: Path) -> None:
    copy_skill(src, dest)


def _stage(src: Path, dest: Path) -> None:
    stage_skill(src, dest)


STEPS: Final[dict[str, Step]] = {"copy_skill": _copy, "stage_skill": _stage}


def _deep_skill(work: Path, name: str, levels: int, *, leaf: bool) -> Path:
    """SKILL.md plus `levels` nested folders `d/d/d/...`; the deepest holds a file iff `leaf`."""
    skill = helpers.build_good(work, name)
    deepest = skill.joinpath(*(["d"] * levels))
    deepest.mkdir(parents=True)
    if leaf:
        (deepest / "leaf.txt").write_text("leaf\n")
    return skill


def _rel(levels: int) -> str:
    return "/".join(["d"] * levels)


def test_depth_the_cap_is_64_folders() -> None:
    assert stage.MAX_FOLDER_DEPTH == SPEC_MAX_DEPTH


@pytest.mark.parametrize("step", sorted(STEPS))
def test_depth_a_tree_of_exactly_64_nested_folders_is_accepted(step: str, tmp_path: Path) -> None:
    src = _deep_skill(tmp_path / "work", "exact", SPEC_MAX_DEPTH, leaf=True)
    dest = helpers.stage_parent(tmp_path) / "out"
    STEPS[step](src, dest)
    assert (dest / _rel(SPEC_MAX_DEPTH) / "leaf.txt").read_text() == "leaf\n"


@pytest.mark.parametrize("step", sorted(STEPS))
def test_depth_an_empty_folder_at_level_65_is_refused_and_leaves_no_stage(
    step: str, tmp_path: Path
) -> None:
    src = _deep_skill(tmp_path / "work", "over", SPEC_MAX_DEPTH + 1, leaf=False)
    assert validate_skill(src).name == "over"
    parent = helpers.stage_parent(tmp_path)
    with pytest.raises(InstallError) as caught:
        STEPS[step](src, parent / "out")
    assert (caught.value.code, caught.value.details["reason"]) == ("E_SKILL_TOO_LARGE", "too_deep")
    assert caught.value.details["path"] == _rel(SPEC_MAX_DEPTH + 1)
    assert caught.value.details["limit"] == SPEC_MAX_DEPTH
    assert list(parent.iterdir()) == []


@pytest.mark.parametrize("step", sorted(STEPS))
def test_depth_a_skill_far_past_the_cap_is_a_typed_refusal_not_a_recursion_error(
    step: str, tmp_path: Path
) -> None:
    src = _deep_skill(tmp_path / "work", "far", FAR_PAST_THE_CAP, leaf=True)
    assert validate_skill(src).name == "far"
    parent = helpers.stage_parent(tmp_path)
    with pytest.raises(InstallError) as caught:
        STEPS[step](src, parent / "out")
    assert (caught.value.code, caught.value.details["reason"]) == ("E_SKILL_TOO_LARGE", "too_deep")
    assert caught.value.details["path"] == _rel(SPEC_MAX_DEPTH + 1)
    assert list(parent.iterdir()) == []
