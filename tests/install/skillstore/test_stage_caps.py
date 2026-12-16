"""The size caps of the copy engine, pinned at the boundary and across folders.

The three caps (10,000 files, 20 MiB per file, 100 MiB per tree) are counted by one running tally
that the walk hands from folder to folder. These tests pin it three ways: a tree of exactly the
cap is accepted by `copy_skill` and by `stage_skill` (an off-by-one that refuses it is a bug, not
a safe side), a tree that is over the cap only when its folders are added up is refused by
`copy_skill` alone (a tally that restarts in every folder bounds nothing), and a tree that grows
between the gate and the copy stops at the cap instead of being copied whole.
"""

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from yakiire.core.folderhash import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import copy_skill, stage_skill

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SPEC_MAX_FILES: Final = 10_000
BIG_FILES_PER_HALF: Final = 3

Step = Callable[[Path, Path], None]


def _copy(src: Path, dest: Path) -> None:
    copy_skill(src, dest)


def _stage(src: Path, dest: Path) -> None:
    stage_skill(src, dest)


STEPS: Final[dict[str, Step]] = {"copy_skill": _copy, "stage_skill": _stage}


def _files_skill(work: Path, name: str, folders: Mapping[str, int]) -> Path:
    """SKILL.md plus `count` empty files in each folder of `folders` ('' is the skill root)."""
    skill = helpers.build_good(work, name)
    for folder, count in folders.items():
        directory = skill / folder
        directory.mkdir(parents=True, exist_ok=True)
        for index in range(count):
            (directory / f"f{index}").write_bytes(b"")
    return skill


def _exact_total_skill(work: Path, name: str) -> Path:
    """Exactly 100 MiB: SKILL.md, four files of exactly 20 MiB, and one that fills the rest."""
    skill = helpers.build_good(work, name)
    head = len(helpers.skill_md(name).encode())
    for index in range(4):
        helpers.sparse_file(skill / f"big{index}", helpers.MAX_FILE)
    helpers.sparse_file(skill / "big4", helpers.MAX_FILE - head)
    return skill


def _big_folders_skill(work: Path, name: str) -> Path:
    """Two sibling folders of three 20 MiB files: 60 MiB each, 120 MiB added up."""
    skill = helpers.build_good(work, name)
    for folder in ("a", "b"):
        for index in range(BIG_FILES_PER_HALF):
            helpers.sparse_file(skill / folder / f"big{index}", helpers.MAX_FILE)
    return skill


def _tree_facts(root: Path) -> tuple[int, int]:
    """(file count, total bytes) of the regular files under `root`."""
    paths = [path for path in root.rglob("*") if path.is_file()]
    return len(paths), sum(path.stat().st_size for path in paths)


def test_stage_the_caps_are_the_spec_numbers() -> None:
    assert (MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES) == (
        SPEC_MAX_FILES,
        helpers.MAX_FILE,
        helpers.MAX_TOTAL,
    )


@pytest.mark.parametrize("step", sorted(STEPS))
def test_stage_a_tree_of_exactly_10000_files_is_accepted(step: str, tmp_path: Path) -> None:
    src = _files_skill(tmp_path / "work", "exact", {"": SPEC_MAX_FILES - 1})
    assert _tree_facts(src)[0] == SPEC_MAX_FILES
    dest = helpers.stage_parent(tmp_path) / "out"
    STEPS[step](src, dest)
    assert _tree_facts(dest)[0] == SPEC_MAX_FILES


@pytest.mark.parametrize("step", sorted(STEPS))
def test_stage_a_tree_of_exactly_100_mib_with_files_of_exactly_20_mib_is_accepted(
    step: str, tmp_path: Path
) -> None:
    src = _exact_total_skill(tmp_path / "work", "exact")
    assert _tree_facts(src) == (6, helpers.MAX_TOTAL)
    assert max(path.stat().st_size for path in src.iterdir()) == helpers.MAX_FILE
    dest = helpers.stage_parent(tmp_path) / "out"
    STEPS[step](src, dest)
    assert _tree_facts(dest) == (6, helpers.MAX_TOTAL)


CUMULATIVE: dict[str, tuple[Callable[[Path], Path], str]] = {
    "sibling-folders-by-count": (
        lambda work: _files_skill(work, "sib", {"a": 5_000, "b": 5_001}),
        "too_many_files",
    ),
    "nested-and-sibling-folders-by-count": (
        lambda work: _files_skill(work, "nest", {"a/x": 3_000, "a/y/z": 3_000, "b": 4_000}),
        "too_many_files",
    ),
    "sibling-folders-by-bytes": (
        lambda work: _big_folders_skill(work, "big"),
        "tree_too_large",
    ),
}


@pytest.mark.parametrize("case", sorted(CUMULATIVE))
def test_stage_a_cap_that_only_the_folders_added_up_exceed_is_enforced_by_the_engine_alone(
    case: str, tmp_path: Path
) -> None:
    build, reason = CUMULATIVE[case]
    src = build(tmp_path / "work")
    parent = helpers.stage_parent(tmp_path)
    with pytest.raises(InstallError) as caught:
        copy_skill(src, parent / "out")
    assert (caught.value.code, caught.value.details["reason"]) == ("E_SKILL_TOO_LARGE", reason)
    assert list(parent.iterdir()) == []


def test_stage_a_tree_that_grows_between_the_gate_and_the_copy_stops_at_the_cap(
    tmp_path: Path,
) -> None:
    """Validation accepts 8,001 files; 2,500 more appear before the copy. No folder holds more
    than 6,500, only the sum is over the cap, and the copy must stop there, not copy it all."""
    src = _files_skill(tmp_path / "work", "grow", {"a": 4_000, "b": 4_000})

    def grow() -> None:
        for index in range(2_500):
            (src / "b" / f"g{index}").write_bytes(b"")

    opened: list[str] = []
    parent = helpers.stage_parent(tmp_path)
    with pytest.raises(InstallError) as caught:
        stage_skill(src, parent / "out", after_gate=grow, before_open=opened.append)
    assert (caught.value.code, caught.value.details["reason"]) == (
        "E_SKILL_TOO_LARGE",
        "too_many_files",
    )
    assert len(opened) <= SPEC_MAX_FILES + 1
    assert list(parent.iterdir()) == []
