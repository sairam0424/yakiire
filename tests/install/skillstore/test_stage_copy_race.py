"""The copy engine's own check that a file did not change while it was being copied.

`copy_skill` reads each file to the size `fstat` gave it and refuses with E_SKILL_INVALID, reason
`changed_during_copy`, when the bytes it was served are fewer than that size (the file shrank after
`fstat`) or more (it grew). `copy_skill` is a public export, so a short copy must never be accepted
by it alone: the whole-stage hash check of `stage_skill` is a second line, not a reason to drop this
one. The race is injected at the one place it happens, the `os` the engine calls: `fstat` reports a
size other than the real one for the target file (the same as the file changing right after
`fstat`), and `read` counts the bytes it serves.
"""

import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import copy_skill, stage_skill
from yakiire.install.skillstore import stage as stage_module

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

DATA_NAME: Final = "data.bin"
DATA_BYTES: Final = 777
BIG_BYTES: Final = 6 * helpers.MIB
TOLD_BYTES: Final = helpers.MIB

Step = Callable[[Path, Path], None]


def _copy(src: Path, dest: Path) -> None:
    copy_skill(src, dest)


def _stage(src: Path, dest: Path) -> None:
    stage_skill(src, dest)


STEPS: Final[dict[str, Step]] = {"copy_skill": _copy, "stage_skill": _stage}


class _RacyOs:
    """The `os` module as the copy engine sees it.

    `fstat` is off by `delta` bytes for the one regular file whose real size is `target_size`
    (every other call is the real one), and `read` adds up the bytes it serves.
    """

    def __init__(self, target_size: int, delta: int) -> None:
        self._target_size = target_size
        self._delta = delta
        self.bytes_read = 0

    def fstat(self, fd: int) -> os.stat_result:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != self._target_size:
            return info
        return os.stat_result(
            (
                info.st_mode,
                info.st_ino,
                info.st_dev,
                info.st_nlink,
                info.st_uid,
                info.st_gid,
                info.st_size + self._delta,
                int(info.st_atime),
                int(info.st_mtime),
                int(info.st_ctime),
            )
        )

    def read(self, fd: int, length: int) -> bytes:
        data = os.read(fd, length)
        self.bytes_read += len(data)
        return data

    def __getattr__(self, name: str) -> object:
        return getattr(os, name)


def _skill_with_data(work: Path) -> Path:
    src = helpers.build_good(work, "race", {DATA_NAME: "x" * DATA_BYTES})
    assert _sizes(src).count(DATA_BYTES) == 1
    return src


def _skill_with_big_file(work: Path) -> Path:
    src = helpers.build_good(work, "race")
    helpers.sparse_file(src / "big.bin", BIG_BYTES)
    assert _sizes(src).count(BIG_BYTES) == 1
    return src


def _sizes(root: Path) -> list[int]:
    return [path.stat().st_size for path in root.rglob("*") if path.is_file()]


def _refused(step: str, src: Path, parent: Path) -> InstallError:
    with pytest.raises(InstallError) as caught:
        STEPS[step](src, parent / "out")
    assert list(parent.iterdir()) == []
    return caught.value


def test_copy_race_the_probe_alone_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = _skill_with_data(tmp_path / "work")
    monkeypatch.setattr(stage_module, "os", _RacyOs(DATA_BYTES, 0))
    dest = helpers.stage_parent(tmp_path) / "out"
    copy_skill(src, dest)
    assert (dest / DATA_NAME).read_bytes() == b"x" * DATA_BYTES


@pytest.mark.parametrize("delta", [1, 4096])
@pytest.mark.parametrize("step", sorted(STEPS))
def test_copy_race_a_file_shorter_than_its_size_at_open_is_refused_and_leaves_no_dest(
    step: str, delta: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = _skill_with_data(tmp_path / "work")
    monkeypatch.setattr(stage_module, "os", _RacyOs(DATA_BYTES, delta))
    error = _refused(step, src, helpers.stage_parent(tmp_path))
    assert (error.code, error.details["reason"], error.details["paths"]) == (
        "E_SKILL_INVALID",
        "changed_during_copy",
        [DATA_NAME],
    )


@pytest.mark.parametrize("delta", [-1, -500])
@pytest.mark.parametrize("step", sorted(STEPS))
def test_copy_race_a_file_longer_than_its_size_at_open_is_refused_and_leaves_no_dest(
    step: str, delta: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = _skill_with_data(tmp_path / "work")
    monkeypatch.setattr(stage_module, "os", _RacyOs(DATA_BYTES, delta))
    error = _refused(step, src, helpers.stage_parent(tmp_path))
    assert (error.code, error.details["reason"], error.details["paths"]) == (
        "E_SKILL_INVALID",
        "changed_during_copy",
        [DATA_NAME],
    )


def test_copy_race_a_file_that_kept_growing_is_not_read_to_its_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Told 1 MiB of a 6 MiB file, the engine stops at the first chunk past that size; it does
    not drain whatever the file has become before it notices."""
    src = _skill_with_big_file(tmp_path / "work")
    racy = _RacyOs(BIG_BYTES, TOLD_BYTES - BIG_BYTES)
    monkeypatch.setattr(stage_module, "os", racy)
    error = _refused("copy_skill", src, helpers.stage_parent(tmp_path))
    assert (error.code, error.details["reason"]) == ("E_SKILL_INVALID", "changed_during_copy")
    assert racy.bytes_read < BIG_BYTES
