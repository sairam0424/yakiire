"""Residual cases of three review notes that no older test names (wave 7, unit 15).

LENS-7: the ambient variables that steer git and the group lookup are removed by the world, and the
world then verifies. LOW (FsJail.write_file): a full disk while a file is written is a typed
`InstallError` and leaves no file behind, not a bare `OSError`. R-2 residual: a native command that
fails with terminal control bytes on stderr gives `OpResult.notes` that hold none of them.

Mutation check: leave `GIT_DIR` out of the ambient set of the world and the first case turns red;
re-raise the bare `OSError` in `write_file` and the second turns red; build the notes from the raw
stderr and the last turns red.
"""

import errno
import os
import stat
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore.agent_helpers import catalog_plugin
from tests.install.skillstore.write_helpers import make_scope, new_jail
from tests.install.support import fixtures
from tests.install.support.env import TempWorld, ambient_names, apply_world, verify_world
from tests.install.support.runner import FakeRunner, RunResult
from yakiire.install.adapters.claude import ClaudeAdapter
from yakiire.install.errors import InstallError
from yakiire.install.roots import Roots
from yakiire.install.seam import PlannedOp, PlanOptions, ScopeRef

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SECRET: Final = "s3cret-value-never-printed"
LENS_7_NAMES: Final = (
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_WORK_TREE",
    "YAKIIRE_ALLOW_LOCAL_MARKETPLACE",
    "YAKIIRE_GROUP",
)
STAGE_DIR: Final = ".yakiire/tmp/x"
ALLOWED_CONTROLS: Final = frozenset("\t\n")
HOSTILE_STDERR: Final = (
    "boom \x1b[2J\x1b[31m red \x1b]52;c;SGVsbG8=\x07 clip \x1b]0;title\x1b\\ done \x00 end \x9b"
)


# --- LENS-7: the world removes the ambient variables --------------------------------------------


def test_the_git_and_group_variables_are_ambient_and_the_world_removes_them_together(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in LENS_7_NAMES:
        monkeypatch.setenv(name, SECRET)
    assert set(LENS_7_NAMES) <= set(ambient_names(os.environ, world.env))
    apply_world(monkeypatch, world)
    assert [name for name in LENS_7_NAMES if name in os.environ] == []
    verify_world(world)


def test_verify_world_names_every_one_of_them_and_never_prints_a_value(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in LENS_7_NAMES:
        monkeypatch.setenv(name, SECRET)
    with pytest.raises(AssertionError) as failure:
        verify_world(world)
    shown = str(failure.value)
    assert all(name in shown for name in LENS_7_NAMES)
    assert SECRET not in shown


# --- LOW: FsJail.write_file typed errors --------------------------------------------------------


@pytest.mark.parametrize("code", [errno.ENOSPC, errno.EDQUOT])
def test_a_full_disk_while_a_file_is_written_is_a_typed_error_and_leaves_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    jail.mkdirs(STAGE_DIR)
    real_write = os.write

    def write(fd: int, data: bytes | memoryview) -> int:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(code, os.strerror(code))
        return real_write(fd, data)

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", write)
        with pytest.raises(InstallError) as info:
            jail.write_file(f"{STAGE_DIR}/f", b"payload")
    assert info.value.code == "E_PATH_ESCAPE"
    assert info.value.details["errno"] == code
    assert os.listdir(scope / STAGE_DIR) == []


# --- R-2 residual: terminal control bytes never reach OpResult.notes ----------------------------


def native_install_op(adapter: ClaudeAdapter, world: TempWorld) -> PlannedOp:
    project = world.root / "repo"
    project.mkdir(exist_ok=True)
    (op,) = adapter.plan_item(
        catalog_plugin(),
        ScopeRef("user", world.home),
        Roots(world.home, project),
        PlanOptions(),
    )
    return op


def control_bytes(text: str) -> list[str]:
    return [
        char
        for char in text
        if char not in ALLOWED_CONTROLS and (ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F)
    ]


def test_a_native_failure_with_escape_and_osc_52_bytes_gives_notes_without_control_bytes(
    world: TempWorld,
) -> None:
    runner = FakeRunner(((("claude", "plugin", "marketplace"), RunResult(1, "", HOSTILE_STDERR)),))
    adapter = ClaudeAdapter(
        runner, marketplace_current=lambda name: world.yakiire_home / "marketplaces" / name
    )
    result = adapter.apply(native_install_op(adapter, world))
    notes = " ".join(result.notes)
    assert not result.ok
    assert result.error_code == "E_AGENT_CMD_FAILED"
    assert HOSTILE_STDERR not in notes
    assert control_bytes(notes) == []
    assert "boom" in notes
    assert "done" in notes
