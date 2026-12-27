"""A malformed managed block of `.git/info/exclude` is never rewritten (S03 review jail-1, jail-4).

A BEGIN line without its END line, or a second BEGIN inside a block, used to make the rewrite drop
every later line: the user's own ignore rules were lost for good. Such a file is now refused with
reason `unterminated_block` and stays byte for byte, on install and on removal. The applier turns
that refusal, and an OSError of the writer, into a note, so the row of the folder is still recorded.
"""

import errno
import os
import shutil
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore.test_exclude_block import exclude_of, git, make_repo
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.test_apply import canonical, planned, run
from yakiire.install.apply_report import ApplyReport
from yakiire.install.errors import InstallError
from yakiire.install.seam import InstalledRow, OpResult
from yakiire.install.skillstore.exclude_block import (
    BEGIN_MARKER,
    END_MARKER,
    block_entries,
    write_exclude_block,
)

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = [
    pytest.mark.usefixtures("world", "write_audit"),
    pytest.mark.git,
    pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed"),
]

NAMES: Final = ("slugify",)
OLD: Final = "/.agents/skills/old/"
MINE: Final = (".env", "secrets/")
BROKEN: Final[dict[str, tuple[str, ...]]] = {
    "no-end": (BEGIN_MARKER, OLD, *MINE),
    "begin-inside-a-block": (BEGIN_MARKER, OLD, *MINE, BEGIN_MARKER, OLD, END_MARKER),
    "open-after-a-complete-block": (BEGIN_MARKER, OLD, END_MARKER, "*.log", BEGIN_MARKER, *MINE),
}


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


def put_lines(path: Path, lines: tuple[str, ...], eol: str = "\n") -> bytes:
    data = "".join(line + eol for line in lines).encode()
    path.write_bytes(data)
    return data


def only_result(report: ApplyReport) -> OpResult:
    (outcome,) = report.outcomes
    assert outcome.error is None and outcome.reason is None, outcome
    assert outcome.result is not None and outcome.result.ok, outcome
    return outcome.result


def rows_of(apply_world: aw.ApplyWorld) -> tuple[InstalledRow, ...]:
    return apply_world.db.store.installs(include_removed=False)


# --- the writer refuses a block it cannot bound ----------------------------------------------


@pytest.mark.parametrize("eol", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("names", [NAMES, ()], ids=["add", "remove"])
@pytest.mark.parametrize("lines", list(BROKEN.values()), ids=list(BROKEN))
def test_an_unterminated_block_is_refused_and_the_file_is_kept_byte_for_byte(
    tmp_path: Path, world: TempWorld, lines: tuple[str, ...], names: tuple[str, ...], eol: str
) -> None:
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    before = put_lines(path, lines, eol)
    listed = sorted(os.listdir(path.parent))
    with pytest.raises(InstallError) as caught:
        write_exclude_block(repo, names, home=world.home)
    assert caught.value.code == "E_PATH_ESCAPE"
    assert caught.value.details["reason"] == "unterminated_block"
    assert path.read_bytes() == before
    assert sorted(os.listdir(path.parent)) == listed


@pytest.mark.parametrize("blocks", [1, 2])
def test_complete_blocks_are_still_rewritten_and_removed(
    tmp_path: Path, world: TempWorld, blocks: int
) -> None:
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    block = (BEGIN_MARKER, OLD, END_MARKER)
    second = (*block, MINE[1]) if blocks == 2 else ()
    put_lines(path, ("*.log", *block, MINE[0], *second))
    user = ["*.log", *MINE[:blocks]]
    assert write_exclude_block(repo, NAMES, home=world.home).action == "written"
    assert path.read_text().splitlines() == [*user, BEGIN_MARKER, *block_entries(NAMES), END_MARKER]
    assert write_exclude_block(repo, (), home=world.home).action == "removed"
    assert path.read_text().splitlines() == user


# --- the applier records the row whatever the writer does ------------------------------------


def test_install_and_remove_keep_an_unterminated_file_and_carry_the_note(
    apply_world: aw.ApplyWorld,
) -> None:
    project = apply_world.roots.scope_root("project")
    git(project, "init", "-q")
    path = exclude_of(project / ".git")
    before = put_lines(path, BROKEN["no-end"])
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    placed = only_result(run(apply_world, ops, tokens, exclude_writer=None))
    assert "exclude-block-failed:E_PATH_ESCAPE" in placed.notes
    assert path.read_bytes() == before
    assert [row.skill for row in rows_of(apply_world)] == ["slugify"]
    remove = aw.skill_op(apply_world, "codex", "slugify", op="remove")
    removed = only_result(run(apply_world, [remove], {}, exclude_writer=None))
    assert "exclude-block-failed:E_PATH_ESCAPE" in removed.notes
    assert path.read_bytes() == before
    assert not canonical(apply_world, "slugify").exists()
    assert rows_of(apply_world) == ()


def test_an_os_error_of_the_writer_does_not_escape_apply_plan(apply_world: aw.ApplyWorld) -> None:
    failing = aw.new_recorder(OSError(errno.ENOSPC, "no space left on device"))
    ops, tokens = planned(apply_world, [("codex", "slugify")])
    placed = only_result(run(apply_world, ops, tokens, exclude_writer=failing))
    assert "exclude-block-failed:OSError" in placed.notes
    assert [row.skill for row in rows_of(apply_world)] == ["slugify"]
    remove = aw.skill_op(apply_world, "codex", "slugify", op="remove")
    removed = only_result(run(apply_world, [remove], {}, exclude_writer=failing))
    assert "exclude-block-failed:OSError" in removed.notes
    assert not canonical(apply_world, "slugify").exists()
    assert rows_of(apply_world) == ()
    assert len(failing.calls) == 2
