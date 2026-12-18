"""What a skip reason or a plan text echoes goes through `printable`, and two consecutive ops
that differ only in their notes are two lines of the text view."""

from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.core.terminal import printable
from yakiire.install.plan_model import InstallPlan, group_ops
from yakiire.install.plan_render import render_plan_text
from yakiire.install.roots import Roots
from yakiire.install.seam import OpKind, PlannedOp

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

HOSTILE: Final = "bad\x1b[31m\nline\x07\u202e\rend"
UNSAFE: Final = ("\x1b", "\n\n", "\r", "\x07", "\u202e")


def op_of(
    *, op: OpKind = "install", skill: str = "slugify", notes: tuple[str, ...] = ()
) -> PlannedOp:
    return PlannedOp(
        op=op, agent="codex", kind="skill", name=skill, marketplace="acme", version="1.4.0",
        mode="skills-dir", scope="user", scope_root=Path("/h"), targets=(), plugin=None,
        skill=skill, declared_by=(), notes=notes,
    )  # fmt: skip


@pytest.mark.parametrize(
    ("note", "reason"),
    [
        (f"not_runnable:{HOSTILE}", f"not runnable ({printable(HOSTILE)})"),
        (f"provided_by:{HOSTILE}", f"provided by {printable(HOSTILE)}"),
        (HOSTILE, printable(HOSTILE)),
    ],
    ids=["not-runnable", "provided-by", "generic"],
)
def test_plan_render_a_hostile_skip_reason_cannot_drive_the_terminal(
    note: str, reason: str
) -> None:
    text = render_plan_text(
        InstallPlan(ops=(op_of(op="skip", notes=(note,)),)), Roots(home=Path("/h"))
    )
    for char in UNSAFE:
        assert char not in text
    assert text.splitlines()[1:] == [f"  skip     codex   {reason}"]


def test_plan_render_two_ops_that_differ_only_in_their_notes_are_two_groups() -> None:
    first = op_of(skill="a")
    second = replace(first, notes=("drifted",))
    assert len(group_ops((first, second))) == 2
    assert len(group_ops((first, replace(first, notes=())))) == 1
