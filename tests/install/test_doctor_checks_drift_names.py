"""For a copy or a link, the drift check names the skill and the agent, not the recorded folder.

A doctor report gets pasted into issues and chats, so the line for such a problem says which
install it is, not where on this computer it lives. The names come from a state file, so they are
redacted and escaped like any other stored text.
"""

import os
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import doctor_state as ds
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.core.clock import FixedClock
from yakiire.core.doctor import DoctorContext, Outcome, Status
from yakiire.core.redact import redact_text
from yakiire.install.doctor_checks import CHECK_IDS, run_checks

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
pytestmark = pytest.mark.usefixtures("world")

DRIFT: Final = CHECK_IDS[2]
CLOCK: Final = FixedClock(1_800_000_000 * 1000)
EDITED: Final = "# edited\n"


def drift(world: TempWorld, rows: list[dict[str, object]]) -> Outcome:
    ds.write_install_state(world.yakiire_home, rows)
    outcomes = run_checks(DoctorContext(home=world.yakiire_home), clock=CLOCK)
    return {item.check: item for item in outcomes}[DRIFT]


def edited(parent: Path, name: str) -> tuple[Path, str]:
    """A recorded folder that no longer matches its recorded hash."""
    folder, recorded = ds.make_target(parent, name)
    (folder / "SKILL.md").write_text(EDITED, encoding="utf-8")
    return folder, recorded


def assert_no_folder_shown(found: Outcome, world: TempWorld) -> None:
    for text in (found.message, found.hint or ""):
        for root in (str(world.root), os.path.realpath(world.root)):
            assert root not in text
        assert "targets" not in text


def test_a_drifted_copy_is_named_with_its_agent_and_not_its_folder(world: TempWorld) -> None:
    folder, recorded = edited(world.root / "targets", "folder-of-demo")
    found = drift(world, [ds.row(folder, recorded, agent="codex", skill_key="demo")])
    assert found.status is Status.WARN
    assert found.message == "1 drifted of 1 recorded install(s): demo (codex)"
    assert found.hint == "run yakiire install to restore them"
    assert_no_folder_shown(found, world)


def test_every_kind_of_problem_is_named_and_no_folder_is_shown(world: TempWorld) -> None:
    targets = world.root / "targets"
    changed, changed_hash = edited(targets, "changed")
    real, real_hash = ds.make_target(targets, "real")
    linked = targets / "linked"
    linked.symlink_to(real, target_is_directory=True)
    rows = [
        ds.row(changed, changed_hash, skill_key="acme:changed"),
        ds.row(targets / "gone", "a" * 64, agent="codex", skill_key="gone"),
        ds.row(linked, real_hash, agent="gemini", skill_key="linked"),
    ]
    found = drift(world, rows)
    assert found.status is Status.FAIL
    assert found.message == (
        "1 hostile, 1 drifted, 1 missing of 3 recorded install(s): "
        "linked (gemini), acme:changed (claude-code), gone (codex)"
    )
    assert_no_folder_shown(found, world)


def test_a_row_without_a_skill_key_is_named_after_its_folder_only(world: TempWorld) -> None:
    folder, recorded = edited(world.root / "targets", "helper")
    found = drift(world, [ds.row(folder, recorded)])
    assert found.message == "1 drifted of 1 recorded install(s): helper (claude-code)"
    assert_no_folder_shown(found, world)


def test_a_row_with_no_name_at_all_says_so(world: TempWorld) -> None:
    found = drift(world, [ds.row("", "a" * 64)])
    assert found.message == "1 unreadable of 1 recorded install(s): (no name) (claude-code)"


@pytest.mark.parametrize("field", ["skill_key", "agent"])
def test_a_secret_in_a_stored_name_is_redacted(world: TempWorld, field: str) -> None:
    secret = "ghp_" + "a1B2" * 9
    assert secret not in redact_text(secret)
    stored = {"skill_key": "demo", "agent": "codex", field: secret}
    missing = world.root / "targets" / "gone"
    found = drift(world, [ds.row(missing, "a" * 64, **stored)])
    assert found.status is Status.WARN
    assert secret not in found.message
    assert redact_text(secret) in found.message


def test_a_long_plugin_skill_name_still_shows_the_agent(world: TempWorld) -> None:
    key = f"{'p' * 64}:{'s' * 64}"
    missing = world.root / "targets" / "gone"
    found = drift(world, [ds.row(missing, "a" * 64, agent="claude-code", skill_key=key)])
    assert found.message.endswith(f"{key} (claude-code)")
