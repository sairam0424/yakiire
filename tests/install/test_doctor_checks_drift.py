"""The doctor drift check: a link row is judged against the layout, never against the link itself,
and the row cap never lets a row that was not looked at turn into a pass or a skip."""

import os
import shutil
import unicodedata
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import doctor_drift as dd
from tests.install.support import doctor_state as ds
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.core.clock import FixedClock
from yakiire.core.doctor import DoctorContext, Outcome, Status
from yakiire.install.doctor_checks import CHECK_IDS, MAX_DRIFT_ROWS, run_checks

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

DRIFT: Final = CHECK_IDS[2]
CLOCK: Final = FixedClock(1_800_000_000 * 1000)
RESTORE_HINT: Final = "run yakiire install to restore them"
LOOK_FIRST_HINT: Final = "look at them before running yakiire install"
EDITED: Final = "# edited\n"
SCOPE_NAME: Final = "scope"


def drift(home: Path) -> Outcome:
    outcomes = run_checks(DoctorContext(home=home), clock=CLOCK)
    found = {item.check: item for item in outcomes}[DRIFT]
    for text in (found.message, found.hint or ""):
        assert all(unicodedata.category(char) not in {"Cc", "Cf", "Cs"} for char in text), text
    return found


def linked(world: TempWorld, name: str = "demo") -> dd.LinkedSkill:
    return dd.make_linked_skill(world.root / SCOPE_NAME, name)


def judge(world: TempWorld, rows: list[dict[str, object]]) -> Outcome:
    ds.write_install_state(world.yakiire_home, rows)
    return drift(world.yakiire_home)


def edited_target(world: TempWorld, name: str) -> tuple[Path, str]:
    """A copy-mode target whose folder no longer matches the hash that was recorded for it."""
    folder, recorded = ds.make_target(world.root / "targets", name)
    (folder / "SKILL.md").write_text(EDITED, encoding="utf-8")
    return folder, recorded


def native_row() -> dict[str, object]:
    return ds.row("/nowhere", "b" * 64, mode="native")


def test_a_correct_link_row_passes(world: TempWorld) -> None:
    skill = linked(world)
    found = judge(world, [skill.row()])
    assert found.status is Status.PASS
    assert found.message == "1 recorded install(s) match"


def test_a_plugin_member_link_row_is_judged_by_its_skill_name(world: TempWorld) -> None:
    skill = linked(world, "member")
    assert judge(world, [skill.row(skill_key="acme:member")]).status is Status.PASS


def test_a_link_retargeted_to_a_folder_with_the_same_content_is_hostile(world: TempWorld) -> None:
    skill = linked(world)
    elsewhere, same_hash = ds.make_target(world.root / "elsewhere", skill.name)
    assert same_hash == skill.sha
    dd.retarget(skill.link, os.path.relpath(elsewhere, skill.link.parent))
    found = judge(world, [skill.row()])
    assert found.status is Status.FAIL
    assert found.message.startswith("1 hostile of 1 recorded install(s)")
    assert found.hint == LOOK_FIRST_HINT


@pytest.mark.parametrize(
    "text", ["../../.agents/skills/other", "/nowhere/at/all", "../.agents/skills/demo"]
)
def test_a_link_with_another_destination_is_hostile_even_when_it_dangles(
    world: TempWorld, text: str
) -> None:
    skill = linked(world)
    dd.retarget(skill.link, text)
    assert judge(world, [skill.row()]).status is Status.FAIL


def test_an_absolute_link_to_the_right_folder_is_not_the_managed_link(world: TempWorld) -> None:
    skill = linked(world)
    dd.retarget(skill.link, str(skill.canonical))
    assert judge(world, [skill.row()]).status is Status.FAIL


def test_edited_content_behind_a_correct_link_is_drift(world: TempWorld) -> None:
    skill = linked(world)
    (skill.canonical / "SKILL.md").write_text(EDITED, encoding="utf-8")
    found = judge(world, [skill.row()])
    assert found.status is Status.WARN
    assert found.message.startswith("1 drifted of 1 recorded install(s)")
    assert found.hint == RESTORE_HINT


def test_a_correct_link_to_a_removed_folder_is_missing(world: TempWorld) -> None:
    skill = linked(world)
    shutil.rmtree(skill.canonical)
    assert os.readlink(skill.link)
    found = judge(world, [skill.row()])
    assert found.status is Status.WARN
    assert found.message.startswith("1 missing of 1 recorded install(s)")


def test_a_removed_link_is_missing(world: TempWorld) -> None:
    skill = linked(world)
    skill.link.unlink()
    found = judge(world, [skill.row()])
    assert found.status is Status.WARN
    assert found.message.startswith("1 missing of 1 recorded install(s)")


def test_a_real_folder_where_the_link_was_recorded_is_hostile(world: TempWorld) -> None:
    skill = linked(world)
    skill.link.unlink()
    skill.link.mkdir()
    assert judge(world, [skill.row()]).status is Status.FAIL


def test_a_shared_folder_replaced_by_a_link_is_hostile(world: TempWorld) -> None:
    skill = linked(world)
    elsewhere, _ = ds.make_target(world.root / "elsewhere", skill.name)
    shutil.rmtree(skill.canonical)
    os.symlink(elsewhere, skill.canonical)
    assert judge(world, [skill.row()]).status is Status.FAIL


def test_a_link_inside_the_shared_folder_is_hostile(world: TempWorld) -> None:
    skill = linked(world)
    (skill.canonical / "extra").symlink_to(world.root)
    assert judge(world, [skill.row()]).status is Status.FAIL


def test_a_special_file_inside_the_shared_folder_is_hostile(world: TempWorld) -> None:
    skill = linked(world)
    os.mkfifo(skill.canonical / "pipe")
    assert judge(world, [skill.row()]).status is Status.FAIL


def test_a_recorded_link_outside_the_layout_of_its_scope_is_hostile(world: TempWorld) -> None:
    skill = linked(world)
    other = dd.make_linked_skill(world.root / "other-scope", skill.name)
    row = ds.row(
        other.link, other.sha, mode="symlink", skill_key=skill.name, scope_root=skill.scope_root
    )
    found = judge(world, [row])
    assert found.status is Status.FAIL
    assert found.message.startswith("1 hostile of 1 recorded install(s)")


@pytest.mark.parametrize("key", ["other", "../../etc", "a/b", ".", ".."])
def test_a_skill_key_that_is_not_the_name_of_the_recorded_link_is_hostile(
    world: TempWorld, key: str
) -> None:
    skill = linked(world)
    assert judge(world, [skill.row(skill_key=key)]).status is Status.FAIL


def test_a_link_row_without_a_skill_key_is_unreadable_not_an_error(world: TempWorld) -> None:
    skill = linked(world)
    row = ds.row(skill.link, skill.sha, mode="symlink", scope_root=skill.scope_root)
    found = judge(world, [row])
    assert found.status is Status.WARN
    assert "1 unreadable" in found.message


@pytest.mark.parametrize("scope_root", ["relative/scope", ""], ids=["relative", "empty"])
def test_a_link_row_with_an_unusable_scope_root_is_unreadable(
    world: TempWorld, scope_root: str
) -> None:
    skill = linked(world)
    row = ds.row(skill.link, skill.sha, mode="symlink", skill_key=skill.name, scope_root=scope_root)
    found = judge(world, [row])
    assert found.status is Status.WARN
    assert "1 unreadable" in found.message


def test_a_link_row_without_a_recorded_hash_is_unreadable(world: TempWorld) -> None:
    skill = linked(world)
    row = ds.row(
        skill.link, None, mode="symlink", skill_key=skill.name, scope_root=skill.scope_root
    )
    found = judge(world, [row])
    assert found.status is Status.WARN
    assert "1 unreadable" in found.message


def test_exactly_the_cap_of_rows_is_all_checked_and_passes(world: TempWorld) -> None:
    folder, recorded = ds.make_target(world.root / "targets", "same")
    found = judge(world, [ds.row(folder, recorded)] * MAX_DRIFT_ROWS)
    assert found.status is Status.PASS
    assert found.message == f"{MAX_DRIFT_ROWS} recorded install(s) match"


def test_a_tampered_row_past_the_cap_is_never_a_pass(world: TempWorld) -> None:
    folder, recorded = ds.make_target(world.root / "targets", "same")
    bad, bad_recorded = edited_target(world, "bad")
    rows = [ds.row(folder, recorded)] * MAX_DRIFT_ROWS + [ds.row(bad, bad_recorded)]
    found = judge(world, rows)
    assert found.status is Status.WARN
    assert found.message == (
        f"{MAX_DRIFT_ROWS} recorded install(s) match; 1 more not verified "
        f"(only the first {MAX_DRIFT_ROWS} are checked)"
    )


def test_every_row_past_the_cap_is_counted_as_not_verified(world: TempWorld) -> None:
    folder, recorded = ds.make_target(world.root / "targets", "same")
    found = judge(world, [ds.row(folder, recorded)] * (MAX_DRIFT_ROWS + 6))
    assert found.status is Status.WARN
    assert "6 more not verified" in found.message


def test_native_rows_do_not_use_up_the_cap(world: TempWorld) -> None:
    folder, recorded = ds.make_target(world.root / "targets", "same")
    rows = [native_row()] * 10 + [ds.row(folder, recorded)] * MAX_DRIFT_ROWS
    found = judge(world, rows)
    assert found.status is Status.PASS
    assert found.message == f"{MAX_DRIFT_ROWS} recorded install(s) match"


def test_a_changed_copy_behind_a_full_cap_of_native_rows_is_found(world: TempWorld) -> None:
    changed, recorded = edited_target(world, "changed")
    found = judge(world, [native_row()] * MAX_DRIFT_ROWS + [ds.row(changed, recorded)])
    assert found.status is Status.WARN
    assert found.message.startswith("1 drifted of 1 recorded install(s)")
    assert "not verified" not in found.message


def test_a_hostile_copy_behind_a_full_cap_of_native_rows_fails(world: TempWorld) -> None:
    real, recorded = ds.make_target(world.root / "targets", "real")
    link = world.root / "targets" / "link"
    link.symlink_to(real, target_is_directory=True)
    found = judge(world, [native_row()] * (MAX_DRIFT_ROWS + 5) + [ds.row(link, recorded)])
    assert found.status is Status.FAIL
    assert found.message.startswith("1 hostile of 1 recorded install(s)")


@pytest.mark.parametrize("count", [MAX_DRIFT_ROWS, MAX_DRIFT_ROWS + 6])
def test_only_native_rows_are_still_a_skip(world: TempWorld, count: int) -> None:
    found = judge(world, [native_row()] * count)
    assert found.status is Status.SKIP
    assert "native" in found.message


def test_a_hostile_row_in_reach_fails_and_still_counts_what_was_not_verified(
    world: TempWorld,
) -> None:
    folder, recorded = ds.make_target(world.root / "targets", "same")
    plain = world.root / "plain-file"
    plain.write_text("x", encoding="utf-8")
    rows = [ds.row(folder, recorded)] * (MAX_DRIFT_ROWS - 1) + [ds.row(plain, "a" * 64)]
    found = judge(world, rows + [ds.row(folder, recorded)] * 3)
    assert found.status is Status.FAIL
    assert found.message.startswith("1 hostile of ")
    assert "3 more not verified" in found.message


def test_a_drifted_row_in_reach_and_rows_past_the_cap_are_both_reported(world: TempWorld) -> None:
    folder, recorded = ds.make_target(world.root / "targets", "same")
    changed, changed_recorded = edited_target(world, "changed")
    rows = [ds.row(changed, changed_recorded)] + [ds.row(folder, recorded)] * MAX_DRIFT_ROWS
    found = judge(world, rows)
    assert found.status is Status.WARN
    assert found.message.startswith(f"1 drifted of {MAX_DRIFT_ROWS} recorded install(s)")
    assert "1 more not verified" in found.message
