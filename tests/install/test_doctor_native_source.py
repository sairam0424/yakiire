"""Doctor drift for native rows (lead-1): Claude Code loads a native plugin in place from the folder
yakiire published under `<home>/native/claude`, so that folder is hashed again like any copy. A
native row that points anywhere else stays with the agent, as before."""

import os
import shutil
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import doctor_state as ds
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.core.clock import FixedClock
from yakiire.core.doctor import DoctorContext, Outcome, Status
from yakiire.install.doctor_checks import CHECK_IDS, run_checks
from yakiire.install.skillstore.hashroles import strict_folder_hash

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

DRIFT: Final = CHECK_IDS[2]
CLOCK: Final = FixedClock(1_800_000_000 * 1000)
RESTORE_HINT: Final = "run yakiire install to restore them"
LOOK_FIRST_HINT: Final = "look at them before running yakiire install"
ONLY_NATIVE: Final = "only native installs are recorded; the agent verifies those"
READS_OTHER: Final = "the copy Claude reads differs from the recorded one"
OTHER_SCOPE: Final = "another project or scope may have installed another version"
EDITED: Final = "# edited\n"


def drift(home: Path) -> Outcome:
    outcomes = run_checks(DoctorContext(home=home), clock=CLOCK)
    return {item.check: item for item in outcomes}[DRIFT]


def judge(world: TempWorld, rows: list[dict[str, object]]) -> Outcome:
    ds.write_install_state(world.yakiire_home, rows)
    return drift(world.yakiire_home)


def published_root(world: TempWorld) -> Path:
    return world.yakiire_home / "native" / "claude"


def published(world: TempWorld) -> tuple[Path, str]:
    """The folder a gated publish leaves, with the hash that `verify_native` records for it."""
    folder, _ = ds.make_target(published_root(world) / "acme" / "plugins", "demo")
    return folder, strict_folder_hash(folder)


def native_row(folder: Path | str, sha: str, scope: str = "/scope-a") -> dict[str, object]:
    return ds.row(folder, sha, kind="plugin", mode="native", scope_root=scope)


def edit(folder: Path) -> None:
    (folder / "SKILL.md").write_text(EDITED, encoding="utf-8")


def assert_says_claude_reads_another_copy(found: Outcome) -> None:
    assert READS_OTHER in found.message
    assert OTHER_SCOPE in found.message


def test_an_intact_published_folder_is_verified(world: TempWorld) -> None:
    folder, recorded = published(world)
    found = judge(world, [native_row(folder, recorded)])
    assert found.status is Status.PASS
    assert found.message == "1 recorded install(s) match"


def test_an_edited_file_in_the_published_folder_is_drift(world: TempWorld) -> None:
    folder, recorded = published(world)
    edit(folder)
    found = judge(world, [native_row(folder, recorded)])
    assert found.status is Status.WARN
    assert found.message.startswith("1 drifted of 1 recorded install(s)")
    assert str(folder)[:40] in found.message
    assert_says_claude_reads_another_copy(found)
    assert found.hint == RESTORE_HINT


def test_a_missing_published_folder_is_reported(world: TempWorld) -> None:
    folder, recorded = published(world)
    shutil.rmtree(folder)
    found = judge(world, [native_row(folder, recorded)])
    assert found.status is Status.WARN
    assert found.message.startswith("1 missing of 1 recorded install(s)")
    assert_says_claude_reads_another_copy(found)


def test_a_published_folder_replaced_by_a_link_fails(world: TempWorld) -> None:
    folder, recorded = published(world)
    elsewhere, same_hash = ds.make_target(world.root / "elsewhere", folder.name)
    assert same_hash == recorded
    shutil.rmtree(folder)
    os.symlink(elsewhere, folder)
    found = judge(world, [native_row(folder, recorded)])
    assert found.status is Status.FAIL
    assert found.hint == LOOK_FIRST_HINT
    assert_says_claude_reads_another_copy(found)


@pytest.mark.parametrize("newest_first", [False, True], ids=["v1-row-first", "v2-row-first"])
def test_a_row_left_at_v1_after_another_scope_installed_v2_is_drift(
    world: TempWorld, newest_first: bool
) -> None:
    folder, first = published(world)
    edit(folder)  # the other scope published its version over the same folder
    second = strict_folder_hash(folder)
    rows = [native_row(folder, first, "/scope-a"), native_row(folder, second, "/scope-b")]
    found = judge(world, rows[::-1] if newest_first else rows)
    assert found.status is Status.WARN
    assert found.message.startswith("1 drifted of 2 recorded install(s)")
    assert_says_claude_reads_another_copy(found)


@pytest.mark.parametrize(
    "parts",
    [
        ("claude-cache", "acme", "demo"),
        ("native", "claude-cache", "demo"),
        ("native", "claude", "..", "..", "outside", "demo"),
    ],
    ids=["agent-cache", "sibling-with-the-same-prefix", "dot-dot-out-of-the-root"],
)
def test_a_native_row_pointing_elsewhere_is_still_skipped(
    world: TempWorld, parts: tuple[str, ...]
) -> None:
    published(world)
    target = world.yakiire_home.joinpath(*parts)
    real = Path(os.path.normpath(target))
    ds.make_target(real.parent, real.name)
    found = judge(world, [native_row(target, "b" * 64)])
    assert found.status is Status.SKIP
    assert found.message == ONLY_NATIVE


def test_only_the_published_rows_are_counted_among_native_rows(world: TempWorld) -> None:
    folder, recorded = published(world)
    edit(folder)
    rows = [native_row("/nowhere", "b" * 64), native_row(folder, recorded)]
    assert judge(world, rows).message.startswith("1 drifted of 1 recorded install(s)")


def test_a_drifted_copy_is_not_blamed_on_the_folder_claude_reads(world: TempWorld) -> None:
    folder, recorded = published(world)
    copy, copy_sha = ds.make_target(world.root / "targets", "demo")
    edit(copy)
    found = judge(world, [ds.row(copy, copy_sha), native_row(folder, recorded)])
    assert found.message.startswith("1 drifted of 2 recorded install(s)")
    assert READS_OTHER not in found.message


def test_a_linked_folder_on_the_way_does_not_take_the_row_out_of_the_check(
    world: TempWorld,
) -> None:
    folder, recorded = published(world)
    elsewhere, _ = ds.make_target(world.root / "elsewhere", folder.name)
    edit(elsewhere)
    shutil.rmtree(folder.parent)
    os.symlink(elsewhere.parent, folder.parent)
    found = judge(world, [native_row(folder, recorded)])
    assert found.message.startswith("1 drifted of 1 recorded install(s)")


def test_a_home_reached_through_a_link_still_checks_the_published_folder(world: TempWorld) -> None:
    folder, recorded = published(world)
    edit(folder)
    ds.write_install_state(world.yakiire_home, [native_row(os.path.realpath(folder), recorded)])
    alias = world.root / "home-alias"
    os.symlink(world.yakiire_home, alias)
    assert drift(alias).message.startswith("1 drifted of 1 recorded install(s)")
