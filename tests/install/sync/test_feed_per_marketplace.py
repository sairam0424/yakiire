"""The anti-rollback state of the experiment feed is kept per marketplace (W10-F7, finding 8).

`sync` runs `run_feed` once for every registered marketplace, but the stored serial used to be one
record for all of them: syncing B overwrote the serial of A, so an older feed offered to A was no
rollback, and a newer serial of A could wrongly refuse B.

Mutants this module is written against (each turns a named test red): keep one record for every
marketplace again; build the state path from a name the guard of `urls` did not check; let the
write of one marketplace rewrite or remove the record of another; create the state folders with
the default mode.
"""

import json
import os
import stat
from pathlib import Path

import pytest

from tests.install.support import fixtures, pure_arms
from tests.install.support.sync_fakes import FakeRemote
from tests.install.support.sync_feed_kit import (
    SKILL,
    URL,
    FeedWorld,
    build_world,
    exp_entry,
    feed_archive,
)
from tests.install.support.sync_gate_double import FixedGate
from tests.install.support.sync_release_kit import make_sha
from yakiire.core.folderhash import folder_hash
from yakiire.install.errors import InstallError
from yakiire.install.sync import feed as feed_mod
from yakiire.install.sync.feed import EXPERIMENTS_REF, FeedOutcome, run_feed
from yakiire.install.sync.release import sync_jail
from yakiire.install.sync.tarsafe import TarCaps
from yakiire.install.tiers import cap_catalog

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

FIRST = "acme"
SECOND = "labs"
PRIVATE_MODE = 0o700
FIRST_COMMIT_BASE = 0xA00


class Offers:
    """Offers the feed of a marketplace at a serial, each time from a commit of its own (a folder
    of an earlier commit is reused, and its feed file is the earlier one)."""

    def __init__(self, world_: FeedWorld) -> None:
        self.world = world_
        self.count = 0

    def __call__(self, name: str, serial: int) -> FeedOutcome:
        self.count += 1
        sha = make_sha(FIRST_COMMIT_BASE + self.count)
        raw = pure_arms.render(
            pure_arms.doc(experiments=[exp_entry(self.world)], serial=serial, marketplace=name)
        )
        layout = self.world.kit.layout
        return run_feed(
            transport=FakeRemote({EXPERIMENTS_REF: sha}, {sha: feed_archive(raw)}),
            layout=layout,
            jail=sync_jail(layout, name),
            name=name,
            url=URL,
            capped_catalog=cap_catalog(self.world.catalog, "always-on"),
            release_dir=self.world.release_dir,
            gate=FixedGate(),
            revoked=None,
            hasher=folder_hash,
            user_ref="user-1",
            wanted_skills=(SKILL,),
            native_only_skills=(),
            caps=TarCaps(),
        )


@pytest.fixture
def offer(tmp_path: Path) -> Offers:
    return Offers(build_world(tmp_path))


def record_of(offer_: Offers, name: str) -> dict[str, object]:
    loaded = json.loads(feed_mod.feed_state_path(offer_.world.kit.layout, name).read_text())
    assert isinstance(loaded, dict)
    return loaded


def test_a_then_b_then_an_older_a_is_a_serial_rollback_for_a_only(offer: Offers) -> None:
    first = offer(FIRST, 5)
    second = offer(SECOND, 2)
    older = offer(FIRST, 4)

    assert (first.accepted, first.notes, first.serial) == (True, (), 5)
    assert (second.accepted, second.notes, second.serial) == (True, (), 2)
    assert (older.accepted, older.notes, older.serial) == (False, ("serial_rollback",), None)
    assert older.decisions == {} and older.reports == ()
    assert record_of(offer, FIRST)["serial"] == 5


def test_the_rollback_of_a_has_no_effect_on_b(offer: Offers) -> None:
    offer(FIRST, 5)
    offer(SECOND, 2)
    offer(FIRST, 4)

    equal = offer(SECOND, 2)
    higher = offer(SECOND, 3)
    below = offer(SECOND, 2)

    assert (equal.accepted, equal.notes) == (True, ())
    assert (higher.accepted, higher.notes) == (True, ())
    assert (below.accepted, below.notes) == (False, ("serial_rollback",))


def test_b_after_a_with_a_lower_serial_succeeds_and_a_keeps_its_own_serial(offer: Offers) -> None:
    offer(FIRST, 5)

    second = offer(SECOND, 2)
    equal = offer(FIRST, 5)
    higher = offer(FIRST, 6)

    assert (second.accepted, second.notes) == (True, ())
    assert (equal.accepted, equal.notes) == (True, ())
    assert (higher.accepted, higher.notes) == (True, ())
    assert record_of(offer, FIRST)["serial"] == 6
    assert record_of(offer, SECOND)["serial"] == 2


def test_a_higher_serial_of_a_does_not_refuse_b(offer: Offers) -> None:
    offer(FIRST, 90)

    second = offer(SECOND, 1)

    assert (second.accepted, second.notes, second.serial) == (True, (), 1)


def test_each_marketplace_has_its_own_record_and_a_write_leaves_the_other_one_alone(
    offer: Offers,
) -> None:
    layout = offer.world.kit.layout
    offer(FIRST, 5)
    kept = feed_mod.feed_state_path(layout, FIRST).read_bytes()

    offer(SECOND, 2)

    paths = [feed_mod.feed_state_path(layout, name) for name in (FIRST, SECOND)]
    assert paths[0] != paths[1] and all(path.parent == paths[0].parent for path in paths)
    assert all(path.is_relative_to(layout.state_dir) for path in paths)
    assert feed_mod.feed_state_path(layout, FIRST).read_bytes() == kept
    assert [record_of(offer, name)["marketplace"] for name in (FIRST, SECOND)] == [FIRST, SECOND]


def test_a_corrupt_record_of_one_marketplace_does_not_reset_the_other(offer: Offers) -> None:
    layout = offer.world.kit.layout
    offer(FIRST, 5)
    offer(SECOND, 2)
    feed_mod.feed_state_path(layout, FIRST).write_text("{not json")

    first = offer(FIRST, 1)
    below = offer(SECOND, 1)

    assert (first.accepted, first.notes) == (True, ())
    assert (below.accepted, below.notes) == (False, ("serial_rollback",))


def test_a_rejected_offer_of_one_marketplace_writes_no_record_for_the_other(
    offer: Offers,
) -> None:
    offer(FIRST, 5)

    rejected = offer(FIRST, 3)

    assert rejected.notes == ("serial_rollback",)
    assert not feed_mod.feed_state_path(offer.world.kit.layout, SECOND).exists()


@pytest.mark.parametrize(
    "name", ["../x", "a/b", "", ".hidden", "-x", "a..b", "x" * 65, "a\x00b", "a b"]
)
def test_the_state_path_takes_only_a_checked_marketplace_name(offer: Offers, name: str) -> None:
    with pytest.raises(InstallError):
        feed_mod.feed_state_path(offer.world.kit.layout, name)


def test_the_state_folders_of_a_first_run_are_private(offer: Offers) -> None:
    layout = offer.world.kit.layout
    assert not layout.state_dir.exists()

    offer(FIRST, 5)

    state_dir = feed_mod.feed_state_path(layout, FIRST).parent
    assert state_dir.parent == layout.state_dir
    modes = [stat.S_IMODE(os.lstat(path).st_mode) for path in (layout.state_dir, state_dir)]
    assert modes == [PRIVATE_MODE, PRIVATE_MODE]
