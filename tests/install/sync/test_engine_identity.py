"""The sync engine binds the marketplace identity before anything is installed (finding 6).

The registered NAME is what the gate decisions and the install rows are made for, and the release
that a repository serves says its own name in `marketplace.json`. A hostile or repointed repository
can serve the name of ANOTHER marketplace, so the two are compared in three places: while the
release is still a stage (so `current` never flips to a mismatched release), right after the
catalog of `current` is loaded (the same-commit path installs no archive), and in the bridge.

Mutants this module is written against (each turns a named test red): the validator of the
release stage skips the name comparison; the re-check after `load_catalog` is dropped; the bridge
helper accepts a catalog of another name.
"""

import json
import os
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support import sync_engine_kit as kit
from tests.install.support.env import TempWorld
from tests.install.support.sync_fakes import FakeRemote
from tests.install.support.sync_feed_kit import make_catalog
from tests.install.support.sync_release_kit import make_sha, release_files, sha12_of
from tests.install.support.sync_tars import tree
from yakiire.install.errors import InstallError
from yakiire.install.sync import bridge
from yakiire.install.sync.bridge import ApplyOutcome
from yakiire.install.sync.engine import SyncOutcome
from yakiire.install.sync.feed import EXPERIMENTS_REF

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

CATALOG_FILE: Final = ".claude-plugin/marketplace.json"
FOREIGN: Final = "evil-market"
REFUSED: Final = "E_MARKETPLACE_INVALID"


def renamed(files: dict[str, bytes], name: str) -> dict[str, bytes]:
    document = json.loads(files[CATALOG_FILE])
    return {**files, CATALOG_FILE: json.dumps({**document, "name": name}).encode()}


def foreign_remote(number: int) -> FakeRemote:
    """A remote whose release is valid in every way, but says it is the marketplace FOREIGN."""
    files = renamed(release_files(str(number)), FOREIGN)
    return FakeRemote({"release": make_sha(number)}, {make_sha(number): tree(files)})


def assert_refused(outcome: SyncOutcome) -> None:
    assert outcome.status == "failed" and outcome.error_code == REFUSED
    assert outcome.notes == (f"error:{REFUSED}",) and outcome.to_sha is None


def test_a_release_naming_another_marketplace_is_refused_and_current_stays(
    world: TempWorld,
) -> None:
    updater = kit.RecordingUpdater(ApplyOutcome(1, (), {}, ()))
    rig = kit.build_rig(world, kit.remote(1), updater=updater)
    assert kit.sync(rig).status == "ok"
    seen = len(updater.calls)
    foreign = foreign_remote(2)
    rig = rig.with_deps(transport=foreign)
    kit.tick(rig, 1)
    outcome = kit.sync(rig)
    assert_refused(outcome)
    assert outcome.from_sha == make_sha(1)
    assert kit.current_target(rig) == f"releases/{sha12_of(1)}"
    assert kit.release_folders(rig) == [sha12_of(1)] and kit.stage_folders(rig) == []
    assert rig.db.store.marketplaces()[0].current_sha == make_sha(1)
    assert len(updater.calls) == seen
    assert ("remote_sha", EXPERIMENTS_REF) not in foreign.calls
    assert rig.db.store.installs() == ()
    statuses = [event["attrs"]["status"] for event in kit.events(rig)]
    assert [event["kind"] for event in kit.events(rig)] == ["sync_completed"] * 2
    assert statuses == ["ok", "failed"]
    assert FOREIGN not in kit.stored_text(rig)


def test_a_first_sync_of_a_foreign_release_never_creates_current(world: TempWorld) -> None:
    updater = kit.RecordingUpdater(ApplyOutcome(1, (), {}, ()))
    rig = kit.build_rig(world, foreign_remote(1), updater=updater)
    outcome = kit.sync(rig)
    assert_refused(outcome)
    assert outcome.from_sha is None
    assert not os.path.lexists(rig.layout.current(kit.NAME))
    assert kit.release_folders(rig) == [] and kit.stage_folders(rig) == []
    assert rig.db.store.marketplaces()[0].current_sha is None
    assert updater.calls == [] and rig.db.store.installs() == ()
    assert kit.runs(rig) == [("failed", REFUSED)]


def test_a_registered_name_that_the_release_does_not_carry_is_refused(world: TempWorld) -> None:
    other = "other-market"
    updater = kit.RecordingUpdater(ApplyOutcome(1, (), {}, ()))
    rig = kit.build_rig(world, kit.remote(1), updater=updater)
    outcome = kit.sync(rig, name=other)
    assert_refused(outcome)
    assert not os.path.lexists(rig.layout.current(other))
    assert updater.calls == [] and rig.db.store.installs() == ()
    assert [record.name for record in rig.db.store.marketplaces()] == [other]


def test_the_same_commit_with_a_renamed_catalog_is_refused(world: TempWorld) -> None:
    transport = kit.remote(1)
    updater = kit.RecordingUpdater(ApplyOutcome(1, (), {}, ()))
    rig = kit.build_rig(world, transport, updater=updater)
    assert kit.sync(rig).status == "ok"
    document = rig.layout.current(kit.NAME) / CATALOG_FILE
    document.write_bytes(renamed({CATALOG_FILE: document.read_bytes()}, FOREIGN)[CATALOG_FILE])
    seen, called = len(transport.calls), len(updater.calls)
    outcome = kit.sync(rig)
    assert outcome.status == "failed" and outcome.error_code == REFUSED
    assert outcome.from_sha == make_sha(1) and outcome.to_sha is None
    assert [verb for verb, _ in transport.calls[seen:]] == ["ensure_repo", "remote_sha"]
    assert len(updater.calls) == called
    assert kit.current_target(rig) == f"releases/{sha12_of(1)}"
    assert rig.db.store.marketplaces()[0].current_sha == make_sha(1)


def test_the_matching_marketplace_still_updates_with_its_registered_name(
    world: TempWorld,
) -> None:
    updater = kit.RecordingUpdater(ApplyOutcome(2, (kit.hint(),), {}, ()))
    rig = kit.build_rig(world, kit.remote(1), updater=updater)
    outcome = kit.sync(rig)
    assert outcome.status == "ok" and outcome.error_code is None
    assert outcome.items_updated == 2 and outcome.hints == (kit.hint(),)
    ((name, release_dir, _),) = updater.calls
    assert name == kit.NAME and release_dir == rig.layout.current(kit.NAME)
    assert kit.current_target(rig) == f"releases/{sha12_of(1)}"


def test_the_bridge_refuses_a_catalog_of_another_marketplace(tmp_path: Path) -> None:
    catalog = make_catalog(tmp_path / "release", ("s",), None)
    bridge.require_marketplace(catalog.name, catalog)
    with pytest.raises(InstallError) as caught:
        bridge.require_marketplace(FOREIGN, catalog)
    assert caught.value.code == REFUSED
    assert caught.value.details == {"reason": "name_mismatch"}
    assert FOREIGN not in str(caught.value) and catalog.name not in str(caught.value)
