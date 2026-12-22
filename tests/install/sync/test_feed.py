"""The whole-file legs of the experiment feed (S03 5.8a): fetch, parse, serial, state, user ref.

Mutants this module is written against (each turns a named test red): apply the feed before the
parse passed; accept a serial lower than the stored one; treat a missing experiments ref as an
error or add a note; write `state/experiments.json` before `parse_feed` passed; read `user_ref`
when `enabled` is false; store the raw `user_ref` in a report, a note or the state file.
"""

import hashlib
import json
import os
from pathlib import Path

import pytest

from tests.install.support import fixtures, pure_arms
from tests.install.support.sync_fakes import FakeRemote
from tests.install.support.sync_feed_kit import (
    SHA,
    SKILL,
    FeedWorld,
    build_world,
    call_feed,
    exp_entry,
    feed_bytes,
)
from tests.install.support.sync_release_kit import (
    OUTSIDE_FILE,
    OUTSIDE_TEXT,
    folder_names,
    make_sha,
)
from tests.install.support.sync_tars import archive, regular
from yakiire.core.arms import MAX_FEED_BYTES
from yakiire.install.sync.feed import (
    EXPERIMENTS_REF,
    ArmReport,
    feed_state_path,
    read_stored_serial,
    read_user_ref,
    write_feed_state,
)
from yakiire.install.sync.gitrun import GitRunError

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

ARM_KEYS = ("arm", "bucket", "exp_id", "skill_key", "step_idx", "subject")


@pytest.fixture
def feed_world(tmp_path: Path) -> FeedWorld:
    return build_world(tmp_path)


def state_path(world_: FeedWorld) -> Path:
    """The anti-rollback record of the marketplace of the world: one file per marketplace."""
    return feed_state_path(world_.kit.layout, world_.kit.name)


def state_of(world_: FeedWorld) -> dict[str, object]:
    loaded = json.loads(state_path(world_).read_text())
    assert isinstance(loaded, dict)
    return loaded


def test_a_good_feed_is_accepted_with_one_decision_and_no_notes(feed_world: FeedWorld) -> None:
    raw = feed_bytes(feed_world)

    outcome = call_feed(feed_world, raw)

    assert (feed_world.control_hash, feed_world.candidate_hash) == (
        pure_arms.CONTROL,
        pure_arms.CANDIDATE,
    )
    assert outcome.accepted and outcome.serial == 7 and outcome.notes == ()
    decision = outcome.decisions[SKILL]
    assert (decision.arm, decision.bucket) == ("candidate", 2558)
    assert decision.subject == "723eb66eab9a9415c159ca1f0c530caf"
    assert outcome.reports == (
        ArmReport(pure_arms.EXP_ID, SKILL, "candidate", 2558, 0, decision.subject),
    )
    assert state_of(feed_world) == {
        "schema": 1,
        "marketplace": "acme",
        "commit": SHA,
        "serial": 7,
        "feed_sha256": hashlib.sha256(raw).hexdigest(),
    }


def test_the_other_users_of_the_feed_get_their_own_arms(feed_world: FeedWorld) -> None:
    raw = feed_bytes(feed_world)

    arms = {
        user: call_feed(feed_world, raw, user_ref=user).decisions[SKILL].arm
        for user in ("user-1", "user-2", "user-3")
    }

    assert arms == {"user-1": "candidate", "user-2": "control", "user-3": "candidate"}


def test_the_experiments_folder_is_extracted_and_only_the_newest_is_kept(
    feed_world: FeedWorld,
) -> None:
    raw = feed_bytes(feed_world)
    second = make_sha(0xE2)

    call_feed(feed_world, raw)
    call_feed(feed_world, raw, sha=second)

    assert folder_names(feed_world.kit, "experiments") == [second[:12]]


WHOLE_FILE_CASES: dict[str, tuple[dict[str, object], dict[str, object], bool, str]] = {
    "extra_key": ({}, {"extra": 1}, False, "schema_invalid:unknown_or_missing_key"),
    "weight": ({"weight_bp": 10001}, {}, False, "schema_invalid:weight"),
    "marketplace": ({}, {"marketplace": "evil"}, False, "schema_invalid:schema_or_marketplace"),
    "path": ({"path": "../release/slugify"}, {}, False, "schema_invalid:path"),
    "duplicate": ({}, {}, True, "schema_invalid:duplicate_skill"),
}


@pytest.mark.parametrize("case", sorted(WHOLE_FILE_CASES))
def test_a_bad_file_rejects_the_whole_feed_and_writes_no_state(
    feed_world: FeedWorld, case: str
) -> None:
    entry_changes, top, twice, reason = WHOLE_FILE_CASES[case]
    entries = [exp_entry(feed_world, **entry_changes)]
    if twice:
        entries.append(exp_entry(feed_world, exp_id="01JEXZ"))
    raw = pure_arms.render(pure_arms.doc(experiments=entries, **top))

    outcome = call_feed(feed_world, raw)

    assert (outcome.accepted, outcome.notes, outcome.serial) == (False, (reason,), None)
    assert outcome.decisions == {} and outcome.reports == ()
    assert not state_path(feed_world).exists()


def test_a_feed_over_256_kib_is_too_large(feed_world: FeedWorld) -> None:
    raw = feed_bytes(feed_world) + b" " * MAX_FEED_BYTES

    outcome = call_feed(feed_world, raw)

    assert outcome.notes == ("too_large",) and not outcome.accepted
    assert not state_path(feed_world).exists()


def test_a_missing_feed_file_is_a_note_and_not_a_failure(feed_world: FeedWorld) -> None:
    only_a_tree = archive(regular("trees/x/SKILL.md", b"x"))

    outcome = call_feed(feed_world, None, archive=only_a_tree)

    assert outcome.notes == ("schema_invalid:unreadable",) and not outcome.accepted


def test_a_serial_below_the_stored_one_is_a_rollback_and_the_stored_feed_stays(
    feed_world: FeedWorld,
) -> None:
    call_feed(feed_world, feed_bytes(feed_world, serial=7))
    stored = state_path(feed_world).read_bytes()

    outcome = call_feed(feed_world, feed_bytes(feed_world, serial=5), sha=make_sha(0xE2))

    assert outcome.notes == ("serial_rollback",)
    assert outcome.decisions == {} and not outcome.accepted
    assert state_path(feed_world).read_bytes() == stored


def test_an_equal_serial_is_accepted_and_a_higher_one_moves_the_state(
    feed_world: FeedWorld,
) -> None:
    call_feed(feed_world, feed_bytes(feed_world, serial=7))

    equal = call_feed(feed_world, feed_bytes(feed_world, serial=7), sha=make_sha(0xE2))
    higher = call_feed(feed_world, feed_bytes(feed_world, serial=8), sha=make_sha(0xE3))

    assert equal.accepted and equal.notes == () and higher.accepted
    assert state_of(feed_world)["serial"] == 8


def test_the_serial_of_another_marketplace_does_not_block_this_one(
    feed_world: FeedWorld,
) -> None:
    write_feed_state(
        state_path(feed_world),
        marketplace="labs",
        commit=SHA,
        serial=99,
        raw=b"{}",
    )

    outcome = call_feed(feed_world, feed_bytes(feed_world, serial=7))

    assert outcome.accepted and outcome.notes == ()


def test_a_missing_experiments_ref_is_not_an_error_and_adds_no_note(
    feed_world: FeedWorld,
) -> None:
    remote = FakeRemote({}, {})

    outcome = call_feed(feed_world, None, remote=remote)

    assert (outcome.accepted, outcome.notes, outcome.serial) == (False, (), None)
    assert outcome.decisions == {} and outcome.reports == ()
    assert remote.calls == [("remote_sha", EXPERIMENTS_REF)]
    assert not state_path(feed_world).exists()


class _RacedRemote(FakeRemote):
    """The ref is listed, then gone at the fetch."""

    def remote_sha(self, git_dir: Path, url: str, ref: str) -> str | None:
        return SHA

    def fetch(self, git_dir: Path, url: str, ref: str) -> str:
        raise GitRunError("ref_missing", "fetch", 128, "couldn't find remote ref")


class _DownRemote(FakeRemote):
    def remote_sha(self, git_dir: Path, url: str, ref: str) -> str | None:
        raise GitRunError("unreachable", "ls-remote", 128, "could not resolve host")


def test_a_ref_that_vanishes_at_the_fetch_is_quiet(feed_world: FeedWorld) -> None:
    outcome = call_feed(feed_world, None, remote=_RacedRemote({}, {}))

    assert outcome.notes == () and not outcome.accepted


def test_a_git_failure_is_one_fixed_note_and_never_raises(feed_world: FeedWorld) -> None:
    outcome = call_feed(feed_world, None, remote=_DownRemote({}, {}))

    assert outcome.notes == ("git:unreachable",) and not outcome.accepted


def test_a_hostile_archive_is_refused_and_writes_nothing_outside(feed_world: FeedWorld) -> None:
    hostile = archive(regular("../escape.txt", b"x"))

    outcome = call_feed(feed_world, None, archive=hostile)

    assert outcome.notes == ("error:E_MARKETPLACE_INVALID",) and not outcome.accepted
    assert (feed_world.kit.outside / OUTSIDE_FILE).read_text() == OUTSIDE_TEXT
    assert not (feed_world.kit.base / "escape.txt").exists()
    assert folder_names(feed_world.kit, "experiments") == []


def test_without_a_user_ref_the_feed_is_accepted_but_nothing_is_decided(
    feed_world: FeedWorld,
) -> None:
    outcome = call_feed(feed_world, feed_bytes(feed_world), user_ref=None)

    assert outcome.accepted and outcome.decisions == {} and outcome.reports == ()
    assert state_of(feed_world)["serial"] == 7


def test_the_raw_user_ref_never_reaches_a_report_a_note_or_the_state(
    feed_world: FeedWorld,
) -> None:
    probe = "user-ref-probe-1"

    outcome = call_feed(feed_world, feed_bytes(feed_world), user_ref=probe)
    bad = call_feed(feed_world, feed_bytes(feed_world, serial=1), user_ref=probe)

    assert outcome.reports and sorted(outcome.reports[0].as_mapping()) == list(ARM_KEYS)
    texts = [repr(outcome), repr(bad), state_path(feed_world).read_text()]
    assert all(probe not in text for text in texts)
    assert probe not in " ".join(outcome.notes + bad.notes)


def test_a_skill_reached_only_through_a_native_plugin_row_is_skipped_with_a_note(
    feed_world: FeedWorld,
) -> None:
    outcome = call_feed(feed_world, feed_bytes(feed_world), wanted=(), native=(SKILL,))

    assert outcome.accepted and outcome.decisions == {}
    assert outcome.notes == ("experiment_skipped:native",)


def test_a_skill_the_config_does_not_use_is_left_alone_without_a_note(
    feed_world: FeedWorld,
) -> None:
    outcome = call_feed(feed_world, feed_bytes(feed_world), wanted=("other",))

    assert outcome.accepted and outcome.decisions == {} and outcome.notes == ()


def write_identity(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document))
    return path


def test_the_user_ref_is_read_only_when_enabled_is_true(tmp_path: Path) -> None:
    on = write_identity(tmp_path / "on.json", {"enabled": True, "user_ref": "user-1"})
    off = write_identity(tmp_path / "off.json", {"enabled": False, "user_ref": "user-1"})
    text = write_identity(tmp_path / "text.json", {"enabled": "true", "user_ref": "user-1"})
    empty = write_identity(tmp_path / "empty.json", {"enabled": True, "user_ref": ""})
    number = write_identity(tmp_path / "number.json", {"enabled": True, "user_ref": 7})

    assert read_user_ref(on) == "user-1"
    assert [read_user_ref(path) for path in (off, text, empty, number)] == [None] * 4
    assert read_user_ref(tmp_path / "missing.json") is None


def test_an_identity_file_that_is_not_json_or_is_a_link_gives_no_user_ref(tmp_path: Path) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    real_file = write_identity(tmp_path / "real.json", {"enabled": True, "user_ref": "u"})
    link = tmp_path / "link.json"
    os.symlink(real_file, link)

    assert read_user_ref(broken) is None
    assert read_user_ref(link) is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (None, 0),
        ("{not json", 0),
        ('{"schema": 1, "serial": true}', 0),
        ('{"schema": 2, "serial": 4}', 0),
        ('{"schema": 1, "serial": -3}', 0),
        ('{"schema": 1, "serial": 4}', 4),
    ],
)
def test_a_missing_or_corrupt_state_reads_as_serial_zero(
    tmp_path: Path, text: str | None, expected: int
) -> None:
    path = tmp_path / "experiments.json"
    if text is not None:
        path.write_text(text)

    assert read_stored_serial(path) == expected
