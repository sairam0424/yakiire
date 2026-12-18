"""The scan-to-copy guard primitive (spec 5.5 step 2a).

The whole copy must hash to the hash the gate scanned BEFORE anything is pruned. The full
AT-S03-29 with its database assertions is step 13; this file proves the primitive: the race hook
is a parameter (`after_gate`), never an environment branch, and the refusal is typed, carries both
hashes, and leaves neither a stage nor a destination.
"""

import inspect
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.contracts.w2_pins import (
    HEALME_INSTALLED_SHA256,
    HEALME_RACE_SHA256,
    HEALME_SOURCE_SHA256,
)
from tests.install.skillstore import helpers
from tests.install.support import fixtures
from tests.install.support.skills import CASE_PATH, build_healme
from yakiire.core.folderhash import folder_hash
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import stage_skill

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

ZERO_HASH = "0" * 64


def _healme(tmp_path: Path) -> tuple[Path, Path]:
    src = build_healme(tmp_path / "work" / "src" / "healme")
    parent = tmp_path / "stage"
    parent.mkdir()
    return src, parent / "healme"


def _race(src: Path) -> Callable[[], None]:
    """The race of the pinned fixture: the evals case file changes between gate and copy."""

    def rewrite() -> None:
        (src / CASE_PATH).write_text("y\n")

    return rewrite


def test_scan_to_copy_a_race_is_refused_with_the_pinned_hashes(tmp_path: Path) -> None:
    src, dest = _healme(tmp_path)
    with pytest.raises(InstallError) as caught:
        stage_skill(src, dest, scanned_sha256=HEALME_SOURCE_SHA256, after_gate=_race(src))
    error = caught.value
    assert error.code == "E_SECURITY_GATE"
    assert error.exit_code == 3
    assert error.details["reason"] == "scan_to_copy_race"
    assert error.details["scanned"] == HEALME_SOURCE_SHA256
    assert error.details["observed"] == HEALME_RACE_SHA256
    assert folder_hash(src) == HEALME_RACE_SHA256


def test_scan_to_copy_a_race_leaves_no_stage_and_no_destination(tmp_path: Path) -> None:
    src, dest = _healme(tmp_path)
    with pytest.raises(InstallError):
        stage_skill(src, dest, scanned_sha256=HEALME_SOURCE_SHA256, after_gate=_race(src))
    assert not dest.exists()
    assert list(dest.parent.iterdir()) == []


def test_scan_to_copy_without_a_scanned_hash_the_validated_hash_is_the_reference(
    tmp_path: Path,
) -> None:
    src, dest = _healme(tmp_path)
    with pytest.raises(InstallError) as caught:
        stage_skill(src, dest, after_gate=_race(src))
    assert caught.value.details["scanned"] == HEALME_SOURCE_SHA256
    assert caught.value.details["observed"] == HEALME_RACE_SHA256


@pytest.mark.parametrize("hook", ["none", "noop"])
def test_scan_to_copy_the_clean_install_passes_the_check_before_the_prune(
    hook: str, tmp_path: Path
) -> None:
    """The stage is compared BEFORE `yakiire-evals/` is dropped: comparing the pruned stage to
    the scanned hash would refuse this install, because the pruned stage hashes differently."""
    src, dest = _healme(tmp_path)
    staged = stage_skill(
        src,
        dest,
        scanned_sha256=HEALME_SOURCE_SHA256,
        after_gate=None if hook == "none" else lambda: None,
    )
    assert staged.source_sha256 == HEALME_SOURCE_SHA256
    assert staged.installed_sha256 == HEALME_INSTALLED_SHA256


def _rewrite_skill_md(src: Path) -> None:
    (src / "SKILL.md").write_text((src / "SKILL.md").read_text() + "more\n")


def _add_file(src: Path) -> None:
    (src / "added.txt").write_text("a\n")


def _delete_file(src: Path) -> None:
    (src / "notes.txt").unlink()


def _make_executable(src: Path) -> None:
    (src / "notes.txt").chmod(0o755)


def _rewrite_evals(src: Path) -> None:
    (src / CASE_PATH).write_text("y\n")


@pytest.mark.parametrize(
    "change",
    [_rewrite_skill_md, _add_file, _delete_file, _make_executable, _rewrite_evals],
    ids=lambda fn: fn.__name__.lstrip("_"),
)
def test_scan_to_copy_every_kind_of_change_between_gate_and_copy_is_caught(
    change: Callable[[Path], None], tmp_path: Path
) -> None:
    src = helpers.build_good(tmp_path / "work", "racy", {"notes.txt": "n\n", CASE_PATH: "x\n"})
    parent = tmp_path / "stage"
    parent.mkdir()
    scanned = folder_hash(src)
    with pytest.raises(InstallError) as caught:
        stage_skill(src, parent / "out", scanned_sha256=scanned, after_gate=lambda: change(src))
    assert caught.value.details["scanned"] == scanned
    assert caught.value.details["observed"] == folder_hash(src)
    assert caught.value.details["observed"] != scanned
    assert list(parent.iterdir()) == []


def test_scan_to_copy_a_scanned_hash_that_is_not_the_validated_one_stops_before_the_copy(
    tmp_path: Path,
) -> None:
    src, dest = _healme(tmp_path)
    opened: list[str] = []
    with pytest.raises(InstallError) as caught:
        stage_skill(src, dest, scanned_sha256=ZERO_HASH, before_open=opened.append)
    assert caught.value.code == "E_SECURITY_GATE"
    assert caught.value.details["reason"] == "validate_to_scan_mismatch"
    assert caught.value.details["scanned"] == ZERO_HASH
    assert caught.value.details["observed"] == HEALME_SOURCE_SHA256
    assert opened == []
    assert list(dest.parent.iterdir()) == []


def test_scan_to_copy_the_pruned_hash_is_not_a_valid_scanned_hash(tmp_path: Path) -> None:
    src, dest = _healme(tmp_path)
    with pytest.raises(InstallError) as caught:
        stage_skill(src, dest, scanned_sha256=HEALME_INSTALLED_SHA256)
    assert caught.value.details["reason"] == "validate_to_scan_mismatch"


def test_scan_to_copy_the_callback_runs_once_after_validation_and_before_the_first_open(
    tmp_path: Path,
) -> None:
    src, dest = _healme(tmp_path)
    events: list[str] = []
    stage_skill(
        src,
        dest,
        after_gate=lambda: events.append("gate"),
        before_open=lambda rel: events.append(f"open:{rel}"),
    )
    assert events[0] == "gate"
    assert events.count("gate") == 1
    assert {"open:SKILL.md", f"open:{CASE_PATH}"} <= set(events)


def test_scan_to_copy_the_callback_never_runs_for_a_skill_that_fails_validation(
    tmp_path: Path,
) -> None:
    src = helpers.refusals()[0].build(tmp_path / "work")
    parent = tmp_path / "stage"
    parent.mkdir()
    events: list[str] = []
    with pytest.raises(InstallError):
        stage_skill(src, parent / "out", after_gate=lambda: events.append("gate"))
    assert events == []


def test_scan_to_copy_the_hook_is_a_parameter_with_no_default_effect() -> None:
    parameters = inspect.signature(stage_skill).parameters
    assert parameters["after_gate"].default is None
    assert parameters["scanned_sha256"].default is None
    assert parameters["after_gate"].kind is inspect.Parameter.KEYWORD_ONLY


def test_scan_to_copy_a_failed_copy_after_a_passing_gate_still_leaves_no_stage(
    tmp_path: Path,
) -> None:
    src, dest = _healme(tmp_path)

    def swap_to_link(rel: str) -> None:
        if rel == "SKILL.md":
            (src / rel).unlink()
            (src / rel).symlink_to("elsewhere")

    with pytest.raises(InstallError) as caught:
        stage_skill(src, dest, before_open=swap_to_link)
    assert caught.value.code == "E_SYMLINK_IN_SKILL"
    assert list(dest.parent.iterdir()) == []
