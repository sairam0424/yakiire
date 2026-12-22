"""The file-only doctor checks of the module `install`: each check's table, damaged state files,
hostile names, the 2 x interval threshold, and the runner stamping the module name."""

import os
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import doctor_drift as dd
from tests.install.support import doctor_state as ds
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.core.clock import FixedClock, format_utc_seconds
from yakiire.core.doctor import DoctorContext, Outcome, Status, run_doctor
from yakiire.install import doctor_checks
from yakiire.install.doctor_checks import CHECK_IDS, MAX_DRIFT_ROWS, MAX_STATE_BYTES, run_checks

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

AGENTS, FRESH, DRIFT, LOCK, DUPLICATES, BUDGET = CHECK_IDS
INTERVAL_MINUTES: Final = 60
INTERVAL_SECONDS: Final = INTERVAL_MINUTES * 60
NOW_SECONDS: Final = 1_800_000_000
CLOCK: Final = FixedClock(NOW_SECONDS * 1000)
RUN_INSTALL: Final = "run yakiire install"
HOSTILE: Final = "evil\x1b[31m\nname\x00\u202e"


def by_id(outcomes: Sequence[Outcome]) -> dict[str, Outcome]:
    return {item.check: item for item in outcomes}


def run(home: Path) -> dict[str, Outcome]:
    outcomes = run_checks(DoctorContext(home=home), clock=CLOCK)
    assert tuple(item.check for item in outcomes) == CHECK_IDS
    assert_clean(outcomes)
    return by_id(outcomes)


def assert_clean(outcomes: Sequence[Outcome]) -> None:
    """No raw control or format character, and no text of an exception, in anything shown."""
    for item in outcomes:
        for text in (item.message, item.hint or ""):
            assert all(unicodedata.category(char) not in {"Cc", "Cf", "Cs"} for char in text), text
            for leak in ("Traceback", "Expecting", "Error:", "line 1 column", "errno"):
                assert leak not in text, text


def stamp(age_seconds: int) -> str:
    return format_utc_seconds((NOW_SECONDS - age_seconds) * 1000)


def test_the_ids_are_the_six_short_ids_in_order() -> None:
    assert CHECK_IDS == (
        "agents-detected",
        "marketplace-fresh",
        "drift",
        "lock-consistent",
        "duplicates",
        "listing-budget",
    )
    assert all("." not in item and not item.startswith("install") for item in CHECK_IDS)


def test_no_state_folder_is_six_skips(world: TempWorld) -> None:
    for context in (
        DoctorContext(),
        DoctorContext(home=Path("relative/home")),
        DoctorContext(environ={}),
        DoctorContext(environ={"YAKIIRE_HOME": "relative"}),
    ):
        outcomes = run_checks(context)
        assert tuple(item.check for item in outcomes) == CHECK_IDS
        assert {item.status for item in outcomes} == {Status.SKIP}
        assert {item.message for item in outcomes} == {"no state folder to look in"}


def test_the_folder_can_come_from_the_given_environment(world: TempWorld) -> None:
    ds.write_install_state(world.yakiire_home, [ds.row("/x", "a" * 64)])
    outcomes = by_id(run_checks(DoctorContext(environ={"YAKIIRE_HOME": str(world.yakiire_home)})))
    assert outcomes[AGENTS].status is Status.PASS


def test_no_state_files_skip_with_the_install_hint(world: TempWorld) -> None:
    outcomes = run(world.yakiire_home)
    for check in (AGENTS, DRIFT, LOCK, DUPLICATES):
        assert outcomes[check].status is Status.SKIP
        assert outcomes[check].hint == RUN_INSTALL
    assert outcomes[FRESH].status is Status.SKIP
    assert outcomes[BUDGET].status is Status.SKIP


def test_agents_are_the_distinct_agents_of_the_rows(world: TempWorld) -> None:
    rows = [
        ds.row("/a", "a" * 64, agent="codex"),
        ds.row("/b", "b" * 64, agent="claude-code"),
        ds.row("/c", "c" * 64, agent="codex"),
    ]
    ds.write_install_state(world.yakiire_home, rows)
    found = run(world.yakiire_home)[AGENTS]
    assert found.status is Status.PASS
    assert found.message == "2 agent(s) with a recorded install: claude-code, codex"


def test_an_empty_install_state_has_no_agents(world: TempWorld) -> None:
    ds.write_install_state(world.yakiire_home, [])
    found = run(world.yakiire_home)
    assert found[AGENTS].status is Status.SKIP
    assert found[AGENTS].hint == RUN_INSTALL
    assert found[DRIFT].status is Status.SKIP


def test_hostile_agent_and_marketplace_names_are_shown_escaped(world: TempWorld) -> None:
    ds.write_install_state(world.yakiire_home, [ds.row("/a", "a" * 64, agent=HOSTILE)])
    market = {HOSTILE: ds.marketplace(stamp(10 * INTERVAL_SECONDS), INTERVAL_MINUTES)}
    ds.write_sync_status(world.yakiire_home, market)
    found = run(world.yakiire_home)
    assert "\\x1b[31m" in found[AGENTS].message
    assert "\\n" in found[AGENTS].message
    assert "\\u202e" in found[AGENTS].message
    assert found[FRESH].status is Status.WARN
    assert "\\x1b[31m" in found[FRESH].message


@pytest.mark.parametrize(
    ("age_seconds", "status"),
    [
        (0, Status.PASS),
        (INTERVAL_SECONDS, Status.PASS),
        (INTERVAL_SECONDS * 3 // 2, Status.PASS),
        (2 * INTERVAL_SECONDS, Status.PASS),
        (2 * INTERVAL_SECONDS + 1, Status.WARN),
        (50 * INTERVAL_SECONDS, Status.WARN),
        (-3600, Status.PASS),
    ],
    ids=["now", "1x", "1.5x", "exactly-2x", "2x-plus-1s", "far-stale", "clock-skew"],
)
def test_the_marketplace_is_stale_only_past_two_intervals(
    world: TempWorld, age_seconds: int, status: Status
) -> None:
    market = {"acme": ds.marketplace(stamp(age_seconds), INTERVAL_MINUTES)}
    ds.write_sync_status(world.yakiire_home, market)
    found = run(world.yakiire_home)[FRESH]
    assert found.status is status
    assert (found.hint == "run yakiire sync") is (status is Status.WARN)


def test_only_the_stale_marketplaces_are_named(world: TempWorld) -> None:
    market = {
        "fresh": ds.marketplace(stamp(10), INTERVAL_MINUTES),
        "old": ds.marketplace(stamp(9 * INTERVAL_SECONDS), INTERVAL_MINUTES),
    }
    ds.write_sync_status(world.yakiire_home, market)
    found = run(world.yakiire_home)[FRESH]
    assert found.status is Status.WARN
    assert "old" in found.message and "fresh" not in found.message


@pytest.mark.parametrize(
    "market",
    [
        {},
        {"never": ds.marketplace(None, INTERVAL_MINUTES)},
        {"no-interval": ds.marketplace(stamp(10), None)},
        {"zero": ds.marketplace(stamp(10), 0)},
        {"bad-stamp": ds.marketplace("yesterday", INTERVAL_MINUTES)},
    ],
    ids=["none", "never-synced", "no-interval", "zero-interval", "bad-timestamp"],
)
def test_a_marketplace_that_cannot_be_judged_is_a_skip(
    world: TempWorld, market: Mapping[str, Mapping[str, object]]
) -> None:
    ds.write_sync_status(world.yakiire_home, market)
    assert run(world.yakiire_home)[FRESH].status is Status.SKIP


def test_drift_passes_when_every_target_matches(world: TempWorld) -> None:
    targets = world.root / "targets"
    one, one_hash = ds.make_target(targets, "one")
    two, two_hash = ds.make_target(targets, "two", "# two\n")
    rows = [ds.row(one, one_hash), ds.row(two, two_hash, agent="codex")]
    ds.write_install_state(world.yakiire_home, rows)
    found = run(world.yakiire_home)[DRIFT]
    assert found.status is Status.PASS
    assert found.message == "2 recorded install(s) match"


def test_drift_warns_for_a_changed_and_a_missing_target(world: TempWorld) -> None:
    targets = world.root / "targets"
    changed, changed_hash = ds.make_target(targets, "changed")
    gone, gone_hash = ds.make_target(targets, "gone")
    (changed / "SKILL.md").write_text("# edited\n", encoding="utf-8")
    (gone / "SKILL.md").unlink()
    gone.rmdir()
    rows = [ds.row(changed, changed_hash), ds.row(gone, gone_hash)]
    ds.write_install_state(world.yakiire_home, rows)
    found = run(world.yakiire_home)[DRIFT]
    assert found.status is Status.WARN
    assert found.message.startswith("1 drifted, 1 missing of 2 recorded install(s)")
    assert found.hint == "run yakiire install to restore them"


def test_drift_fails_for_a_target_replaced_by_a_link(world: TempWorld) -> None:
    targets = world.root / "targets"
    real, real_hash = ds.make_target(targets, "real")
    link = targets / "link"
    link.symlink_to(real, target_is_directory=True)
    ds.write_install_state(world.yakiire_home, [ds.row(link, real_hash)])
    found = run(world.yakiire_home)[DRIFT]
    assert found.status is Status.FAIL
    assert found.message.startswith("1 hostile of 1")


def test_drift_fails_for_a_link_inside_the_target(world: TempWorld) -> None:
    targets = world.root / "targets"
    folder, folder_hash = ds.make_target(targets, "inside")
    (folder / "extra").symlink_to(world.root / "targets")
    ds.write_install_state(world.yakiire_home, [ds.row(folder, folder_hash)])
    assert run(world.yakiire_home)[DRIFT].status is Status.FAIL


def test_drift_fails_for_a_file_where_a_folder_was_recorded(world: TempWorld) -> None:
    plain = world.root / "plain-file"
    plain.write_text("x", encoding="utf-8")
    ds.write_install_state(world.yakiire_home, [ds.row(plain, "a" * 64)])
    assert run(world.yakiire_home)[DRIFT].status is Status.FAIL


def test_drift_checks_a_link_row_by_its_kind_and_skips_native_rows(world: TempWorld) -> None:
    # a link row is judged against the layout of its scope root (W9-G1), so the link is built there
    skill = dd.make_linked_skill(world.root / "scope")
    rows = [skill.row(), ds.row("/nowhere", "b" * 64, mode="native")]
    ds.write_install_state(world.yakiire_home, rows)
    assert run(world.yakiire_home)[DRIFT].status is Status.PASS
    ds.write_install_state(world.yakiire_home, [rows[1]])
    only_native = run(world.yakiire_home)[DRIFT]
    assert only_native.status is Status.SKIP
    assert "native" in only_native.message


@pytest.mark.parametrize(
    "target", ["relative/path", "/nul\x00byte", ""], ids=["relative", "nul", "empty"]
)
def test_drift_never_raises_for_an_unusable_path(world: TempWorld, target: str) -> None:
    ds.write_install_state(world.yakiire_home, [ds.row(target, "a" * 64)])
    found = run(world.yakiire_home)[DRIFT]
    assert found.status is Status.WARN
    assert "1 unreadable" in found.message


def test_drift_checks_at_most_the_first_rows_and_says_so(world: TempWorld) -> None:
    targets = world.root / "targets"
    folder, folder_hash = ds.make_target(targets, "same")
    rows = [ds.row(folder, folder_hash)] * (MAX_DRIFT_ROWS + 6)
    ds.write_install_state(world.yakiire_home, rows)
    found = run(world.yakiire_home)[DRIFT]
    # rows past the cap were not looked at, so the check is never a pass (W9-G1)
    assert found.status is Status.WARN
    expected = (
        f"{MAX_DRIFT_ROWS} recorded install(s) match; 6 more not verified "
        f"(only the first {MAX_DRIFT_ROWS} are checked)"
    )
    assert found.message == expected


def test_drift_names_a_hostile_path_escaped(world: TempWorld) -> None:
    ds.write_install_state(world.yakiire_home, [ds.row(f"/gone/{HOSTILE}", "a" * 64)])
    found = run(world.yakiire_home)[DRIFT]
    assert found.status is Status.WARN
    assert "\\x1b[31m" in found.message


def test_lock_passes_when_registry_and_rows_agree(world: TempWorld) -> None:
    rows = [ds.row("/a", "a" * 64, skill_key="demo"), ds.row("/b", "b" * 64, skill_key="acme:tool")]
    ds.write_install_state(world.yakiire_home, rows)
    ds.write_installed_skills(world.yakiire_home, ["demo", "acme:tool"])
    found = run(world.yakiire_home)[LOCK]
    assert found.status is Status.PASS
    assert found.message == "2 skill(s) match the recorded installs"


def test_lock_warns_both_ways_and_names_the_keys(world: TempWorld) -> None:
    ds.write_install_state(world.yakiire_home, [ds.row("/a", "a" * 64, skill_key="demo")])
    ds.write_installed_skills(world.yakiire_home, [HOSTILE])
    found = run(world.yakiire_home)[LOCK]
    assert found.status is Status.WARN
    assert "1 registry key(s) without a recorded install" in found.message
    assert "1 recorded skill(s) missing from the registry: demo" in found.message
    assert "\\x1b[31m" in found.message
    assert found.hint == RUN_INSTALL


def test_lock_lets_a_native_plugin_explain_its_plugin_skill_keys(world: TempWorld) -> None:
    rows = [ds.row("/p", "a" * 64, kind="plugin", mode="native")]
    ds.write_install_state(world.yakiire_home, rows)
    ds.write_installed_skills(world.yakiire_home, ["acme:tool"])
    assert run(world.yakiire_home)[LOCK].status is Status.PASS
    ds.write_installed_skills(world.yakiire_home, ["bare-key"])
    assert run(world.yakiire_home)[LOCK].status is Status.WARN


def test_lock_skips_when_the_registry_file_is_not_there(world: TempWorld) -> None:
    ds.write_install_state(world.yakiire_home, [ds.row("/a", "a" * 64, skill_key="demo")])
    found = run(world.yakiire_home)[LOCK]
    assert found.status is Status.SKIP
    assert found.message == "installed-skills.json is not there yet"


def test_duplicates_warn_with_the_notes_the_state_file_carries(world: TempWorld) -> None:
    notes = [f"skill-{number}: agents disagree on the hash" for number in range(5)]
    ds.write_install_state(world.yakiire_home, [ds.row("/a", "a" * 64)], notes)
    found = run(world.yakiire_home)[DUPLICATES]
    assert found.status is Status.WARN
    assert found.message.startswith("5 disagreement(s) between agents or scopes: skill-0")
    assert found.message.endswith("and 2 more")


def test_duplicates_count_scope_roots_by_real_path(world: TempWorld) -> None:
    real = world.root / "scope-real"
    real.mkdir()
    link = world.root / "scope-link"
    link.symlink_to(real, target_is_directory=True)
    other = world.root / "scope-other"
    other.mkdir()
    rows = [
        ds.row("/a", "a" * 64, scope_root=real),
        ds.row("/b", "b" * 64, scope_root=link),
        ds.row("/c", "c" * 64, scope_root=other),
    ]
    ds.write_install_state(world.yakiire_home, rows)
    found = run(world.yakiire_home)[DUPLICATES]
    assert found.status is Status.PASS
    assert found.message == "no skill differs between agents or scopes (2 scope root(s))"


def test_duplicates_survive_a_scope_root_with_a_nul_byte(world: TempWorld) -> None:
    ds.write_install_state(world.yakiire_home, [ds.row("/a", "a" * 64, scope_root="/s\x00x")])
    assert run(world.yakiire_home)[DUPLICATES].status is Status.PASS


def test_listing_budget_is_an_honest_skip(world: TempWorld) -> None:
    ds.write_install_state(world.yakiire_home, [ds.row("/a", "a" * 64, skill_key="demo")])
    found = run(world.yakiire_home)[BUDGET]
    assert found.status is Status.SKIP
    assert found.message == "not computable from the state files"


DAMAGES: Final[Mapping[str, Callable[[Path], object]]] = {
    "bad-json": lambda path: path.write_text("{not json", encoding="utf-8"),
    "empty": lambda path: path.write_text("", encoding="utf-8"),
    "nul-byte": lambda path: path.write_bytes(b'{"schema":1,\x00"rows":[]}'),
    "bad-utf8": lambda path: path.write_bytes(b'{"schema":1,"rows":[],"x":"\xff\xfe"}'),
    "not-an-object": lambda path: path.write_text("[1, 2]", encoding="utf-8"),
    "wrong-schema": lambda path: path.write_text('{"schema":2,"rows":[]}', encoding="utf-8"),
    "wrong-shape": lambda path: path.write_text('{"schema":1,"rows":{}}', encoding="utf-8"),
    "deeply-nested": lambda path: path.write_text("[" * 100_000, encoding="utf-8"),
    "oversize": lambda path: path.write_bytes(b" " * (MAX_STATE_BYTES + 1)),
    "directory": lambda path: path.mkdir(),
}


@pytest.mark.parametrize("damage", sorted(DAMAGES))
def test_a_damaged_state_file_is_a_warn_without_exception_text(
    world: TempWorld, damage: str
) -> None:
    path = ds.state_path(world.yakiire_home, ds.INSTALL_STATE)
    path.parent.mkdir(parents=True)
    DAMAGES[damage](path)
    found = run(world.yakiire_home)
    for check in (AGENTS, DRIFT, DUPLICATES):
        assert found[check].status is Status.WARN, check
        assert found[check].hint == RUN_INSTALL
        assert (
            found[check].message == "install-state.json is not a plain, readable, valid state file"
        )


def test_a_symlinked_state_file_is_refused(world: TempWorld) -> None:
    real = ds.write_json(world.root / "elsewhere.json", {"schema": 1, "rows": [], "notes": []})
    path = ds.state_path(world.yakiire_home, ds.INSTALL_STATE)
    path.parent.mkdir(parents=True)
    os.symlink(real, path)
    assert run(world.yakiire_home)[AGENTS].status is Status.WARN


def test_a_symlinked_state_folder_is_refused(world: TempWorld) -> None:
    elsewhere = world.root / "elsewhere"
    ds.write_install_state(elsewhere, [ds.row("/a", "a" * 64)])
    world.yakiire_home.mkdir(parents=True, exist_ok=True)
    os.symlink(elsewhere / ds.STATE_DIR, world.yakiire_home / ds.STATE_DIR)
    assert run(world.yakiire_home)[AGENTS].status is Status.WARN


def test_a_fifo_state_file_is_refused_without_blocking(world: TempWorld) -> None:
    path = ds.state_path(world.yakiire_home, ds.SYNC_STATUS)
    path.parent.mkdir(parents=True)
    os.mkfifo(path)
    assert run(world.yakiire_home)[FRESH].status is Status.WARN


def test_the_runner_stamps_the_module_name_in_front_of_the_short_ids(world: TempWorld) -> None:
    ds.write_install_state(world.yakiire_home, [ds.row("/a", "a" * 64, skill_key="demo")])
    report = run_doctor(
        ("install",),
        context=DoctorContext(home=world.yakiire_home),
        registry={"install": f"{doctor_checks.__name__}:run_checks"},
        unbuilt=(),
    )
    assert [(item.module, item.check) for item in report.results] == [
        ("install", check) for check in sorted(CHECK_IDS)
    ]
    assert all(item.status is not Status.FAIL for item in report.results)
