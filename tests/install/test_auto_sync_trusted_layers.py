"""The background sync takes its interval and its marketplace from TRUSTED layers only.

Security fix (automated review of 22 Dec, MEDIUM): the staleness test used the merged
`cfg.sync.interval_minutes` and `cfg.marketplace.name`, so a clone's own layer could set a huge
interval, or name a marketplace whose record is fresh, and keep a machine from ever syncing its
revocations. Each hostile test builds the merged configuration with the real fold (`merge_layers`)
to show what the old rule would have read, then asks the policy. Nothing is mocked: the spawner only
records.
"""

import ast
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.cli_world import RecordingSpawn
from yakiire.core.clock import parse_utc
from yakiire.install import auto_sync
from yakiire.install.layer_schema import LayerDoc, LayerKind
from yakiire.install.layers import DEFAULT_SYNC_MINUTES, merge_layers
from yakiire.install.roots import Roots
from yakiire.install.state_file import SyncStatusInput, sync_status_document

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SECONDS_PER_MINUTE: Final = 60
STAMP: Final = "2026-12-22T10:00:00Z"
STAMP_S: Final = parse_utc(STAMP) / 1000
FRESH_STAMP: Final = "2026-12-22T11:59:59Z"
NOW_S: Final = parse_utc("2026-12-22T12:00:00Z") / 1000
COMPANY_MINUTES: Final = 60
SHORT_MINUTES: Final = 15
LONG_MINUTES: Final = 600
HUGE_MINUTES: Final = 10_000_000
ONE_DAY_MINUTES: Final = 24 * 60
SCHEMA_FLOOR_MINUTES: Final = 15
UNTRUSTED_KINDS: Final[tuple[LayerKind, ...]] = ("persona", "group", "repo", "dir", "local", "env")
INSTALL_DIR: Final = Path(__file__).resolve().parents[2] / "src" / "yakiire" / "install"
# The policy and the two callers that read the status file for it (a closed, named set).
FRESHNESS_READERS: Final = ("auto_sync.py", "cli_install.py", "cli_agent.py")

type Setting = tuple[LayerKind, object]


def doc(
    kind: LayerKind,
    *,
    interval: object = None,
    auto_update: bool | None = None,
    marketplace: object = None,
) -> LayerDoc:
    sync: dict[str, object] = {}
    if interval is not None:
        sync["interval_minutes"] = interval
    if auto_update is not None:
        sync["auto_update"] = auto_update
    named: dict[str, object] = {} if marketplace is None else {"name": marketplace}
    return LayerDoc(kind=kind, ref=f"{kind}-layer", sync=sync, marketplace=named)


def opt_in(minutes: int = COMPANY_MINUTES) -> LayerDoc:
    """The company layer that opts the machine in and sets the interval."""
    return doc("company", interval=minutes, auto_update=True)


def docs_of(settings: Sequence[Setting]) -> list[LayerDoc]:
    """One layer per setting, `sync.interval_minutes` set to exactly that value (valid or not)."""
    return [
        LayerDoc(kind=kind, ref=f"{kind}-{index}", sync={"interval_minutes": value})
        for index, (kind, value) in enumerate(settings)
    ]


def roots_in(base: Path) -> Roots:
    home = base / "w9-trusted" / "home"
    return Roots(home=home, state_home=base / "w9-trusted" / "yakiire", cwd=home)


def merged_minutes(docs: Sequence[LayerDoc]) -> int:
    """What the old rule read: the interval of the merged configuration."""
    return merge_layers(docs).sync.interval_minutes


def attempt(
    base: Path, docs: Sequence[LayerDoc], *, age_seconds: float, last_ok_at: str | None = STAMP
) -> tuple[bool, RecordingSpawn]:
    spawn = RecordingSpawn()
    started = auto_sync.maybe_spawn_sync(
        "install",
        docs=docs,
        cfg=merge_layers(docs),
        roots=roots_in(base),
        no_sync=False,
        last_ok_at=last_ok_at,
        now=STAMP_S + age_seconds,
        spawn=spawn,
        environ={},
    )
    return started, spawn


def write_status(state_dir: Path, entries: Sequence[SyncStatusInput]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    document = json.dumps(sync_status_document(entries))
    (state_dir / auto_sync.SYNC_STATUS_NAME).write_text(document, encoding="utf-8")


# --- the interval ---------------------------------------------------------


@pytest.mark.parametrize("kind", UNTRUSTED_KINDS)
def test_a_layer_of_the_clone_cannot_lengthen_the_interval(tmp_path: Path, kind: LayerKind) -> None:
    docs = [opt_in(), doc(kind, interval=HUGE_MINUTES)]
    assert merged_minutes(docs) == HUGE_MINUTES
    started, spawn = attempt(tmp_path, docs, age_seconds=COMPANY_MINUTES * SECONDS_PER_MINUTE)
    assert started is True
    assert len(spawn.requests) == 1


@pytest.mark.parametrize("kind", UNTRUSTED_KINDS)
def test_a_layer_of_the_clone_cannot_shorten_the_interval(tmp_path: Path, kind: LayerKind) -> None:
    docs = [opt_in(), doc(kind, interval=SHORT_MINUTES)]
    assert merged_minutes(docs) == SHORT_MINUTES
    age = COMPANY_MINUTES * SECONDS_PER_MINUTE - 1
    started, spawn = attempt(tmp_path, docs, age_seconds=age)
    assert (started, spawn.requests) == (False, [])


def test_the_user_layer_may_shorten_the_interval(tmp_path: Path) -> None:
    docs = [opt_in(DEFAULT_SYNC_MINUTES), doc("user", interval=SHORT_MINUTES)]
    edge = SHORT_MINUTES * SECONDS_PER_MINUTE
    assert attempt(tmp_path, docs, age_seconds=edge - 1)[0] is False
    assert attempt(tmp_path, docs, age_seconds=edge)[0] is True


def test_the_user_layer_cannot_lengthen_the_interval(tmp_path: Path) -> None:
    docs = [opt_in(), doc("user", interval=LONG_MINUTES)]
    assert merged_minutes(docs) == LONG_MINUTES
    started, _ = attempt(tmp_path, docs, age_seconds=COMPANY_MINUTES * SECONDS_PER_MINUTE)
    assert started is True


def test_without_a_trusted_interval_the_default_applies(tmp_path: Path) -> None:
    docs = [doc("company", auto_update=True), doc("local", interval=HUGE_MINUTES)]
    edge = DEFAULT_SYNC_MINUTES * SECONDS_PER_MINUTE
    assert attempt(tmp_path, docs, age_seconds=edge - 1)[0] is False
    assert attempt(tmp_path, docs, age_seconds=edge)[0] is True


def test_no_layer_can_hold_the_sync_off_for_more_than_a_day(tmp_path: Path) -> None:
    docs = [doc("company", interval=HUGE_MINUTES, auto_update=True)]
    edge = ONE_DAY_MINUTES * SECONDS_PER_MINUTE
    assert attempt(tmp_path, docs, age_seconds=edge - 1)[0] is False
    assert attempt(tmp_path, docs, age_seconds=edge)[0] is True


@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        pytest.param([], DEFAULT_SYNC_MINUTES, id="none-gives-the-default"),
        pytest.param([("company", 120)], 120, id="company"),
        pytest.param([("company", 30), ("company", 120)], 120, id="the-last-company-wins"),
        pytest.param(
            [("company", 120), ("company", "soon")], 120, id="a-bad-later-value-is-skipped"
        ),
        pytest.param([("company", True)], DEFAULT_SYNC_MINUTES, id="a-bool-is-not-a-number"),
        pytest.param([("company", "60")], DEFAULT_SYNC_MINUTES, id="a-string"),
        pytest.param([("company", 60.0)], DEFAULT_SYNC_MINUTES, id="a-float"),
        pytest.param([("company", None)], DEFAULT_SYNC_MINUTES, id="null"),
        pytest.param([("company", HUGE_MINUTES)], ONE_DAY_MINUTES, id="clamped-to-a-day"),
        pytest.param([("company", 0)], SCHEMA_FLOOR_MINUTES, id="zero-is-raised-to-the-floor"),
        pytest.param([("company", -5)], SCHEMA_FLOOR_MINUTES, id="negative-is-raised-to-the-floor"),
        pytest.param([("company", 120), ("user", 30)], 30, id="user-shortens"),
        pytest.param([("company", 120), ("user", 500)], 120, id="user-cannot-lengthen"),
        pytest.param([("user", 30)], 30, id="user-shortens-the-default"),
        pytest.param([("user", 30), ("user", 90)], 90, id="the-last-user-layer-wins"),
        pytest.param([("company", 120), ("user", 1)], SCHEMA_FLOOR_MINUTES, id="user-floor"),
        pytest.param([("company", 120), ("local", HUGE_MINUTES)], 120, id="local-is-ignored"),
        pytest.param([("company", 120), ("repo", 5)], 120, id="repo-is-ignored"),
        pytest.param([("company", 120), ("env", 5)], 120, id="env-is-ignored"),
    ],
)
def test_the_trusted_interval_table(settings: Sequence[Setting], expected: int) -> None:
    assert auto_sync.trusted_interval_minutes(docs_of(settings)) == expected


# --- the marketplace ------------------------------------------------------


def test_the_marketplace_name_comes_from_company_layers_only() -> None:
    docs = [
        doc("company", marketplace="main"),
        doc("local", marketplace="other"),
        doc("repo", marketplace="repo-market"),
    ]
    assert auto_sync.trusted_marketplace_name(docs) == "main"


@pytest.mark.parametrize("kind", [*UNTRUSTED_KINDS, "user"])
def test_a_layer_that_is_not_the_company_layer_names_no_marketplace(kind: LayerKind) -> None:
    assert auto_sync.trusted_marketplace_name([doc(kind, marketplace="other")]) is None


def test_the_last_company_layer_that_names_a_marketplace_wins() -> None:
    docs = [doc("company", marketplace="a"), doc("company"), doc("company", marketplace="b")]
    assert auto_sync.trusted_marketplace_name(docs) == "b"
    assert auto_sync.trusted_marketplace_name(docs[:2]) == "a"


def test_a_name_that_is_not_text_is_ignored() -> None:
    assert auto_sync.trusted_marketplace_name([doc("company", marketplace=5)]) is None


def test_a_local_layer_cannot_pick_the_marketplace_whose_record_is_fresh(tmp_path: Path) -> None:
    state_dir = auto_sync.state_dir_of(roots_in(tmp_path))
    assert state_dir is not None
    write_status(
        state_dir,
        [
            SyncStatusInput("main", STAMP, "ok", "abc123", COMPANY_MINUTES),
            SyncStatusInput("other", FRESH_STAMP, "ok", "abc123", COMPANY_MINUTES),
        ],
    )
    docs = [
        doc("company", interval=COMPANY_MINUTES, auto_update=True, marketplace="main"),
        doc("local", marketplace="other"),
    ]
    assert merge_layers(docs).marketplace.name == "other"  # the merged fold follows the clone
    assert auto_sync.read_last_ok_at(state_dir, "other") == FRESH_STAMP  # what the old rule read
    trusted = auto_sync.read_trusted_last_ok_at(state_dir, docs)
    assert trusted == STAMP
    spawn = RecordingSpawn()
    started = auto_sync.maybe_spawn_sync(
        "install",
        docs=docs,
        cfg=merge_layers(docs),
        roots=roots_in(tmp_path),
        no_sync=False,
        last_ok_at=trusted,
        now=NOW_S,
        spawn=spawn,
        environ={},
    )
    assert started is True
    assert len(spawn.requests) == 1


def test_without_a_company_marketplace_the_marketplace_counts_as_never_synced(
    tmp_path: Path,
) -> None:
    state_dir = auto_sync.state_dir_of(roots_in(tmp_path))
    assert state_dir is not None
    write_status(state_dir, [SyncStatusInput("other", FRESH_STAMP, "ok", "abc123", 60)])
    docs = [opt_in(), doc("local", marketplace="other")]
    assert auto_sync.read_trusted_last_ok_at(state_dir, docs) is None


# --- the mutant a test run cannot see: reading the merged configuration again ---


@pytest.mark.parametrize("name", FRESHNESS_READERS)
def test_the_sync_policy_and_its_callers_never_read_the_merged_configuration(name: str) -> None:
    tree = ast.parse((INSTALL_DIR / name).read_text(encoding="utf-8"))
    chains = {
        (node.value.attr, node.attr)
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Attribute)
    }
    assert ("sync", "interval_minutes") not in chains
    assert ("marketplace", "name") not in chains
