"""`status`: the tier table and the always-on budget read from the projection (`market.status`).

What is pinned here, against this file's own copy of S02 5.5 and the unit text:

- after a `sync_projection` of the fixture pair the table is always-on 1 plugin 1 skill 80
  characters, core 0/0/0, domain 1/1/90, the always-on totals are 1 skill and 80 characters, the
  limits are the defaults (100 skills, 40,000 characters, warn at 8,000) and the state is `ok`;
- no stored release (an empty database, or only another marketplace's) gives the all-zero report
  with `release_id` None and the state `ok`;
- the NEWEST release is read, by ingest order, even when its `published_at` is older; only the
  always-on row feeds the budget, never the skills of core or domain plugins;
- `tier` narrows the table to one row and leaves the budget alone; an unknown tier raises
  `StoreError` (exit 2) without echoing the value;
- the state follows MK-020 at the edges: 100 and 101 skills, 8,000 and 8,001 characters, 40,000
  and 40,001 characters (a total on a limit is inside it), a skill excess beats the warn, a
  character excess beats the warn, and the limits come from the configuration given;
- the state agrees with the A4 row of the gates on every case (the two cannot drift apart);
- the JSON is canonical: keys sorted at every depth, the same bytes for the same report, every
  field of the report present; the table is fixed-width and exact for the fixture;
- `claude_tokens` is injected, optional and passed through; it is copied (a later change of the
  caller's dict does not reach the report), printed with control characters neutralised in the
  table and kept verbatim in the JSON, and an entry that is not text raises `StoreError`;
- a read writes nothing and leaves the connection out of a transaction.

Mutation check, each turns the named tests red: `>=` instead of `>` at the skill cap (the 100
skill cases), the warn threshold compared with the error budget (the 8,001 case), the oldest
release read (the newest test), the JSON keys left unsorted (the JSON shape tests), the skills of
every tier counted as always-on (the newest test and the fixture test).
"""

import json
import sqlite3
from collections.abc import Iterator, Sequence
from dataclasses import replace
from typing import Any, Final

import pytest

from tests.market.support import fixtures, m3db, m3world
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig, effective_gates
from yakiire.market.errors import exit_code_of
from yakiire.market.gate_always_on import a4_budget
from yakiire.market.gate_models import AlwaysOnBudget
from yakiire.market.index import IndexPlugin
from yakiire.market.models import Tier
from yakiire.market.status import StatusReport, TierRow, build_status, render_status
from yakiire.market.store import StoreError
from yakiire.market.sync import sync_projection

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

STORE_EXIT: Final = 2
ALWAYS_ON_LINE: Final = "Always-on: ~35 tok added to every session"
BOUNDARIES: Final = (
    (1, 0, "ok"),
    (99, 7999, "ok"),
    (100, 8000, "ok"),
    (100, 8001, "warn"),
    (1, 40000, "warn"),
    (100, 40000, "warn"),
    (101, 8000, "error"),
    (1, 40001, "error"),
    (101, 40001, "error"),
)
FIXTURE_TEXT: Final = "\n".join(
    (
        "release  01TEST00000000000000000001",
        "source   0000000000000000000000000000000000000001",
        "",
        "tier       plugins  skills  listing_chars",
        "always-on        1       1             80",
        "core             0       0              0",
        "domain           1       1             90",
        "",
        "always-on budget: ok",
        "  skills         1 of 100",
        "  listing chars  80 of 40000 (warns above 8000)",
    )
)


def _sync(
    conn: sqlite3.Connection,
    ids: m3world.FakeIds,
    plugins: Sequence[IndexPlugin] | None,
    number: int = 1,
    *,
    generated_at: str = m3world.DEFAULT_GENERATED_AT,
    marketplace: str = m3world.MARKETPLACE_NAME,
) -> None:
    index = m3world.make_index(
        plugins=plugins,
        source_commit=f"{number:040x}",
        generated_at=generated_at,
        marketplace=marketplace,
    )
    sync_projection(conn, index, now=m3world.FIXED_NOW, new_id=ids)


def _plugin(name: str, tier: str, skills: int, chars: int) -> IndexPlugin:
    held = tuple(
        m3world.make_skill(name, f"skill-{number:03d}", listing_chars=1) for number in range(skills)
    )
    return m3world.make_plugin(name, tier=tier, skills=held, listing_chars=chars)


def _limits(cfg: MarketConfig, skills: int, budget: int, warn: int) -> MarketConfig:
    always_on = replace(
        cfg.tiers.always_on,
        max_skills=skills,
        listing_budget_chars=budget,
        listing_warn_chars=warn,
    )
    return replace(cfg, tiers=replace(cfg.tiers, always_on=always_on))


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    connection = m3db.open_memory_db()
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture
def fixture_world(conn: sqlite3.Connection) -> sqlite3.Connection:
    _sync(conn, m3world.FakeIds(), None)
    return conn


def _release_id(conn: sqlite3.Connection, number: int) -> str:
    row = conn.execute(
        "SELECT release_id FROM mk_releases WHERE source_commit = ?", (f"{number:040x}",)
    ).fetchone()
    return str(row[0])


def _ordered_keys(text: str) -> None:
    def check(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [key for key, _ in pairs]
        assert keys == sorted(keys)
        return dict(pairs)

    json.loads(text, object_pairs_hook=check)


def test_spec_the_fixture_numbers_are_read_after_the_sync(
    fixture_world: sqlite3.Connection,
) -> None:
    report = build_status(fixture_world, DEFAULT_CONFIG)

    assert report == StatusReport(
        release_id=_release_id(fixture_world, 1),
        source_commit=f"{1:040x}",
        tiers=(
            TierRow("always-on", 1, 1, 80),
            TierRow("core", 0, 0, 0),
            TierRow("domain", 1, 1, 90),
        ),
        always_on_skills=1,
        always_on_chars=80,
        max_skills=100,
        listing_budget_chars=40000,
        listing_warn_chars=8000,
        budget_state="ok",
        claude_tokens={},
    )


def test_an_empty_database_gives_the_all_zero_report(conn: sqlite3.Connection) -> None:
    report = build_status(conn, DEFAULT_CONFIG)

    assert report.release_id is None
    assert report.source_commit is None
    assert report.tiers == tuple(TierRow(name, 0, 0, 0) for name in ("always-on", "core", "domain"))
    assert (report.always_on_skills, report.always_on_chars) == (0, 0)
    assert report.budget_state == "ok"
    assert "release  none" in render_status(report, as_json=False)
    assert json.loads(render_status(report, as_json=True))["release_id"] is None


def test_only_the_marketplace_of_the_configuration_is_read(conn: sqlite3.Connection) -> None:
    _sync(conn, m3world.FakeIds(), None, marketplace="other-skills")

    assert build_status(conn, DEFAULT_CONFIG).release_id is None
    other = replace(
        DEFAULT_CONFIG, marketplace=replace(DEFAULT_CONFIG.marketplace, name="other-skills")
    )
    assert build_status(conn, other).release_id == _release_id(conn, 1)


def test_the_newest_release_by_ingest_order_is_read(conn: sqlite3.Connection) -> None:
    ids = m3world.FakeIds()
    _sync(conn, ids, None, 1, generated_at="2026-12-20T00:00:00Z")
    extra = (m3world.pr_tools(), m3world.data_analyst(), _plugin("core-a", "core", 3, 55))
    _sync(conn, ids, extra, 2, generated_at="2026-11-01T00:00:00Z")

    report = build_status(conn, DEFAULT_CONFIG)

    assert report.release_id == _release_id(conn, 2)
    assert report.source_commit == f"{2:040x}"
    assert report.tiers == (
        TierRow("always-on", 1, 1, 80),
        TierRow("core", 1, 3, 55),
        TierRow("domain", 1, 1, 90),
    )
    assert (report.always_on_skills, report.always_on_chars) == (1, 80)


@pytest.mark.parametrize("tier", ["always-on", "core", "domain"])
def test_the_tier_filter_keeps_one_row_and_the_budget(
    fixture_world: sqlite3.Connection, tier: str
) -> None:
    full = build_status(fixture_world, DEFAULT_CONFIG)
    report = build_status(fixture_world, DEFAULT_CONFIG, tier=tier)

    assert report.tiers == tuple(row for row in full.tiers if row.tier == tier)
    assert replace(report, tiers=full.tiers) == full


@pytest.mark.parametrize("tier", ["security", "", "Core", "always_on"])
def test_an_unknown_tier_is_refused_without_echoing_it(
    fixture_world: sqlite3.Connection, tier: str
) -> None:
    with pytest.raises(StoreError) as caught:
        build_status(fixture_world, DEFAULT_CONFIG, tier=tier)

    assert exit_code_of(caught.value) == STORE_EXIT
    assert "tier" in str(caught.value)
    assert not tier or tier not in str(caught.value)


@pytest.mark.parametrize(("skills", "chars", "state"), BOUNDARIES)
def test_the_budget_state_follows_mk_020_at_its_edges(
    conn: sqlite3.Connection, skills: int, chars: int, state: str
) -> None:
    _sync(conn, m3world.FakeIds(), (_plugin("big-on", "always-on", skills, chars),))

    report = build_status(conn, DEFAULT_CONFIG)

    assert (report.always_on_skills, report.always_on_chars) == (skills, chars)
    assert report.budget_state == state
    gate = a4_budget(
        effective_gates(DEFAULT_CONFIG, Tier.ALWAYS_ON),
        AlwaysOnBudget(
            existing_skills=skills,
            existing_listing_chars=chars,
            candidate_skills=0,
            candidate_listing_chars=0,
        ),
        max_skills=report.max_skills,
        max_chars=report.listing_budget_chars,
    )
    assert (report.budget_state == "error") is (not gate.passed)


@pytest.mark.parametrize(
    ("skills", "budget", "warn", "state"),
    [
        (1, 80, 80, "ok"),
        (1, 80, 79, "warn"),
        (0, 80, 80, "error"),
        (1, 79, 10, "error"),
        (5, 200, 40, "warn"),
    ],
)
def test_the_limits_come_from_the_configuration(
    fixture_world: sqlite3.Connection, skills: int, budget: int, warn: int, state: str
) -> None:
    report = build_status(fixture_world, _limits(DEFAULT_CONFIG, skills, budget, warn))

    assert (report.max_skills, report.listing_budget_chars, report.listing_warn_chars) == (
        skills,
        budget,
        warn,
    )
    assert report.budget_state == state


def test_the_fixture_table_is_fixed_width(fixture_world: sqlite3.Connection) -> None:
    report = build_status(fixture_world, DEFAULT_CONFIG)

    assert render_status(report, as_json=False) == FIXTURE_TEXT


def test_the_json_has_every_field_with_sorted_keys(fixture_world: sqlite3.Connection) -> None:
    report = build_status(fixture_world, DEFAULT_CONFIG, claude_tokens={"pr-tools": ALWAYS_ON_LINE})

    text = render_status(report, as_json=True)

    _ordered_keys(text)
    assert json.loads(text) == {
        "release_id": report.release_id,
        "source_commit": f"{1:040x}",
        "tiers": [
            {"tier": "always-on", "plugins": 1, "skills": 1, "listing_chars": 80},
            {"tier": "core", "plugins": 0, "skills": 0, "listing_chars": 0},
            {"tier": "domain", "plugins": 1, "skills": 1, "listing_chars": 90},
        ],
        "always_on_skills": 1,
        "always_on_chars": 80,
        "max_skills": 100,
        "listing_budget_chars": 40000,
        "listing_warn_chars": 8000,
        "budget_state": "ok",
        "claude_tokens": {"pr-tools": ALWAYS_ON_LINE},
    }
    assert "\n" not in text
    assert render_status(report, as_json=True) == text


def test_the_json_is_the_same_bytes_whatever_the_order_of_the_tokens(
    fixture_world: sqlite3.Connection,
) -> None:
    forward = {"a-plugin": "~1 tok", "b-plugin": "~2 tok"}
    backward = {"b-plugin": "~2 tok", "a-plugin": "~1 tok"}

    first = build_status(fixture_world, DEFAULT_CONFIG, claude_tokens=forward)
    second = build_status(fixture_world, DEFAULT_CONFIG, claude_tokens=backward)

    for as_json in (True, False):
        assert render_status(first, as_json=as_json) == render_status(second, as_json=as_json)


def test_the_claude_tokens_are_optional_and_passed_through(
    fixture_world: sqlite3.Connection,
) -> None:
    without = render_status(build_status(fixture_world, DEFAULT_CONFIG), as_json=False)
    report = build_status(fixture_world, DEFAULT_CONFIG, claude_tokens={"pr-tools": ALWAYS_ON_LINE})
    text = render_status(report, as_json=False)

    assert "claude plugin details" not in without
    assert dict(report.claude_tokens) == {"pr-tools": ALWAYS_ON_LINE}
    assert text.startswith(without)
    assert text.endswith(f"claude plugin details:\n  pr-tools  {ALWAYS_ON_LINE}")


def test_the_claude_tokens_are_copied_and_read_only(fixture_world: sqlite3.Connection) -> None:
    given = {"pr-tools": ALWAYS_ON_LINE}
    report = build_status(fixture_world, DEFAULT_CONFIG, claude_tokens=given)

    given["pr-tools"] = "changed"
    given["other"] = "added"
    held: Any = report.claude_tokens

    assert dict(held) == {"pr-tools": ALWAYS_ON_LINE}
    with pytest.raises(TypeError):
        held["x"] = "y"


def test_control_characters_are_neutralised_in_the_table_only(
    fixture_world: sqlite3.Connection,
) -> None:
    hostile = "~9 tok\x1b[31m red\nforged line"
    report = build_status(fixture_world, DEFAULT_CONFIG, claude_tokens={"pr-tools": hostile})

    text = render_status(report, as_json=False)
    payload = json.loads(render_status(report, as_json=True))

    assert "\x1b" not in text
    assert text.splitlines()[-1] == "  pr-tools  ~9 tok?[31m red?forged line"
    assert payload["claude_tokens"] == {"pr-tools": hostile}


@pytest.mark.parametrize("bad", [{"pr-tools": 35}, {5: "~5 tok"}])
def test_a_token_entry_that_is_not_text_is_refused(
    fixture_world: sqlite3.Connection, bad: dict[Any, Any]
) -> None:
    with pytest.raises(StoreError) as caught:
        build_status(fixture_world, DEFAULT_CONFIG, claude_tokens=bad)

    assert exit_code_of(caught.value) == STORE_EXIT
    assert "claude_tokens" in str(caught.value)


def test_a_read_writes_nothing_and_opens_no_transaction(fixture_world: sqlite3.Connection) -> None:
    before = m3db.table_rows(fixture_world)

    report = build_status(fixture_world, DEFAULT_CONFIG, tier="core")
    render_status(report, as_json=True)
    render_status(report, as_json=False)

    assert m3db.table_rows(fixture_world) == before
    assert fixture_world.in_transaction is False
