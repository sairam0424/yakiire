"""S12 step 9, the revocation feed (S12 4.2, 5.10, S12G-5): parse, import, rollback, freshness.

The feed is strict (unknown keys, bad hashes, `name` without `asset_kind` are errors that quote no
input). An import is one transaction: a lower serial is a rollback (rejected, a `fail` ledger event
requested, nothing changed), an equal serial with the same subject is a no-op and with another
subject is rejected, a future `generated_at` is refused, and the age of the feed is read from the
signed `generated_at`, never from the local fetch time.
"""

import copy
import hashlib
import json
import math
from pathlib import Path
from typing import Any

import pytest

from tests.supplychain.store_support import (
    BASIC,
    SAN,
    T0,
    all_kinds,
    apply_feed,
    entry_dict,
    feed_dict,
    feed_text,
    hash_of,
    open_home,
    probe,
    skill_entry,
    table,
)
from yakiire.core.clock import FixedClock, format_utc_ms


def _bad_feeds() -> list[tuple[str, str]]:
    base = feed_dict()

    def changed(edit: Any) -> str:
        copy_of = copy.deepcopy(base)
        edit(copy_of)
        return json.dumps(copy_of)

    def entry(copy_of: Any) -> dict[str, Any]:
        found: dict[str, Any] = copy_of["entries"][0]
        return found

    return [
        ("not json", "{not json"),
        ("a list", "[]"),
        ("unknown top key", changed(lambda c: c.update(extra=1))),
        ("wrong schema", changed(lambda c: c.update(schema="other/1"))),
        ("serial is a bool", changed(lambda c: c.update(serial=True))),
        ("serial is negative", changed(lambda c: c.update(serial=-1))),
        ("serial is text", changed(lambda c: c.update(serial="7"))),
        ("generated_at without Z", changed(lambda c: c.update(generated_at="2026-12-16T09:00:00"))),
        ("impossible date", changed(lambda c: c.update(generated_at="2026-02-31T09:00:00Z"))),
        ("entries not a list", changed(lambda c: c.update(entries={}))),
        ("unknown entry key", changed(lambda c: entry(c).update(extra=1))),
        ("unknown kind", changed(lambda c: entry(c).update(kind="folder"))),
        ("unknown status", changed(lambda c: entry(c).update(status="gone"))),
        ("id with a space", changed(lambda c: entry(c).update(id="a b"))),
        ("63 hex", changed(lambda c: entry(c).update(target={"sha256": "a" * 63}))),
        ("upper-case hex", changed(lambda c: entry(c).update(target={"sha256": "A" * 64}))),
        ("extra target key", changed(lambda c: entry(c).update(target={"sha256": BASIC, "x": 1}))),
        ("duplicate entry", changed(lambda c: c["entries"].append(copy.deepcopy(entry(c))))),
        ("deeply nested array", "[" * 100_000),
        ("deeply nested object", '{"a":' * 100_000),
        (
            "name without asset_kind",
            changed(lambda c: entry(c).update(kind="name", target={"name": "free-money"})),
        ),
        (
            "name with an unknown asset_kind",
            changed(
                lambda c: entry(c).update(
                    kind="name", target={"asset_kind": "agent", "name": "free-money"}
                )
            ),
        ),
    ]


def test_parse_accepts_the_five_kinds_and_the_adr_shaped_entry() -> None:
    from yakiire.supplychain.revocation import parse_feed

    text = feed_text(entries=all_kinds())

    feed = parse_feed(text)

    assert (feed.serial, feed.generated_at) == (7, "2026-12-16T09:00:00Z")
    assert feed.subject_sha256 == hashlib.sha256(text.encode()).hexdigest()
    assert [(e.kind, e.value, e.asset_kind) for e in feed.entries] == [
        ("skill_sha256", BASIC, None),
        ("file_sha256", hash_of("a revoked file"), None),
        ("name", "free-money", "skill"),
        ("publisher", "evil-market", None),
        ("signer", SAN, None),
    ]
    assert feed.entries[0].id == "skill-basic-43b6a6ccd05d"
    assert all(e.status == "active" for e in feed.entries)


@pytest.mark.parametrize(("label", "text"), _bad_feeds(), ids=[each[0] for each in _bad_feeds()])
def test_a_malformed_feed_is_refused_without_quoting_it(label: str, text: str) -> None:
    from yakiire.supplychain.revocation import FeedError, parse_feed

    with pytest.raises(FeedError) as caught:
        parse_feed(text)

    assert caught.value.reason == "revocation_feed_invalid"
    assert BASIC not in str(caught.value)
    assert label


def test_import_applies_a_feed_and_records_its_state(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    text = feed_text(entries=all_kinds())

    outcome = apply_feed(conn, text)

    assert (outcome.status, outcome.entries, outcome.ledger_request) == ("applied", 5, None)
    rows = table(conn, "sec_revocation")
    assert [(r["kind"], r["asset_kind"], r["status"], r["source"]) for r in rows] == [
        ("skill_sha256", None, "active", "marketplace"),
        ("file_sha256", None, "active", "marketplace"),
        ("name", "skill", "active", "marketplace"),
        ("publisher", None, "active", "marketplace"),
        ("signer", None, "active", "marketplace"),
    ]
    assert rows[0]["feed_entry_id"] == "skill-basic-43b6a6ccd05d"
    assert rows[0]["reason"] == "bad"
    assert rows[0]["fetched_at"] == format_utc_ms(T0)
    state = table(conn, "sec_feed_state")
    assert state == [
        {
            "source": "marketplace",
            "serial": 7,
            "generated_at": "2026-12-16T09:00:00Z",
            "fetched_at": format_utc_ms(T0),
            "subject_sha256": hashlib.sha256(text.encode()).hexdigest(),
        }
    ]


def test_a_withdrawn_entry_stops_matching_and_the_index_upserts_one_row(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(serial=7))
    assert probe(conn, skill=BASIC) is not None
    first = table(conn, "sec_revocation")[0]

    apply_feed(conn, feed_text(serial=8, entries=[skill_entry(status="withdrawn", summary="ok")]))

    rows = table(conn, "sec_revocation")
    assert len(rows) == 1
    assert (rows[0]["id"], rows[0]["created_at"]) == (first["id"], first["created_at"])
    assert (rows[0]["status"], rows[0]["reason"]) == ("withdrawn", "ok")
    assert probe(conn, skill=BASIC) is None
    indexes = [str(row[1]) for row in conn.execute("PRAGMA index_list(sec_revocation)")]
    assert "ux_sec_revocation" in indexes


def test_a_lower_serial_is_a_rollback_rejected_with_a_fail_event_requested(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(serial=7))
    before = (table(conn, "sec_revocation"), table(conn, "sec_feed_state"))
    older = feed_text(serial=6, entries=[skill_entry(hash_of("other"), id="other-1")])

    outcome = apply_feed(conn, older, now="2026-12-16T11:00:00Z")

    assert (outcome.status, outcome.reason) == ("rejected", "feed_serial_rollback")
    assert outcome.accepted is False
    request = outcome.ledger_request
    assert request is not None
    assert (request.event, request.subject_key) == ("fail", "feed:marketplace")
    assert dict(request.detail) == {
        "reason": "feed_serial_rollback",
        "serial": 6,
        "stored_serial": 7,
    }
    assert (table(conn, "sec_revocation"), table(conn, "sec_feed_state")) == before


def test_an_equal_serial_of_the_same_feed_is_a_no_op(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    text = feed_text(serial=7)
    apply_feed(conn, text)
    before = (table(conn, "sec_revocation"), table(conn, "sec_feed_state"))

    outcome = apply_feed(conn, text, now="2026-12-16T11:00:00Z")

    assert (outcome.status, outcome.ledger_request, outcome.accepted) == ("noop", None, True)
    assert (table(conn, "sec_revocation"), table(conn, "sec_feed_state")) == before


def test_an_equal_serial_of_another_feed_is_rejected_and_replaces_nothing(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(serial=7))
    before = (table(conn, "sec_revocation"), table(conn, "sec_feed_state"))
    other = feed_text(serial=7, entries=[skill_entry(hash_of("other"), id="other-1")])

    outcome = apply_feed(conn, other, now="2026-12-16T11:00:00Z")

    assert (outcome.status, outcome.reason) == ("rejected", "feed_serial_reused")
    assert outcome.ledger_request is not None
    assert outcome.ledger_request.event == "fail"
    assert (table(conn, "sec_revocation"), table(conn, "sec_feed_state")) == before


def test_a_higher_serial_is_applied_and_each_source_has_its_own_serial(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(serial=7))
    extra = skill_entry(hash_of("other"), id="other-1")

    higher = apply_feed(conn, feed_text(serial=8, entries=[skill_entry(), extra]))
    imported = apply_feed(conn, feed_text(serial=3), source="import")

    assert (higher.status, imported.status) == ("applied", "applied")
    assert len(table(conn, "sec_revocation")) == 3
    state = {row["source"]: row["serial"] for row in table(conn, "sec_feed_state")}
    assert state == {"marketplace": 8, "import": 3}


@pytest.mark.parametrize(
    ("offset_seconds", "expected"), [(300, "applied"), (301, "rejected"), (86_400, "rejected")]
)
def test_a_feed_from_the_future_is_refused_beyond_five_minutes_of_skew(
    tmp_path: Path, offset_seconds: int, expected: str
) -> None:
    conn = open_home(tmp_path)
    generated = format_utc_ms(T0 + offset_seconds * 1000)[:-5] + "Z"

    outcome = apply_feed(conn, feed_text(generated_at=generated))

    assert outcome.status == expected
    if expected == "rejected":
        assert outcome.reason == "feed_from_future"
        assert outcome.ledger_request is not None
        assert table(conn, "sec_revocation") == []
        assert table(conn, "sec_feed_state") == []


def test_an_import_that_fails_part_way_changes_nothing(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import StoreError

    conn = open_home(tmp_path)
    second = hash_of("second")
    conn.execute(
        "CREATE TRIGGER boom BEFORE INSERT ON sec_revocation WHEN NEW.value = '"
        + second
        + "' BEGIN SELECT RAISE(ABORT, 'boom'); END"
    )
    entries = [skill_entry(), skill_entry(second, id="second-1")]

    with pytest.raises(StoreError):
        apply_feed(conn, feed_text(entries=entries))

    assert table(conn, "sec_revocation") == []
    assert table(conn, "sec_feed_state") == []
    assert conn.in_transaction is False


def test_the_age_of_the_feed_is_read_from_generated_at_and_not_from_the_fetch_time(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.revocation import StoreRevocations, feed_age_hours

    conn = open_home(tmp_path)
    assert feed_age_hours(conn, now_ms=T0) is None
    ten_days_old = "2026-12-06T10:00:00Z"

    apply_feed(conn, feed_text(serial=7, generated_at=ten_days_old))

    assert table(conn, "sec_feed_state")[0]["fetched_at"] == format_utc_ms(T0)
    assert feed_age_hours(conn, now_ms=T0) == pytest.approx(240.0)
    assert StoreRevocations(conn, FixedClock(T0)).feed_age_hours == pytest.approx(240.0)
    apply_feed(conn, feed_text(serial=1, generated_at="2026-12-15T10:00:00Z"), source="import")
    # D-6: the oldest feed decides, so the fresh import (24 hours) does not hide the stale one
    assert feed_age_hours(conn, now_ms=T0) == pytest.approx(240.0)


def test_a_stored_time_in_the_future_or_garbage_is_stale_or_an_error(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.revocation import feed_age_hours

    conn = open_home(tmp_path)
    apply_feed(conn, feed_text())
    conn.execute("UPDATE sec_feed_state SET generated_at = '2026-12-18T10:00:00Z'")
    conn.commit()
    assert feed_age_hours(conn, now_ms=T0) == math.inf
    conn.execute("UPDATE sec_feed_state SET generated_at = 'garbage'")
    conn.commit()
    with pytest.raises(StoreError):
        feed_age_hours(conn, now_ms=T0)


def test_a_local_revocation_keeps_its_reference(tmp_path: Path) -> None:
    from yakiire.supplychain.revocation import FeedError, add_local_revocation

    conn = open_home(tmp_path)
    url = "https://advisories.example/skills/1"

    add_local_revocation(
        conn,
        kind="skill_sha256",
        value=BASIC,
        asset_kind=None,
        reason="seen exfiltrating",
        reference=url,
        now_ms=T0,
    )

    row = table(conn, "sec_revocation")[0]
    assert (row["source"], row["status"], row["reference"]) == ("local", "active", url)
    assert (row["feed_entry_id"], row["reason"]) == (None, "seen exfiltrating")
    hit = probe(conn, skill=BASIC)
    assert hit is not None
    assert (hit.source, hit.reference) == ("local", url)
    with pytest.raises(FeedError):
        add_local_revocation(
            conn,
            kind="skill_sha256",
            value="short",
            asset_kind=None,
            reason="x",
            reference=None,
            now_ms=T0,
        )


def test_the_managed_settings_text_lists_the_active_plugin_names() -> None:
    from yakiire.supplychain.revocation import emit_managed_settings, parse_feed

    plugin = {"asset_kind": "plugin"}
    entries = [
        entry_dict("name", {**plugin, "name": "x@y"}, id="p-1"),
        entry_dict("name", {**plugin, "name": "bad@evil"}, id="p-2"),
        entry_dict("name", {**plugin, "name": "gone@evil"}, id="p-3", status="withdrawn"),
        entry_dict("name", {"asset_kind": "skill", "name": "s@t"}, id="s-1"),
        skill_entry(),
    ]

    text = emit_managed_settings(parse_feed(feed_text(entries=entries)).entries)

    assert text == ('{\n  "enabledPlugins": {\n    "bad@evil": false,\n    "x@y": false\n  }\n}\n')


_MAX_SERIAL = 2**63 - 1


def test_the_largest_serial_is_the_one_of_the_spec() -> None:
    from yakiire.supplychain import revocation

    assert revocation.MAX_SERIAL == _MAX_SERIAL


@pytest.mark.parametrize("serial", [0, 1, _MAX_SERIAL - 1])
def test_a_serial_in_range_is_accepted(serial: int) -> None:
    from yakiire.supplychain.revocation import parse_feed

    assert parse_feed(feed_text(serial=serial)).serial == serial


@pytest.mark.parametrize("serial", [-1, _MAX_SERIAL, _MAX_SERIAL + 1])
def test_a_serial_out_of_range_is_refused(serial: int) -> None:
    from yakiire.supplychain.revocation import FeedError, parse_feed

    with pytest.raises(FeedError) as caught:
        parse_feed(feed_text(serial=serial))

    assert "serial" in str(caught.value)


def test_serial_zero_and_the_last_allowed_serial_are_imported_and_ordered(tmp_path: Path) -> None:
    conn = open_home(tmp_path)

    first = apply_feed(conn, feed_text(serial=0))
    again = apply_feed(conn, feed_text(serial=0))
    last = apply_feed(
        conn, feed_text(serial=_MAX_SERIAL - 1, entries=[skill_entry(summary="last")])
    )
    older = apply_feed(conn, feed_text(serial=_MAX_SERIAL - 2))

    assert (first.status, again.status, last.status) == ("applied", "noop", "applied")
    assert (older.status, older.reason) == ("rejected", "feed_serial_rollback")
    assert table(conn, "sec_feed_state")[0]["serial"] == _MAX_SERIAL - 1


@pytest.mark.parametrize("text", ["[" * 100_000, '{"a":' * 100_000])
def test_a_deeply_nested_feed_is_a_typed_error_that_quotes_nothing(text: str) -> None:
    from yakiire.supplychain.revocation import FeedError, parse_feed

    with pytest.raises(FeedError) as caught:
        parse_feed(text)

    assert caught.value.reason == "revocation_feed_invalid"
    assert "[[" not in str(caught.value)
    assert '{"a"' not in str(caught.value)


def test_a_token_in_a_summary_or_a_reference_is_redacted_in_the_stored_row(tmp_path: Path) -> None:
    from tests.supplychain.store_support import TOKEN

    conn = open_home(tmp_path)
    url = f"https://advisories.example/skills/1?key={TOKEN}"
    entry = {**skill_entry(summary=f"sent {TOKEN} out"), "references": [url]}

    apply_feed(conn, feed_text(entries=[entry]))

    row = table(conn, "sec_revocation")[0]
    assert TOKEN not in str(row["reason"])
    assert "<redacted>" in str(row["reason"])
    assert TOKEN not in str(row["reference"])
    assert "<redacted>" in str(row["reference"])
    hit = probe(conn, skill=BASIC)
    assert hit is not None
    assert TOKEN not in repr(hit)


def test_a_long_summary_is_stored_cut_to_500_characters(tmp_path: Path) -> None:
    conn = open_home(tmp_path)

    apply_feed(conn, feed_text(entries=[skill_entry(summary="s" * 1000)]))

    assert 0 < len(str(table(conn, "sec_revocation")[0]["reason"])) <= 500


def test_the_first_reference_of_a_feed_entry_is_stored_and_no_reference_is_none(
    tmp_path: Path,
) -> None:
    conn = open_home(tmp_path)
    first = "https://advisories.example/skills/1"
    entries = [
        {
            **skill_entry(id="with-refs"),
            "references": [first, "https://advisories.example/skills/2"],
        },
        skill_entry(hash_of("other"), id="no-refs"),
    ]

    apply_feed(conn, feed_text(entries=entries))

    stored = {row["feed_entry_id"]: row["reference"] for row in table(conn, "sec_revocation")}
    assert stored == {"with-refs": first, "no-refs": None}
    hit = probe(conn, skill=BASIC)
    assert hit is not None
    assert hit.reference == first


@pytest.mark.parametrize(
    ("ahead_ms", "expected"),
    [(-3_600_000, 1.0), (0, 0.0), (299_999, 0.0), (300_000, 0.0), (300_001, math.inf)],
)
def test_a_stored_time_is_stale_only_beyond_the_five_minutes_of_skew(
    tmp_path: Path, ahead_ms: int, expected: float
) -> None:
    from yakiire.core.clock import parse_utc
    from yakiire.supplychain.revocation import feed_age_hours

    conn = open_home(tmp_path)
    apply_feed(conn, feed_text())
    stored = "2026-12-16T10:05:00Z"
    conn.execute("UPDATE sec_feed_state SET generated_at = ?", (stored,))
    conn.commit()

    age = feed_age_hours(conn, now_ms=parse_utc(stored) - ahead_ms)

    assert age == expected


def test_a_plugin_name_without_a_marketplace_is_left_out_of_the_managed_settings() -> None:
    from yakiire.supplychain.revocation import emit_managed_settings, parse_feed

    plugin = {"asset_kind": "plugin"}
    bare = entry_dict("name", {**plugin, "name": "bare"}, id="p-bare")
    full = entry_dict("name", {**plugin, "name": "x@y"}, id="p-full")

    only_bare = emit_managed_settings(parse_feed(feed_text(entries=[bare])).entries)
    both = emit_managed_settings(parse_feed(feed_text(entries=[bare, full])).entries)

    assert json.loads(only_bare) == {"enabledPlugins": {}}
    assert json.loads(both) == {"enabledPlugins": {"x@y": False}}
