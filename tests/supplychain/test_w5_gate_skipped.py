"""W5-U11 (S12-gate-inputs): the ledger event of an install whose gate was skipped by `--no-scan`.

`skipped_gate_event` builds the event and `append_to` writes it through a ledger; the caller (the
install command of a later wave) does the appending. What is pinned: the event name and the detail
that says the gate was skipped; the folder hash and the tier in the ledger COLUMNS, not only in the
detail; the redaction of every text; the refusals (`ValueError`); the exact call made on the
ledger; a round trip through a real ledger, read back by folder hash; and the imports of the
module (no database library, no revocation module).

The module under test is imported inside the test bodies, so that each test fails on its own while
it is absent.
"""

import dataclasses
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import pytest

from tests.contracts.helpers_a_probe import loaded_modules
from tests.supplychain.ledger_support import BASIC, make_store, open_ledger, stored_rows
from tests.supplychain.store_support import TOKEN

if TYPE_CHECKING:
    from collections.abc import Mapping

    from yakiire.supplychain.gate_skipped import SkippedGateEvent
    from yakiire.supplychain.ledger import LedgerEvent

MODULE: Final = "yakiire.supplychain.gate_skipped"
SKIPPED_DETAIL: Final = {"gate": "skipped", "via": "--no-scan"}
PATH_TEXT: Final = "<path>"
ALICE: Final = "alice"
HOME_PATH: Final = "/Users/alice/skills/basic"
FILE_URL: Final = "file:///home/alice/repo"
FIELDS: Final = ("name", "origin", "actor")


def _event(**overrides: Any) -> "SkippedGateEvent":
    from yakiire.supplychain.gate_skipped import skipped_gate_event

    fields: dict[str, Any] = {
        "kind": "skill",
        "name": "basic",
        "origin": "local",
        "folder_hash": BASIC,
        "tier": "external",
        "actor": "dana",
    }
    return skipped_gate_event(**{**fields, **overrides})


class _RecordingLedger:
    """The one method of the ledger that `append_to` needs; it records the call it receives."""

    def __init__(self) -> None:
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.answer = object()

    def append(
        self,
        event: str,
        subject_key: str,
        *,
        folder_hash: str | None,
        tier: str | None,
        actor: str,
        detail: "Mapping[str, object]",
    ) -> Any:
        self.calls.append(
            (
                (event, subject_key),
                {"folder_hash": folder_hash, "tier": tier, "actor": actor, "detail": detail},
            )
        )
        return self.answer


def test_the_event_is_an_install_event_and_its_detail_says_the_gate_was_skipped() -> None:
    from yakiire.supplychain.ledger import EVENTS

    event = _event()

    assert event.event == "install"
    assert event.event in EVENTS
    assert dict(event.detail) == SKIPPED_DETAIL


def test_the_subject_key_is_kind_name_at_origin() -> None:
    assert _event(kind="plugin", name="tools", origin="git:github.com/o/r").subject_key == (
        "plugin:tools@git:github.com/o/r"
    )


def test_folder_hash_and_tier_are_ledger_columns_and_the_detail_holds_neither() -> None:
    event = _event(folder_hash=BASIC, tier="core")

    assert event.folder_hash == BASIC
    assert event.tier == "core"
    assert BASIC not in json.dumps(dict(event.detail))
    assert set(event.detail) == set(SKIPPED_DETAIL)


def test_a_candidate_with_no_folder_hash_and_no_tier_keeps_both_columns_empty() -> None:
    event = _event(folder_hash=None, tier=None)

    assert event.folder_hash is None
    assert event.tier is None


def test_every_tier_of_the_policy_and_a_lowercase_64_hex_hash_are_accepted() -> None:
    from yakiire.supplychain.policy import TIERS

    assert [_event(tier=tier).tier for tier in TIERS] == list(TIERS)
    assert _event(folder_hash="0123456789abcdef" * 4).folder_hash == "0123456789abcdef" * 4


@pytest.mark.parametrize("field", FIELDS)
def test_a_path_in_a_text_field_becomes_the_placeholder(field: str) -> None:
    value = FILE_URL if field == "origin" else HOME_PATH
    event = _event(**{field: value})

    assert PATH_TEXT in (event.subject_key if field != "actor" else event.actor)
    assert ALICE not in repr(event)


@pytest.mark.parametrize("field", FIELDS)
def test_a_token_in_a_text_field_is_redacted(field: str) -> None:
    event = _event(**{field: f"x-{TOKEN}"})

    assert TOKEN not in repr(event)
    assert "<redacted>" in (event.subject_key if field != "actor" else event.actor)


def test_a_long_text_is_cut_the_way_the_event_payloads_cut_it() -> None:
    from yakiire.supplychain.events import MAX_VALUE_CHARS

    event = _event(name="n" * 1000, actor="a" * 1000)

    assert event.actor == "a" * MAX_VALUE_CHARS
    assert event.subject_key == f"skill:{'n' * MAX_VALUE_CHARS}@local"


@pytest.mark.parametrize("kind", ["a", "skill", "my-skill", "k" * 32])
def test_a_kind_of_lowercase_letters_and_hyphens_is_accepted(kind: str) -> None:
    assert _event(kind=kind).subject_key.startswith(f"{kind}:")


@pytest.mark.parametrize(
    "kind",
    [
        "",
        "Skill",
        "1skill",
        "-skill",
        "skill:x",
        "my_skill",
        "sk ill",
        "k" * 33,
        "skill\n",
        "skiłl",
    ],
)
def test_a_kind_that_is_not_a_short_lowercase_word_is_refused(kind: str) -> None:
    with pytest.raises(ValueError, match="kind"):
        _event(kind=kind)


@pytest.mark.parametrize("field", ["name", "actor", "origin"])
@pytest.mark.parametrize("value", ["", " ", "\t\n"])
def test_an_empty_name_origin_or_actor_is_refused(field: str, value: str) -> None:
    with pytest.raises(ValueError, match=field):
        _event(**{field: value})


@pytest.mark.parametrize(
    "folder_hash",
    [
        "",
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        ("a" * 63) + "\n",
        " " + "a" * 63,
    ],
)
def test_a_folder_hash_that_is_not_64_lowercase_hex_is_refused(folder_hash: str) -> None:
    with pytest.raises(ValueError, match="folder_hash"):
        _event(folder_hash=folder_hash)


@pytest.mark.parametrize("tier", ["", "Core", "internal", "external ", "always_on"])
def test_a_tier_outside_the_policy_tiers_is_refused(tier: str) -> None:
    with pytest.raises(ValueError, match="tier"):
        _event(tier=tier)


def test_the_event_is_frozen_and_its_detail_is_read_only() -> None:
    untyped: Any = _event()

    with pytest.raises(dataclasses.FrozenInstanceError):
        untyped.actor = "mallory"
    with pytest.raises(TypeError):
        untyped.detail["gate"] = "applied"


def test_append_to_makes_exactly_one_call_with_the_columns_as_keywords() -> None:
    event = _event(tier="domain")
    ledger = _RecordingLedger()

    result = event.append_to(ledger)

    assert result is ledger.answer
    assert len(ledger.calls) == 1
    args, keywords = ledger.calls[0]
    assert args == ("install", "skill:basic@local")
    assert set(keywords) == {"folder_hash", "tier", "actor", "detail"}
    assert keywords["folder_hash"] == BASIC
    assert keywords["tier"] == "domain"
    assert keywords["actor"] == "dana"
    assert dict(keywords["detail"]) == SKIPPED_DETAIL


def test_the_event_round_trips_through_a_real_ledger_and_is_read_back_by_folder_hash(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store)
    other = "b" * 64
    _event(folder_hash=other, name="other").append_to(ledger)

    stored: LedgerEvent = _event(tier="external").append_to(ledger)

    rows = [row for row in stored_rows(store.conn) if row["folder_hash"] == BASIC]
    assert len(rows) == 1
    row = rows[0]
    assert row["event"] == "install"
    assert row["subject_key"] == "skill:basic@local"
    assert row["tier"] == "external"
    assert row["actor"] == "dana"
    assert json.loads(row["detail_json"]) == SKIPPED_DETAIL
    assert (stored.id, stored.hash) == (row["id"], row["hash"])
    assert dict(stored.detail) == SKIPPED_DETAIL
    assert ledger.verify_chain().ok


def test_the_module_loads_no_database_library_and_no_revocation_module(tmp_path: Path) -> None:
    loaded = loaded_modules(f"import {MODULE}", cwd=tmp_path)

    assert MODULE in loaded
    assert "sqlite3" not in loaded
    assert "yakiire.supplychain.revocation" not in loaded
    assert "yakiire.supplychain.ledger" not in loaded
