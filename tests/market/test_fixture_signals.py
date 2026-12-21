"""The three signals files of market-min carry the GateEvidence key set of S02 4.2.

The key sets below are this module's own literal copy of the 4.2 `GateEvidence` example. A key
added to or dropped from a file, a duplicate key, a changed type, or a variant that differs from
`data-analyst-pass.json` anywhere but its one named leaf turns a test here red.

Mutation check: one unknown key added to `data-analyst-pass.json` turns the key-set tests red (and
the size and sha256 pin of `test_fixture_market_min`); `errors.failed` 3 in the low-n file turns
the difference test red.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
PLUGIN: Final = oracles.FIXTURE_ROOT / "plugins/domain/data/data-analyst"
PASS: Final = "data-analyst-pass"
NAMES: Final = (PASS, "data-analyst-fail-error", "data-analyst-low-n")
STAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"
MODEL: Final = "us.anthropic.claude-sonnet-5-5"

TOP_LEVEL_KEYS: Final = (
    "plugin",
    "version",
    "content_hash",
    "current_tier",
    "first_released_at",
    "hash_first_seen_at",
    "tier_entered_at",
    "lint",
    "eval",
    "ablation",
    "supported_models",
    "usage",
    "retention",
    "errors",
    "median_tokens_per_use",
    "scan",
    "provenance_level",
    "maintainers",
    "readme_has_rollback",
    "weekly_quality",
    "canary_passed",
)
NESTED_KEYS: Final = {
    "lint": {"blocking_failures", "nonblocking_passed", "nonblocking_total"},
    "eval": {"runs_passed", "runs_total", "last_pass_at"},
    "usage": {"users_28d", "teams_28d", "active_users_28d", "p95_users_28d_in_tier"},
    "retention": {"activated", "retained"},
    "errors": {"invocations", "failed"},
    "scan": {"recommendation", "complete"},
}
ABLATION_ENTRY_KEYS: Final = {"skill", "verdicts"}
STAMP_KEYS: Final = ("first_released_at", "hash_first_seen_at", "tier_entered_at")
COUNTERS: Final = (
    ("lint", "blocking_failures"),
    ("lint", "nonblocking_passed"),
    ("lint", "nonblocking_total"),
    ("eval", "runs_passed"),
    ("eval", "runs_total"),
    ("usage", "users_28d"),
    ("usage", "teams_28d"),
    ("usage", "active_users_28d"),
    ("usage", "p95_users_28d_in_tier"),
    ("retention", "activated"),
    ("retention", "retained"),
    ("errors", "invocations"),
    ("errors", "failed"),
)
# leaf path -> (value in the pass file, value in the variant): the only leaves a variant changes.
EXPECTED_DIFFERENCES: Final[dict[str, dict[str, tuple[int, int]]]] = {
    PASS: {},
    "data-analyst-fail-error": {"errors.failed": (2, 3)},
    "data-analyst-low-n": {"errors.invocations": (80, 10)},
}


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _value in pairs]
    assert len(keys) == len(set(keys)), f"duplicate key in {sorted(keys)}"
    return dict(pairs)


def _load(name: str) -> dict[str, Any]:
    text = (SIGNALS / f"{name}.json").read_text(encoding="utf-8")
    loaded = json.loads(text, object_pairs_hook=_no_duplicates)
    assert isinstance(loaded, dict)
    return loaded


def _leaves(value: object, prefix: str = "") -> dict[str, object]:
    """Dotted path -> leaf for every mapping level; a list is one leaf."""
    if not isinstance(value, dict):
        return {prefix: value}
    found: dict[str, object] = {}
    for key, item in value.items():
        found.update(_leaves(item, f"{prefix}.{key}" if prefix else key))
    return found


def _stamp(value: str) -> datetime:
    parsed = datetime.strptime(value, STAMP_FORMAT)
    assert parsed.strftime(STAMP_FORMAT) == value
    return parsed


@pytest.mark.parametrize("name", NAMES)
def test_the_top_level_key_set_is_the_4_2_block_in_the_printed_order(name: str) -> None:
    signals = _load(name)
    assert len(TOP_LEVEL_KEYS) == len(set(TOP_LEVEL_KEYS)) == 21
    assert set(signals) == set(TOP_LEVEL_KEYS)
    assert list(signals) == list(TOP_LEVEL_KEYS)


@pytest.mark.parametrize("name", NAMES)
def test_every_nested_object_carries_exactly_its_4_2_keys(name: str) -> None:
    signals = _load(name)
    for field, keys in NESTED_KEYS.items():
        assert isinstance(signals[field], dict), field
        assert set(signals[field]) == keys, field
    assert len(signals["ablation"]) == 1
    for entry in signals["ablation"]:
        assert set(entry) == ABLATION_ENTRY_KEYS
        assert entry["verdicts"]
        assert set(entry["verdicts"].values()) <= {
            "helps",
            "borderline",
            "absorbed",
            "hurts",
            "none",
        }


@pytest.mark.parametrize("name", NAMES)
def test_the_value_types_are_the_4_2_types(name: str) -> None:
    signals = _load(name)
    for field, key in COUNTERS:
        assert type(signals[field][key]) is int, (field, key)
        assert signals[field][key] >= 0, (field, key)
    assert type(signals["median_tokens_per_use"]) is int
    assert type(signals["provenance_level"]) is int
    assert type(signals["scan"]["complete"]) is bool
    assert type(signals["readme_has_rollback"]) is bool
    assert signals["canary_passed"] is None
    assert signals["weekly_quality"] == []
    assert signals["current_tier"] == "domain"
    assert signals["scan"]["recommendation"] == "SAFE"
    assert isinstance(signals["maintainers"], list)
    assert all(isinstance(owner, str) and owner.startswith("@") for owner in signals["maintainers"])
    assert signals["supported_models"] == [MODEL]


@pytest.mark.parametrize("name", NAMES)
def test_the_stamps_use_the_stored_form_and_do_not_lie_after_the_oracle_now(name: str) -> None:
    signals = _load(name)
    now = _stamp(oracles.NOW)
    stamps = [_stamp(signals[key]) for key in STAMP_KEYS] + [
        _stamp(signals["eval"]["last_pass_at"])
    ]
    assert all(stamp <= now for stamp in stamps)
    assert _stamp(signals["first_released_at"]) <= _stamp(signals["hash_first_seen_at"])
    assert _stamp(signals["first_released_at"]) <= _stamp(signals["tier_entered_at"])
    assert _stamp(signals["hash_first_seen_at"]) <= _stamp(signals["eval"]["last_pass_at"])


@pytest.mark.parametrize("name", NAMES)
def test_the_counters_are_consistent_with_each_other(name: str) -> None:
    signals = _load(name)
    assert signals["eval"]["runs_passed"] <= signals["eval"]["runs_total"]
    assert signals["retention"]["retained"] <= signals["retention"]["activated"]
    assert signals["errors"]["failed"] <= signals["errors"]["invocations"]
    assert signals["lint"]["nonblocking_passed"] <= signals["lint"]["nonblocking_total"]
    assert signals["usage"]["users_28d"] <= signals["usage"]["active_users_28d"]


@pytest.mark.parametrize("name", NAMES)
def test_the_signals_name_the_data_analyst_tree_on_disk(name: str) -> None:
    signals = _load(name)
    manifest = json.loads((PLUGIN / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
    skills = sorted(path.name for path in (PLUGIN / "skills").iterdir())
    assert signals["plugin"] == manifest["name"] == PLUGIN.name
    assert signals["version"] == manifest["version"] == "0.3.0"
    assert signals["content_hash"] == oracles.PLUGIN_HASHES_PREFIXED["data-analyst"]
    assert [entry["skill"] for entry in signals["ablation"]] == skills
    assert all(
        set(entry["verdicts"]) <= set(signals["supported_models"]) for entry in signals["ablation"]
    )


def test_the_pass_file_holds_the_spec_gate_numbers() -> None:
    signals = _load(PASS)
    now = _stamp(oracles.NOW)
    assert (now - _stamp(signals["first_released_at"])).days == 49
    assert (now - _stamp(signals["hash_first_seen_at"])).days == 19
    assert (now - _stamp(signals["eval"]["last_pass_at"])).days == 3
    assert (signals["eval"]["runs_passed"], signals["eval"]["runs_total"]) == (20, 20)
    assert (signals["usage"]["users_28d"], signals["usage"]["teams_28d"]) == (12, 4)
    assert (signals["retention"]["retained"], signals["retention"]["activated"]) == (8, 12)
    assert (signals["errors"]["failed"], signals["errors"]["invocations"]) == (2, 80)
    assert signals["lint"] == {
        "blocking_failures": 0,
        "nonblocking_passed": 9,
        "nonblocking_total": 10,
    }


@pytest.mark.parametrize("name", NAMES)
def test_a_variant_differs_from_the_pass_file_only_in_its_one_named_leaf(name: str) -> None:
    passing = _leaves(_load(PASS))
    variant = _leaves(_load(name))
    assert list(variant) == list(passing)
    changed = {
        path: (passing[path], variant[path]) for path in passing if passing[path] != variant[path]
    }
    assert changed == EXPECTED_DIFFERENCES[name]


def test_the_variants_name_one_leaf_each_and_never_the_same_one() -> None:
    named = [set(EXPECTED_DIFFERENCES[name]) for name in NAMES]
    assert [len(paths) for paths in named] == [0, 1, 1]
    assert named[1].isdisjoint(named[2])
    assert all(name in oracles.COMPOSITE_ROWS for name in NAMES)


def test_the_signals_folder_holds_exactly_the_three_files() -> None:
    present = sorted(path.name for path in Path(SIGNALS).iterdir())
    assert present == sorted(f"{name}.json" for name in NAMES)
