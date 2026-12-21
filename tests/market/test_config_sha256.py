"""config_to_dict and config_sha256: the digest of the PARSED marketplace config (U10, OD-W2-30).

Oracles: the market-min fixture (the 4.2 block of the spec, DERIVED), and `independent_digest`,
this file's own `json.dumps(sort_keys=True)` digest of the dict. Nothing here asks the code under
test what the right answer is except through the round trip `parse_config(text of the dict)`.

DERIVED: the pin of the market-min hash, the list of single-value changes, and the key sets of
the three hyphenated sections are not in the spec; they are labelled so in the test names.

Mutation check: each of these turns the named tests red. Hashing the raw file bytes (the
stability test), leaving one defaulted section out of the dict (the all-fields test and the round
trip), hashing `json.dumps` without `sort_keys` (the independent-digest test), and returning the
`sha256:`-prefixed form (the 64-hex test).
"""

import dataclasses
import hashlib
import json
import random
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market.support import fixtures
from yakiire.core.canonical_json import canonical_json
from yakiire.core.strictyaml import load_mapping
from yakiire.market.config import parse_config
from yakiire.market.config_hash import config_sha256, config_to_dict
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.models import AblationVerdict

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SCHEMA: Final = "yakiire.market.config/1"
HEX_DIGITS: Final = frozenset("0123456789abcdef")
MIN_FIXTURE: Final = Path(__file__).parent / "fixtures" / "market-min" / "yakiire.market.yaml"
MIN_TEXT: Final = MIN_FIXTURE.read_text(encoding="utf-8")
MIN_SHA256_DERIVED: Final = "9fbb65fe3d3fa7d02ae84888c7bd61af2cbaa145a4977058583a433b7723eae9"


def plain(value: object) -> Any:
    """Mappings and sequences of a loaded document as dicts and lists, so they dump as JSON."""
    if isinstance(value, Mapping):
        return {key: plain(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [plain(item) for item in value]
    return value


def min_tree() -> dict[str, Any]:
    loaded = load_mapping(MIN_TEXT)
    assert loaded.problem is None
    return dict(plain(loaded.mapping))


def tree(*changes: tuple[tuple[str, ...], object]) -> dict[str, Any]:
    """The market-min document with each `(path, value)` change applied to a fresh copy."""
    document = min_tree()
    for path, value in changes:
        node = document
        for step in path[:-1]:
            node = node.setdefault(step, {})
        node[path[-1]] = value
    return document


def independent_digest(cfg: MarketConfig, *, sort_keys: bool = True) -> str:
    text = json.dumps(
        config_to_dict(cfg), sort_keys=sort_keys, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_of(document: object) -> str:
    return config_sha256(parse_config(json.dumps(document)))


MIN_CONFIG: Final = parse_config(MIN_TEXT)
MIN_HASH: Final = config_sha256(MIN_CONFIG)

OVERRIDE_CONFIG: Final = parse_config(
    json.dumps(
        tree(
            (("github", "ci_integration_id"), 17),
            (("github", "platform_reviewers"), ["@acme/review", "dev@acme.test"]),
            (("tiers", "core", "direct_add_allowlist"), ["pr-tools"]),
            (("gates", "always-on", "eval"), {"min_runs": 30}),
            (("gates", "always-on", "adoption"), {"min_users_28d": 40}),
            (("gates", "always-on", "retention"), {"min_activated": 25}),
            (("gates", "always-on", "error"), {"max_wilson_ub95": 0.05}),
            (("gates", "always-on", "rollback_heading"), True),
            (("gates", "always-on", "min_provenance_level"), 2),
            (("gates", "always-on", "ablation_allowed"), ["helps", "borderline"]),
        )
    )
)

# DERIVED: single-value changes of the market-min document, one per section (at least 12).
SINGLE_CHANGES: Final[tuple[tuple[tuple[str, ...], object], ...]] = (
    (("marketplace", "name"), "other-skills"),
    (("marketplace", "owner", "name"), "Other Owner"),
    (("github", "ci_integration_id"), 7),
    (("limits", "max_files"), 9999),
    (("tiers", "core", "approvals"), 2),
    (("tiers", "always-on", "listing_budget_chars"), 39999),
    (("supported_models",), ["us.anthropic.claude-sonnet-5-6"]),
    (("gates", "evidence_max_age_days"), 8),
    (("gates", "core", "eval", "min_wilson_lb95"), 0.81),
    (("gates", "core", "ablation_allowed"), ["helps"]),
    (("gates", "always-on", "quality", "consecutive_weeks"), 5),
    (("gates", "always-on", "ablation_models_helping"), 2),
    (("gates", "demotion", "min_invocations"), 21),
    (("quality", "min_n", "eval_runs"), 6),
    (("quality", "ablation_values", "hurts"), 0.1),
    (("quality", "freshness_half_life_days"), 91),
    (("quality", "tier_budget_tokens", "always-on"), 5001),
)


# --- stability: what must not change the hash --------------------------------------------------


def with_comments(text: str) -> str:
    lines: list[str] = []
    for number, line in enumerate(text.splitlines()):
        lines.append(f"# note {number}")
        lines.append(f"{line}  # trailing {number}")
    return "\n".join(lines) + "\n"


def reversed_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: reversed_keys(value[key]) for key in reversed(list(value))}
    return value


def shuffled_keys(value: Any, rng: random.Random) -> Any:
    if isinstance(value, dict):
        keys = list(value)
        rng.shuffle(keys)
        return {key: shuffled_keys(value[key], rng) for key in keys}
    return value


def without_defaults() -> dict[str, Any]:
    """The market-min document minus every section whose value is the default (DERIVED)."""
    document = min_tree()
    for key in ("marketplace", "github", "limits", "supported_models", "quality"):
        del document[key]
    del document["tiers"]["domain"]
    del document["gates"]["evidence_max_age_days"]
    del document["gates"]["demotion"]
    return document


def test_the_fixture_is_the_base_of_these_variants() -> None:
    assert config_to_dict(MIN_CONFIG)["gates"]["core"]["min_age_days"] == 28
    assert parse_config(json.dumps(min_tree())) == MIN_CONFIG


def test_comments_key_order_and_omitted_defaults_do_not_change_the_hash() -> None:
    raw_bytes_digest = hashlib.sha256(MIN_TEXT.encode("utf-8")).hexdigest()
    assert raw_bytes_digest != MIN_HASH
    commented = with_comments(MIN_TEXT)
    assert commented != MIN_TEXT
    assert config_sha256(parse_config(commented)) == MIN_HASH
    assert hash_of(reversed_keys(min_tree())) == MIN_HASH
    assert hash_of(without_defaults()) == MIN_HASH
    assert hash_of(min_tree()) == MIN_HASH


def test_defaults_spelled_out_hash_like_defaults_left_out() -> None:
    spelled_out = {
        "schema": SCHEMA,
        "marketplace": {"name": "acme-skills"},
        "limits": {"max_files": 10000},
        "tiers": {"core": {"min_eval_cases": 3}},
        "supported_models": ["us.anthropic.claude-sonnet-5-5"],
        "gates": {"core": {"min_age_days": 28, "eval": {"min_runs": 20}}},
        "quality": {"min_n": {"eval_runs": 5}},
    }
    left_out = f"schema: {SCHEMA}\n"
    assert hash_of(spelled_out) == config_sha256(parse_config(left_out))
    assert hash_of(spelled_out) == config_sha256(DEFAULT_CONFIG)


@settings(max_examples=40, deadline=None, derandomize=True, database=None)
@given(seed=st.randoms(use_true_random=False))
def test_any_key_order_gives_the_same_hash(seed: random.Random) -> None:
    assert hash_of(shuffled_keys(min_tree(), seed)) == MIN_HASH


# --- sensitivity: what must change the hash ----------------------------------------------------


def test_there_are_at_least_twelve_single_value_changes() -> None:
    assert len(SINGLE_CHANGES) >= 12


def test_each_single_value_change_gives_a_different_hash() -> None:
    hashes = [hash_of(tree(change)) for change in SINGLE_CHANGES]
    assert MIN_HASH not in hashes
    assert len(set(hashes)) == len(SINGLE_CHANGES)


def leaf_paths(record: Any, prefix: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    """Every field of the config that is not itself a record, as a path of field names."""
    paths: list[tuple[str, ...]] = []
    for field in dataclasses.fields(record):
        value = getattr(record, field.name)
        if dataclasses.is_dataclass(value):
            paths.extend(leaf_paths(value, (*prefix, field.name)))
        else:
            paths.append((*prefix, field.name))
    return paths


def value_at(record: Any, path: tuple[str, ...]) -> Any:
    for name in path:
        record = getattr(record, name)
    return record


def replaced_at(record: Any, path: tuple[str, ...], value: object) -> Any:
    head, rest = path[0], path[1:]
    inner = replaced_at(getattr(record, head), rest, value) if rest else value
    return dataclasses.replace(record, **{head: inner})


def other_value(cfg: MarketConfig, path: tuple[str, ...]) -> object:
    """A value at `path` that differs from the one the config holds there."""
    value = value_at(cfg, path)
    if value is None and path[:2] == ("gates", "always_on"):
        return value_at(cfg.gates.core, path[2:])  # an unset override takes the core value
    if value is None:
        return 5
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, float):
        return value + 0.015
    if isinstance(value, str):
        return value + "x"
    assert isinstance(value, tuple)
    return (*value, AblationVerdict.NONE if path[-1] == "ablation_allowed" else "zz")


@pytest.mark.parametrize("base", [MIN_CONFIG, OVERRIDE_CONFIG], ids=["market-min", "overrides"])
def test_changing_any_one_field_of_the_config_changes_the_hash(base: MarketConfig) -> None:
    paths = leaf_paths(base)
    assert len(paths) > 80
    base_hash = config_sha256(base)
    hashes = {config_sha256(replaced_at(base, path, other_value(base, path))) for path in paths}
    assert base_hash not in hashes
    assert len(hashes) == len(paths)


# --- the digest itself -------------------------------------------------------------------------


@pytest.mark.parametrize("cfg", [DEFAULT_CONFIG, MIN_CONFIG, OVERRIDE_CONFIG])
def test_the_hash_is_64_lowercase_hex_without_a_prefix(cfg: MarketConfig) -> None:
    digest = config_sha256(cfg)
    assert len(digest) == 64
    assert set(digest) <= HEX_DIGITS


@pytest.mark.parametrize("cfg", [DEFAULT_CONFIG, MIN_CONFIG, OVERRIDE_CONFIG])
def test_the_hash_is_an_independent_digest_of_the_dict(cfg: MarketConfig) -> None:
    assert config_sha256(cfg) == independent_digest(cfg)
    assert config_sha256(cfg) != independent_digest(cfg, sort_keys=False)


def test_derived_pin_of_the_market_min_config_hash() -> None:
    assert independent_digest(MIN_CONFIG) == MIN_SHA256_DERIVED
    assert config_sha256(MIN_CONFIG) == MIN_SHA256_DERIVED


# --- the dict ----------------------------------------------------------------------------------


def assert_plain_json(value: object) -> None:
    kind = type(value)
    if kind is dict:
        assert isinstance(value, dict)
        for key, item in value.items():
            assert type(key) is str
            assert_plain_json(item)
    elif kind is list:
        assert isinstance(value, list)
        for item in value:
            assert_plain_json(item)
    else:
        assert kind in (str, int, float, bool, type(None))


@pytest.mark.parametrize("cfg", [DEFAULT_CONFIG, MIN_CONFIG, OVERRIDE_CONFIG])
def test_the_dict_holds_only_plain_json_types(cfg: MarketConfig) -> None:
    document = config_to_dict(cfg)
    assert_plain_json(document)
    assert json.loads(json.dumps(document, allow_nan=False)) == document


@pytest.mark.parametrize("cfg", [DEFAULT_CONFIG, MIN_CONFIG, OVERRIDE_CONFIG])
@pytest.mark.parametrize("style", ["plain", "indented", "canonical"])
def test_the_dict_as_json_text_parses_back_to_an_equal_config(
    cfg: MarketConfig, style: str
) -> None:
    document = config_to_dict(cfg)
    texts = {
        "plain": json.dumps(document),
        "indented": json.dumps(document, indent=2),
        "canonical": canonical_json(document).decode("utf-8"),
    }
    assert parse_config(texts[style]) == cfg


def test_the_dict_fills_every_default_in_the_spelling_of_the_file() -> None:
    document = config_to_dict(parse_config(f"schema: {SCHEMA}\n"))
    assert set(document) == {
        "schema",
        "marketplace",
        "github",
        "limits",
        "tiers",
        "supported_models",
        "gates",
        "quality",
    }
    assert set(document["tiers"]) == {"domain", "core", "always-on"}
    assert set(document["gates"]) == {"evidence_max_age_days", "core", "always-on", "demotion"}
    assert set(document["quality"]["tier_budget_tokens"]) == {"domain", "core", "always-on"}
    assert document["github"]["ci_integration_id"] is None
    assert document["gates"]["core"]["ablation_allowed"] == ["helps", "borderline"]


def test_the_always_on_gates_are_written_as_the_tier_wrote_them() -> None:
    plain_gates = config_to_dict(MIN_CONFIG)["gates"]["always-on"]
    for inherited in ("eval", "adoption", "retention", "error", "min_provenance_level"):
        assert inherited not in plain_gates
    assert "min_age_days" not in plain_gates
    written = config_to_dict(OVERRIDE_CONFIG)["gates"]["always-on"]
    assert written["eval"] == {"min_runs": 30, "min_wilson_lb95": 0.8}
    assert written["min_provenance_level"] == 2
    assert written["ablation_allowed"] == ["helps", "borderline"]
