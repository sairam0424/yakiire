"""parse_config: the strict reader of `yakiire.market.yaml` (U09a, S02 4.2).

Oracles: `SPEC_TREE` is this file's own copy of the 4.2 block of the spec, typed out key by key
(JSON is YAML flow style, so the tree is also the text). The market-min fixture is DERIVED from
that block (five leaves differ: the eval-case counts of core and always-on, `maintainers_min` of
core and always-on, and `rollback_heading`; domain `min_eval_cases` is already 0 by default).
Everything named `proposal` pins a choice the spec leaves open (see the module doc of `config`).

Mutation check: each of these turns the named tests red. Skipping the unknown-key check one
level down (`test_an_unknown_key_is_refused_in_every_section`), accepting a bool as a whole number
(`test_a_bool_is_not_a_number`), formatting the offending value into a message (the value-absent
checks of the two `names_the_key_path_and_not_the_value` tests), accepting a limit above its
default (`test_a_number_is_accepted_inside_its_range_and_refused_outside_it`), and widening the
weight tolerance to 0.1 (`test_proposal_weights_must_add_up_to_one_within_a_tiny_tolerance`).
"""

import dataclasses
import json
from pathlib import Path
from typing import Any, Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market.support import fixtures
from yakiire.core.errors import ConfigError
from yakiire.market.config import parse_config
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig, effective_gates
from yakiire.market.models import AblationVerdict, Tier

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SOURCE: Final = "yakiire.market.yaml"
SCHEMA: Final = "yakiire.market.config/1"
SCHEMA_LINE: Final = f"schema: {SCHEMA}"
SENTINEL: Final = "SENTINEL-8e41"
ONE_MIB: Final = 1024 * 1024
MIN_FIXTURE: Final = Path(__file__).parent / "fixtures" / "market-min" / "yakiire.market.yaml"

SPEC_TREE: Final[dict[str, Any]] = {
    "schema": SCHEMA,
    "marketplace": {
        "name": "acme-skills",
        "owner": {"name": "Acme Platform"},
        "description": "Acme agent skills",
        "default_branch": "main",
        "release_branch": "release",
        "force_remove_deleted": False,
    },
    "github": {
        "owner_type": "org",
        "platform_owners": ["@acme/platform"],
        "platform_reviewers": [],
        "graduation_authors": [],
        "ci_context": "ci",
        "ci_integration_id": None,
    },
    "limits": {
        "max_files": 10000,
        "max_file_bytes": 20971520,
        "max_plugin_bytes": 104857600,
        "max_config_bytes": 1048576,
    },
    "tiers": {
        "domain": {"min_eval_cases": 0, "approvals": 1, "allow_code_components": False},
        "core": {
            "min_eval_cases": 3,
            "approvals": 1,
            "allow_code_components": True,
            "direct_add_allowlist": [],
        },
        "always-on": {
            "min_eval_cases": 5,
            "approvals": 2,
            "allow_code_components": True,
            "direct_add_allowlist": [],
            "max_skills": 100,
            "listing_budget_chars": 40000,
            "listing_warn_chars": 8000,
        },
    },
    "supported_models": ["us.anthropic.claude-sonnet-5-5"],
    "gates": {
        "evidence_max_age_days": 7,
        "core": {
            "min_age_days": 28,
            "min_hash_stable_days": 14,
            "eval": {"min_runs": 20, "min_wilson_lb95": 0.80},
            "adoption": {"min_users_28d": 10, "min_teams_28d": 3},
            "retention": {"min_activated": 10, "min_wilson_lb95": 0.30},
            "error": {"max_wilson_ub95": 0.10},
            "quality": {"min_composite": 0.70},
            "maintainers_min": 1,
            "rollback_heading": True,
            "ablation_models_helping": 1,
            "ablation_allowed": ["helps", "borderline"],
            "min_provenance_level": 0,
        },
        "always-on": {
            "min_core_tenure_days": 56,
            "min_hash_stable_days": 14,
            "quality": {"min_composite": 0.85, "consecutive_weeks": 4},
            "reach": {"min_share_28d": 0.25},
            "maintainers_min": 2,
            "ablation_models_helping": "all",
            "ablation_allowed": ["helps"],
            "require_canary": False,
        },
        "demotion": {
            "quality_below": 0.70,
            "consecutive_weeks": 2,
            "error_ub95_above": 0.15,
            "min_invocations": 20,
        },
    },
    "quality": {
        "weights": {
            "lint": 0.10,
            "eval": 0.25,
            "ablation": 0.20,
            "usage": 0.10,
            "retention": 0.15,
            "error": 0.10,
            "cost": 0.05,
            "freshness": 0.05,
        },
        "min_n": {"eval_runs": 5, "activated_users": 10, "invocations": 20},
        "ablation_values": {
            "helps": 1.0,
            "borderline": 0.75,
            "absorbed": 0.5,
            "hurts": 0.0,
            "none": 0.25,
        },
        "freshness_half_life_days": 90,
        "tier_budget_tokens": {"domain": 10000, "core": 10000, "always-on": 5000},
    },
}


def tree(*changes: tuple[tuple[str, ...], object]) -> dict[str, Any]:
    """A document holding only the schema, with each (path, value) set and the sections made."""
    document: dict[str, Any] = {"schema": SCHEMA}
    for path, value in changes:
        node = document
        for step in path[:-1]:
            node = node.setdefault(step, {})
        node[path[-1]] = value
    return document


def text_of(*changes: tuple[tuple[str, ...], object]) -> str:
    return json.dumps(tree(*changes))


def refusal(*changes: tuple[tuple[str, ...], object]) -> str:
    with pytest.raises(ConfigError) as caught:
        parse_config(text_of(*changes))
    return str(caught.value)


def block(path: tuple[str, ...], *lines: str) -> str:
    """A block-style document: the schema, then `path` as nested keys, then `lines` inside it."""
    out = [SCHEMA_LINE]
    out.extend(f"{'  ' * depth}{step}:" for depth, step in enumerate(path))
    out.extend(f"{'  ' * len(path)}{line}" for line in lines)
    return "\n".join(out) + "\n"


def value_at(config: MarketConfig, path: tuple[str, ...]) -> object:
    node: object = config
    for step in path:
        node = getattr(node, step.replace("-", "_"))
    return node


def dotted(path: tuple[str, ...]) -> str:
    return ".".join(path)


def assert_no_value(message: str, value: object) -> None:
    assert SENTINEL not in message
    shown = str(value)
    if len(shown) >= 3:
        assert shown not in message


# --- the defaults and the fixture --------------------------------------------------------------


def test_the_spec_block_parses_to_the_defaults() -> None:
    assert parse_config(json.dumps(SPEC_TREE)) == DEFAULT_CONFIG


def test_a_file_that_holds_only_the_schema_is_the_defaults() -> None:
    assert parse_config(SCHEMA_LINE + "\n") == DEFAULT_CONFIG


@pytest.mark.parametrize(
    "section", [key for key in SPEC_TREE if key != "schema"], ids=lambda key: str(key)
)
def test_a_section_left_out_takes_its_default(section: str) -> None:
    without = {key: value for key, value in SPEC_TREE.items() if key != section}
    assert parse_config(json.dumps(without)) == DEFAULT_CONFIG


@pytest.mark.parametrize("parent", ["marketplace", "tiers", "gates", "quality"])
def test_a_subsection_left_out_takes_its_default(parent: str) -> None:
    for child in SPEC_TREE[parent]:
        reduced = {**SPEC_TREE[parent]}
        del reduced[child]
        assert parse_config(json.dumps({**SPEC_TREE, parent: reduced})) == DEFAULT_CONFIG


def test_derived_market_min_config_is_the_defaults_with_five_leaves_changed() -> None:
    config = parse_config(MIN_FIXTURE.read_text(encoding="utf-8"))
    tiers, gates = DEFAULT_CONFIG.tiers, DEFAULT_CONFIG.gates
    expected = dataclasses.replace(
        DEFAULT_CONFIG,
        tiers=dataclasses.replace(
            tiers,
            core=dataclasses.replace(tiers.core, min_eval_cases=0),
            always_on=dataclasses.replace(tiers.always_on, min_eval_cases=0),
        ),
        gates=dataclasses.replace(
            gates,
            core=dataclasses.replace(gates.core, maintainers_min=0, rollback_heading=False),
            always_on=dataclasses.replace(gates.always_on, maintainers_min=0),
        ),
    )
    assert config == expected
    assert config != DEFAULT_CONFIG
    assert (config.tiers.core.min_eval_cases, config.tiers.always_on.min_eval_cases) == (0, 0)
    assert (config.gates.core.maintainers_min, config.gates.always_on.maintainers_min) == (0, 0)
    assert config.gates.core.rollback_heading is False


def test_the_schema_is_required_and_must_be_the_one_version() -> None:
    with pytest.raises(ConfigError, match="schema is missing"):
        parse_config("")
    with pytest.raises(ConfigError, match="schema is missing"):
        parse_config("marketplace: {name: acme-skills}\n")
    assert dotted(("schema",)) in refusal((("schema",), f"yakiire.market.config/2 {SENTINEL}"))
    assert SENTINEL not in refusal((("schema",), f"yakiire.market.config/2 {SENTINEL}"))
    assert "schema" in refusal((("schema",), 424242))


# --- one case per section: unknown key, wrong type, out of range, not a mapping ----------------

# (section, a key of it, a wrong-typed value, a right-typed value that is out of range)
SECTION_CASES: Final = (
    (("marketplace",), "name", 4242421, f"Bad {SENTINEL}"),
    (("marketplace", "owner"), "name", 4242422, "x" * 101),
    (("github",), "ci_integration_id", SENTINEL, -7777),
    (("limits",), "max_files", SENTINEL, 7777777),
    (("tiers", "domain"), "approvals", SENTINEL, 7777777),
    (("tiers", "core"), "min_eval_cases", SENTINEL, -7777),
    (("tiers", "always-on"), "max_skills", SENTINEL, -7777),
    (("gates",), "evidence_max_age_days", SENTINEL, -7777),
    (("gates", "core"), "min_age_days", SENTINEL, -7777),
    (("gates", "core", "eval"), "min_runs", SENTINEL, -7777),
    (("gates", "core", "adoption"), "min_users_28d", SENTINEL, -7777),
    (("gates", "core", "retention"), "min_wilson_lb95", SENTINEL, 7.77),
    (("gates", "core", "error"), "max_wilson_ub95", SENTINEL, -7.77),
    (("gates", "core", "quality"), "min_composite", SENTINEL, 7.77),
    (("gates", "always-on"), "min_core_tenure_days", SENTINEL, -7777),
    (("gates", "always-on", "quality"), "consecutive_weeks", SENTINEL, -7777),
    (("gates", "always-on", "reach"), "min_share_28d", SENTINEL, 7.77),
    (("gates", "always-on", "eval"), "min_runs", SENTINEL, -7777),
    (("gates", "always-on", "adoption"), "min_teams_28d", SENTINEL, -7777),
    (("gates", "always-on", "retention"), "min_activated", SENTINEL, -7777),
    (("gates", "always-on", "error"), "max_wilson_ub95", SENTINEL, 7.77),
    (("gates", "demotion"), "min_invocations", SENTINEL, -7777),
    (("quality",), "freshness_half_life_days", SENTINEL, -7777),
    (("quality", "weights"), "lint", SENTINEL, 7.77),
    (("quality", "min_n"), "eval_runs", SENTINEL, -7777),
    (("quality", "ablation_values"), "helps", SENTINEL, 7.77),
    (("quality", "tier_budget_tokens"), "domain", SENTINEL, -7777),
)
SECTION_PATHS: Final = ((), *(case[0] for case in SECTION_CASES), ("tiers",))
CASE_PARAMS: Final = [pytest.param(*case, id=dotted((*case[0], case[1]))) for case in SECTION_CASES]
SECTION_PARAMS: Final = [pytest.param(path, id=dotted(path) or "root") for path in SECTION_PATHS]


@pytest.mark.parametrize(("path", "key", "wrong_type", "out_of_range"), CASE_PARAMS)
def test_a_wrong_type_names_the_key_path_and_not_the_value(
    path: tuple[str, ...], key: str, wrong_type: object, out_of_range: object
) -> None:
    message = refusal(((*path, key), wrong_type))
    assert message.startswith(f"{SOURCE}: ")
    assert dotted((*path, key)) in message
    assert_no_value(message, wrong_type)


@pytest.mark.parametrize(("path", "key", "wrong_type", "out_of_range"), CASE_PARAMS)
def test_a_value_out_of_range_names_the_key_path_and_not_the_value(
    path: tuple[str, ...], key: str, wrong_type: object, out_of_range: object
) -> None:
    message = refusal(((*path, key), out_of_range))
    assert message.startswith(f"{SOURCE}: ")
    assert dotted((*path, key)) in message
    assert_no_value(message, out_of_range)


@pytest.mark.parametrize("path", [p for p in SECTION_PATHS if p])
def test_a_section_that_is_not_a_mapping_names_the_section(path: tuple[str, ...]) -> None:
    message = refusal((path, 5))
    assert f"{dotted(path)} must be a mapping" in message


@pytest.mark.parametrize("path", SECTION_PARAMS)
def test_an_unknown_key_is_refused_in_every_section(path: tuple[str, ...]) -> None:
    message = refusal(((*path, "bogus_key"), SENTINEL))
    expected = f"{dotted((*path, 'bogus_key'))} is not a known key"
    assert expected in message
    assert SENTINEL not in message


def test_an_unknown_key_is_shown_printable_and_cut_to_forty_characters() -> None:
    long_key = "k" * 100
    message = refusal(((long_key,), 1))
    assert "k" * 40 in message
    assert "k" * 41 not in message
    assert "always_on" in refusal((("tiers", "always_on"), {}))


LOADER_CASES: Final = {
    "duplicate-key": ("a: 1", "a: 2"),
    "custom-tag": ("a: !custom 1",),
    "explicit-int-tag": ("a: !!int '1'",),
    "alias": ("a: &x 1", "b: *x"),
    "merge-key": ("<<: {a: 1}",),
}
LOADER_PARAMS: Final = [
    pytest.param(path, lines, id=f"{name}@{dotted(path) or 'root'}")
    for name, lines in LOADER_CASES.items()
    for path in SECTION_PATHS
]


@pytest.mark.parametrize(("path", "lines"), LOADER_PARAMS)
def test_the_reader_refuses_duplicate_keys_tags_aliases_and_merge_keys(
    path: tuple[str, ...], lines: tuple[str, ...]
) -> None:
    with pytest.raises(ConfigError) as caught:
        parse_config(block(path, *lines))
    message = str(caught.value)
    assert message.startswith(f"{SOURCE}: ")
    assert "line" in message


@pytest.mark.parametrize("key", [("schema",), ("marketplace", "name"), ("limits", "max_files")])
def test_a_tag_on_a_known_key_is_refused(key: tuple[str, ...]) -> None:
    lines = [f"{'  ' * depth}{step}:" for depth, step in enumerate(key[:-1])]
    lines.append(
        f"{'  ' * (len(key) - 1)}{key[-1]}: !!python/object/apply:os.system ['{SENTINEL}']"
    )
    with pytest.raises(ConfigError) as caught:
        parse_config("\n".join(lines) + "\n")
    assert SENTINEL not in str(caught.value)


# --- the size limit ----------------------------------------------------------------------------


def test_a_text_of_exactly_one_mib_is_read() -> None:
    head = SCHEMA_LINE + "\n#"
    text = head + "x" * (ONE_MIB - len(head))
    assert len(text.encode("utf-8")) == ONE_MIB
    assert parse_config(text) == DEFAULT_CONFIG


def test_a_text_of_one_mib_and_one_byte_is_refused() -> None:
    head = SCHEMA_LINE + "\n#"
    text = head + SENTINEL + "x" * (ONE_MIB - len(head) - len(SENTINEL) + 1)
    assert len(text.encode("utf-8")) == ONE_MIB + 1
    with pytest.raises(ConfigError, match="longer than 1048576 bytes") as caught:
        parse_config(text)
    assert SENTINEL not in str(caught.value)


def test_the_size_is_counted_in_bytes_not_characters() -> None:
    text = SCHEMA_LINE + "\n# " + "\u00e9" * (ONE_MIB // 2)
    assert len(text) < ONE_MIB < len(text.encode("utf-8"))
    with pytest.raises(ConfigError, match="longer than"):
        parse_config(text)


def test_a_long_value_is_refused_by_size_before_it_is_read() -> None:
    with pytest.raises(ConfigError, match="longer than"):
        parse_config(text_of((("marketplace", "description"), "d" * (ONE_MIB + 1))))


# --- hostile documents -------------------------------------------------------------------------


def hostile_documents() -> dict[str, str]:
    head = SCHEMA_LINE + "\n"
    return {
        "custom tag on the schema": f"schema: !custom {SCHEMA}\n",
        "python object tag": f"gates: !!python/object/apply:os.system ['{SENTINEL}']\n",
        "python name tag": f"schema: !!python/name:os.system {SENTINEL}\n",
        "binary tag": f"schema: !!binary {SENTINEL}\n",
        "explicit int tag": head + "limits: {max_files: !!int '5'}\n",
        "explicit float tag": head + "limits: {max_files: !!float 3}\n",
        "explicit bool tag": head + "gates: {core: {rollback_heading: !!bool yes}}\n",
        "set tag on a section": head + "tiers: !!set {a, b}\n",
        "alias": head + "a: &x 1\nb: *x\n",
        "alias bomb": head + "a: &a [l, l, l]\nb: &b [*a, *a, *a]\nc: &c [*b, *b, *b]\n",
        "alias as a section": head + "base: &b {a: 1}\ngates: *b\n",
        "merge key at the root": head + f"<<: {{x: {SENTINEL}}}\n",
        "merge key in a section": head + "base: &b {a: 1}\ngates:\n  <<: *b\n",
        "duplicate schema": head + head,
        "duplicate flow key": head + "marketplace: {name: a, name: b}\n",
        "duplicate block key": head + "limits:\n  max_files: 1\n  max_files: 2\n",
        "flow nesting too deep": head + "gates: " + "[" * 33 + "]" * 33 + "\n",
        "unbalanced brackets": head + "gates: " + "[" * 5000 + "\n",
        "braces": head + "{" * 40 + "\n",
        "indent too deep": head + "gates:\n" + " " * 65 + "core: 1\n",
        "yaml 1.1 directive": f"%YAML 1.1\n---\n{head}",
        "non text top key": head + "1: x\n",
        "boolean top key": head + "true: x\n",
        "complex key": head + "? [a, b]\n: x\n",
        "list at the root": "- a\n- b\n",
        "scalar at the root": f"{SENTINEL}\n",
        "nul byte": head + "\x00\n",
        "tab indent": head + "gates:\n\tcore: {}\n",
        "unterminated flow": head + "gates: {core: {\n",
        "unterminated quote": head + f'marketplace: {{name: "{SENTINEL}\n',
        "two documents": head + f"---\nschema: {SENTINEL}\n",
        "lone surrogate": head + "# \ud800\n",
        "huge int in a limit": head + f"limits: {{max_files: {'9' * 400}}}\n",
        "infinite ratio": head + "gates: {core: {quality: {min_composite: 1e999}}}\n",
        "nan ratio": head + "gates: {core: {quality: {min_composite: .nan}}}\n",
    }


def test_there_are_at_least_thirty_hostile_documents() -> None:
    assert len(hostile_documents()) >= 30


@pytest.mark.parametrize("name", sorted(hostile_documents()))
def test_a_hostile_document_is_refused_with_a_config_error(name: str) -> None:
    with pytest.raises(ConfigError) as caught:
        parse_config(hostile_documents()[name])
    assert str(caught.value).startswith(f"{SOURCE}: ")
    assert SENTINEL not in str(caught.value)


# --- types: a bool is not a number, null is not a value ----------------------------------------

WHOLE_KEYS: Final = (
    ("tiers", "domain", "approvals"),
    ("tiers", "always-on", "max_skills"),
    ("limits", "max_files"),
    ("gates", "core", "min_age_days"),
    ("gates", "core", "ablation_models_helping"),
    ("gates", "core", "min_provenance_level"),
    ("gates", "always-on", "quality", "consecutive_weeks"),
    ("quality", "freshness_half_life_days"),
    ("github", "ci_integration_id"),
)
RATIO_KEYS: Final = (
    ("gates", "core", "quality", "min_composite"),
    ("gates", "core", "eval", "min_wilson_lb95"),
    ("gates", "always-on", "reach", "min_share_28d"),
    ("gates", "demotion", "quality_below"),
    ("quality", "ablation_values", "helps"),
)
FLAG_KEYS: Final = (
    ("marketplace", "force_remove_deleted"),
    ("tiers", "core", "allow_code_components"),
    ("gates", "core", "rollback_heading"),
    ("gates", "always-on", "require_canary"),
)


@pytest.mark.parametrize("flag", [True, False])
@pytest.mark.parametrize("key", WHOLE_KEYS + RATIO_KEYS, ids=dotted)
def test_a_bool_is_not_a_number(key: tuple[str, ...], flag: bool) -> None:
    assert dotted(key) in refusal((key, flag))


@pytest.mark.parametrize("key", WHOLE_KEYS[:-1], ids=dotted)
def test_a_float_or_a_quoted_number_is_not_a_whole_number(key: tuple[str, ...]) -> None:
    assert dotted(key) in refusal((key, 2.0))
    assert dotted(key) in refusal((key, "2"))
    assert dotted(key) in refusal((key, None))


@pytest.mark.parametrize("key", FLAG_KEYS, ids=dotted)
def test_a_flag_must_be_true_or_false(key: tuple[str, ...]) -> None:
    for value in (1, 0, "true", "yes", None):
        assert dotted(key) in refusal((key, value))


@pytest.mark.parametrize("key", RATIO_KEYS, ids=dotted)
def test_proposal_a_whole_number_is_accepted_for_a_ratio_and_becomes_a_float(
    key: tuple[str, ...],
) -> None:
    for value in (0, 1):
        found = value_at(parse_config(text_of((key, value))), key)
        assert found == value
        assert isinstance(found, float)
    assert dotted(key) in refusal((key, None))
    assert dotted(key) in refusal((key, "0.5"))


def test_null_is_a_value_only_for_the_ci_integration_id() -> None:
    key = ("github", "ci_integration_id")
    assert parse_config(text_of((key, None))).github.ci_integration_id is None
    assert parse_config(text_of((key, 123))).github.ci_integration_id == 123
    assert parse_config(text_of((key, 1))).github.ci_integration_id == 1


# --- ranges ------------------------------------------------------------------------------------

# (key, values that are accepted, values that are refused)
BOUNDS: Final = (
    (("tiers", "core", "approvals"), (0, 10), (-1, 11)),
    (("tiers", "always-on", "listing_budget_chars"), (1, 40000), (0, -1)),
    (("limits", "max_files"), (1, 5000, 10000), (0, 10001)),
    (("limits", "max_file_bytes"), (1, 20971520), (0, 20971521)),
    (("limits", "max_plugin_bytes"), (1, 104857600), (0, 104857601)),
    (("limits", "max_config_bytes"), (1, 1048576), (0, 1048577)),
    (("gates", "core", "quality", "min_composite"), (0, 0.5, 1, 1.0), (-0.01, 1.01)),
    (("gates", "core", "eval", "min_wilson_lb95"), (0, 1), (-0.001, 1.001)),
    (("gates", "demotion", "quality_below"), (0.0, 1.0), (1.0000001,)),
    (("gates", "always-on", "quality", "consecutive_weeks"), (1, 52), (0, -1)),
    (("gates", "demotion", "consecutive_weeks"), (1, 3), (0,)),
    (("quality", "freshness_half_life_days"), (1, 90), (0,)),
    (("quality", "tier_budget_tokens", "always-on"), (1, 5000), (0,)),
    (("gates", "core", "ablation_models_helping"), (1, 3), (0, -1)),
    (("gates", "core", "min_age_days"), (0, 28), (-1,)),
)


@pytest.mark.parametrize(
    ("key", "accepted", "refused"),
    BOUNDS,
    ids=lambda v: dotted(v) if isinstance(v, tuple) and v and isinstance(v[0], str) else "",
)
def test_a_number_is_accepted_inside_its_range_and_refused_outside_it(
    key: tuple[str, ...], accepted: tuple[float, ...], refused: tuple[float, ...]
) -> None:
    for value in accepted:
        assert value_at(parse_config(text_of((key, value))), key) == value
    for value in refused:
        assert dotted(key) in refusal((key, value))


def test_proposal_a_limit_may_only_lower_the_default() -> None:
    lowered = parse_config(text_of((("limits", "max_files"), 100))).limits
    assert lowered.max_files == 100
    assert lowered.max_file_bytes == DEFAULT_CONFIG.limits.max_file_bytes
    for name in ("max_files", "max_file_bytes", "max_plugin_bytes", "max_config_bytes"):
        above = getattr(DEFAULT_CONFIG.limits, name) + 1
        assert f"limits.{name}" in refusal((("limits", name), above))


WEIGHTS: Final = SPEC_TREE["quality"]["weights"]


def weights_with(**changes: float) -> tuple[tuple[tuple[str, ...], object], ...]:
    return ((("quality", "weights"), {**WEIGHTS, **changes}),)


def test_proposal_weights_must_add_up_to_one_within_a_tiny_tolerance() -> None:
    assert parse_config(text_of(*weights_with(lint=0.1000005))).quality.weights.lint == 0.1000005
    assert parse_config(text_of(*weights_with(lint=0.0999995))).quality.weights.lint == 0.0999995
    for lint in (0.1000015, 0.0999985, 0.1001, 0.15, 0.05, 0.2):
        message = refusal(*weights_with(lint=lint))
        assert "quality.weights must add up to 1" in message
        assert str(lint) not in message


def test_proposal_a_weight_set_that_adds_up_to_one_is_accepted_whatever_the_split() -> None:
    changes = weights_with(lint=0.2, eval=0.15)
    assert parse_config(text_of(*changes)).quality.weights.lint == 0.2
    only_lint = {key: 0 for key in WEIGHTS} | {"lint": 1}
    found = parse_config(text_of((("quality", "weights"), only_lint))).quality.weights
    assert (found.lint, found.eval) == (1.0, 0.0)
    assert isinstance(found.lint, float)


def test_proposal_every_weight_is_between_zero_and_one() -> None:
    message = refusal(*weights_with(lint=-0.05, eval=0.30))
    assert "quality.weights.lint" in message
    assert "quality.weights.lint" in refusal(*weights_with(lint=1.5))
    assert "quality.weights" in refusal((("quality", "weights"), {"lint": 0.2}))


# --- text fields -------------------------------------------------------------------------------

# (key, longest accepted length)
TEXT_KEYS: Final = (
    (("marketplace", "description"), 280),
    (("marketplace", "owner", "name"), 100),
    (("github", "ci_context"), 200),
)


@pytest.mark.parametrize(
    ("key", "longest"), TEXT_KEYS, ids=lambda v: dotted(v) if isinstance(v, tuple) else ""
)
def test_a_text_field_is_one_printable_line_of_bounded_length(
    key: tuple[str, ...], longest: int
) -> None:
    assert value_at(parse_config(text_of((key, "a" * longest))), key) == "a" * longest
    assert value_at(parse_config(text_of((key, "two words"))), key) == "two words"
    for bad in ("", "a" * (longest + 1), "a\nb", "a\x07b"):
        assert dotted(key) in refusal((key, bad))


BRANCH_KEYS: Final = (("marketplace", "default_branch"), ("marketplace", "release_branch"))
GOOD_BRANCHES: Final = ("main", "release/v2", "a", "x" * 255, "feature-1.0", "a-b")
BAD_BRANCHES: Final = ("", " main", "ma in", "-x", "--force", "a\tb", "a\nb", "x" * 256, "a\u00a0b")


@pytest.mark.parametrize("key", BRANCH_KEYS, ids=dotted)
def test_a_branch_name_has_no_whitespace_no_control_character_and_no_leading_hyphen(
    key: tuple[str, ...],
) -> None:
    for good in GOOD_BRANCHES:
        assert value_at(parse_config(text_of((key, good))), key) == good
    for bad in BAD_BRANCHES:
        assert dotted(key) in refusal((key, bad))


def test_the_marketplace_name_is_kebab_case_of_one_to_sixty_four_characters() -> None:
    key = ("marketplace", "name")
    for good in ("a", "a-b-1", "a" * 64, "0"):
        assert parse_config(text_of((key, good))).marketplace.name == good
    for bad in ("", "A", "a_b", "a--b", "-a", "a-", "a" * 65, "a b", "a\n"):
        assert "marketplace.name" in refusal((key, bad))


def test_proposal_the_owner_type_is_org_or_user() -> None:
    key = ("github", "owner_type")
    for good in ("org", "user"):
        assert parse_config(text_of((key, good))).github.owner_type == good
    for bad in ("team", "ORG", "", 5, None):
        assert "github.owner_type" in refusal((key, bad))


OWNER_KEYS: Final = (
    ("github", "platform_owners"),
    ("github", "platform_reviewers"),
    ("github", "graduation_authors"),
)


@pytest.mark.parametrize("key", OWNER_KEYS, ids=dotted)
def test_an_owner_list_holds_owner_tokens(key: tuple[str, ...]) -> None:
    good = ["@alice", "@acme/platform", "a.b@example.com"]
    assert value_at(parse_config(text_of((key, good))), key) == tuple(good)
    for bad in ("alice", "@", "@a/b/c", "", "@alice bob", "a@b", 5, None):
        message = refusal((key, ["@alice", bad]))
        assert f"{dotted(key)} entry 1" in message
        assert_no_value(message, bad)
    assert dotted(key) in refusal((key, "@alice"))


@pytest.mark.parametrize("tier", ["core", "always-on"])
def test_the_direct_add_allowlist_holds_plugin_names(tier: str) -> None:
    key = ("tiers", tier, "direct_add_allowlist")
    assert value_at(parse_config(text_of((key, ["telemetry", "papercut"]))), key) == (
        "telemetry",
        "papercut",
    )
    for bad in ("Data", "a_b", "", "a" * 65, 5):
        assert f"{dotted(key)} entry 0" in refusal((key, [bad]))
    assert dotted(key) in refusal((key, "telemetry"))


# --- models and ablation -----------------------------------------------------------------------

MODEL_KEY: Final = ("supported_models",)


def test_proposal_a_model_id_is_a_full_id_and_a_bare_alias_is_refused() -> None:
    good = (
        "us.anthropic.claude-sonnet-5-5",
        "anthropic.claude-3-5-sonnet-20240620-v1:0",
        "a-1",
        "a" * 127 + "1",
    )
    for model in good:
        assert parse_config(text_of((MODEL_KEY, [model]))).supported_models == (model,)
    for bad in (
        "sonnet",
        "opus",
        "claude-sonnet",
        "Sonnet-4",
        "a1",
        "a" * 128 + "1",
        "a b1",
        "a/b1",
        "\u00e9x1",
        "abc1\n",
        "",
    ):
        message = refusal((MODEL_KEY, ["us.anthropic.claude-sonnet-5-5", bad]))
        assert "supported_models entry 1" in message
        assert_no_value(message, bad)


def test_proposal_the_model_list_is_a_list_of_at_least_one_distinct_id() -> None:
    assert "needs at least 1" in refusal((MODEL_KEY, []))
    assert "must be a list" in refusal((MODEL_KEY, "us.anthropic.claude-sonnet-5-5"))
    assert "must not repeat" in refusal((MODEL_KEY, ["m-1", "m-1"]))
    assert "supported_models entry 0" in refusal((MODEL_KEY, [5]))
    two = parse_config(text_of((MODEL_KEY, ["m-1", "m-2"])))
    assert two.supported_models == ("m-1", "m-2")


@pytest.mark.parametrize("tier", ["core", "always-on"])
def test_the_number_of_helping_models_is_a_count_from_one_or_all(tier: str) -> None:
    key = ("gates", tier, "ablation_models_helping")
    for good in (1, 3, "all"):
        assert value_at(parse_config(text_of((key, good))), key) == good
    for bad in (0, -1, "ALL", "some", True, False, 1.5, None, ["all"]):
        assert dotted(key) in refusal((key, bad))


@pytest.mark.parametrize("tier", ["core", "always-on"])
def test_the_allowed_ablation_verdicts_are_known_distinct_names(tier: str) -> None:
    key = ("gates", tier, "ablation_allowed")
    found = value_at(parse_config(text_of((key, ["helps", "borderline", "absorbed"]))), key)
    assert found == (AblationVerdict.HELPS, AblationVerdict.BORDERLINE, AblationVerdict.ABSORBED)
    assert isinstance(found, tuple)
    assert all(isinstance(item, AblationVerdict) for item in found)
    for bad in ([], ["nope"], ["helps", "helps"], "helps", [1], ["Helps"], [None]):
        assert dotted(key) in refusal((key, bad))


# --- the always-on tier inherits what it does not override -------------------------------------


def core_changes() -> tuple[tuple[tuple[str, ...], object], ...]:
    return (
        (("gates", "core", "min_age_days"), 40),
        (("gates", "core", "min_hash_stable_days"), 7),
        (("gates", "core", "eval"), {"min_runs": 25, "min_wilson_lb95": 0.9}),
        (("gates", "core", "adoption"), {"min_users_28d": 15, "min_teams_28d": 4}),
        (("gates", "core", "retention"), {"min_activated": 12, "min_wilson_lb95": 0.4}),
        (("gates", "core", "error"), {"max_wilson_ub95": 0.2}),
        (("gates", "core", "rollback_heading"), False),
        (("gates", "core", "min_provenance_level"), 2),
    )


def test_the_always_on_view_inherits_every_core_key_it_does_not_override() -> None:
    config = parse_config(text_of(*core_changes()))
    always_on = effective_gates(config, Tier.ALWAYS_ON)
    core = effective_gates(config, Tier.CORE)
    assert (always_on.eval_min_runs, always_on.eval_min_wilson_lb95) == (25, 0.9)
    assert (always_on.adoption_min_users_28d, always_on.adoption_min_teams_28d) == (15, 4)
    assert (always_on.retention_min_activated, always_on.retention_min_wilson_lb95) == (12, 0.4)
    assert always_on.error_max_wilson_ub95 == 0.2
    assert always_on.rollback_heading is False
    assert always_on.min_provenance_level == 2
    assert always_on.min_age_days is None
    assert core.min_age_days == 40
    assert config.gates.always_on.eval is None
    assert config.gates.always_on.rollback_heading is None


def test_proposal_an_always_on_key_with_a_default_override_keeps_it_when_left_out() -> None:
    config = parse_config(text_of(*core_changes(), (("gates", "core", "maintainers_min"), 5)))
    always_on = effective_gates(config, Tier.ALWAYS_ON)
    assert always_on.min_hash_stable_days == 14
    assert always_on.maintainers_min == 2
    assert always_on.ablation_models_helping == "all"
    assert always_on.ablation_allowed == (AblationVerdict.HELPS,)
    assert effective_gates(config, Tier.CORE).min_hash_stable_days == 7
    assert effective_gates(config, Tier.CORE).maintainers_min == 5


def test_an_explicit_always_on_value_wins_over_the_core_one() -> None:
    config = parse_config(
        text_of(
            *core_changes(),
            (("gates", "always-on", "error"), {"max_wilson_ub95": 0.05}),
            (("gates", "always-on", "rollback_heading"), True),
            (("gates", "always-on", "min_hash_stable_days"), 30),
            (("gates", "always-on", "ablation_models_helping"), 2),
            (("gates", "always-on", "quality"), {"min_composite": 0.9, "consecutive_weeks": 6}),
        )
    )
    always_on = effective_gates(config, Tier.ALWAYS_ON)
    core = effective_gates(config, Tier.CORE)
    assert always_on.error_max_wilson_ub95 == 0.05
    assert core.error_max_wilson_ub95 == 0.2
    assert always_on.rollback_heading is True
    assert core.rollback_heading is False
    assert (always_on.min_hash_stable_days, always_on.ablation_models_helping) == (30, 2)
    assert (always_on.quality_min_composite, always_on.quality_consecutive_weeks) == (0.9, 6)
    assert core.quality_min_composite == 0.70


def test_proposal_a_partial_always_on_section_takes_its_other_keys_from_the_core_one() -> None:
    config = parse_config(
        text_of(*core_changes(), (("gates", "always-on", "eval"), {"min_runs": 30}))
    )
    always_on = effective_gates(config, Tier.ALWAYS_ON)
    assert (always_on.eval_min_runs, always_on.eval_min_wilson_lb95) == (30, 0.9)
    assert effective_gates(config, Tier.CORE).eval_min_runs == 25


def test_the_domain_tier_still_has_no_gates() -> None:
    with pytest.raises(ValueError, match="no gate settings"):
        effective_gates(parse_config(SCHEMA_LINE), Tier.DOMAIN)


# --- no text makes the reader fail in any other way --------------------------------------------

NUMERIC_LEAVES: Final = [case[0] + (case[1],) for case in SECTION_CASES if case[2] == SENTINEL]
TEXT_ALPHABET: Final = st.characters(codec="ascii", categories=("L", "N"))


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@given(text=st.text(max_size=200))
def test_any_text_is_a_config_or_a_config_error(text: str) -> None:
    try:
        found = parse_config(text)
    except ConfigError:
        return
    assert isinstance(found, MarketConfig)


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@given(
    leaf=st.sampled_from(NUMERIC_LEAVES),
    junk=st.text(alphabet=TEXT_ALPHABET, max_size=30).map(lambda tail: SENTINEL + tail),
)
def test_a_text_where_a_number_belongs_is_named_by_path_and_never_echoed(
    leaf: tuple[str, ...], junk: str
) -> None:
    with pytest.raises(ConfigError) as caught:
        parse_config(text_of((leaf, junk)))
    message = str(caught.value)
    assert dotted(leaf) in message
    assert SENTINEL not in message
