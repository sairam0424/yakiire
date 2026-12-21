"""S05 pipeline M1, unit U4: the OTel and hook allowlist projection, casts and cost derivation.

The expected key sets are transcribed here from the S05 4.3 table and the T2 oracle, not read back
from the module under test; expected hashes are computed with `hashlib` directly. A test module
outside the four judge-guard families: no guard module is imported.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping, MutableMapping
from typing import Final, cast

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from yakiire.core.redact import redact_text
from yakiire.telemetry import otel_allow as oa
from yakiire.telemetry import privacy
from yakiire.telemetry.pipeline_types import Scalar

SETTINGS = settings(max_examples=50, deadline=None, derandomize=True)
INT64_MIN: Final = -(2**63)
INT64_MAX: Final = 2**63 - 1
SENTINEL: Final = "TOPSECRET-SENTINEL-7f3a9c"
HIGH_ENTROPY_ID: Final = "toolu_bdrk_01YWvH4NCejbEBkLmBAgHesf"
HIGH_ENTROPY_NAME: Final = "Zx9Qp2Lm7Rk4Vt8Bn3Hc6Yd1Fg5Sj0WaEuKo"


def ordered(text: str) -> tuple[str, ...]:
    return tuple(text.split())


def words(text: str) -> set[str]:
    return set(text.split())


AGENT_IDS = words("agent_id parent_agent_id")
PLUGIN_KEYS = words(
    "plugin.name marketplace.name plugin.version plugin.scope plugin_id_hash "
    "has_hooks has_mcp install.trigger"
)
API_ERROR_KEYS = (
    words("model request_id client_request_id query_source duration_ms skill.name") | AGENT_IDS
)
#: The S05 4.3 table, one entry per OTel event (semicolon splits read as in the unit notes).
TABLE: dict[str, set[str]] = {
    "skill_activated": words(
        "skill.name invocation_trigger skill.source skill.kind plugin.name marketplace.name"
    )
    | AGENT_IDS,
    "api_request": words(
        "model cost_usd cost_usd_micros input_tokens output_tokens cache_read_tokens "
        "cache_creation_tokens duration_ms request_id client_request_id query_source speed "
        "effort skill.name plugin.name"
    )
    | AGENT_IDS,
    "api_error": API_ERROR_KEYS,
    "api_refusal": API_ERROR_KEYS,
    "tool_result": words(
        "tool_name tool_use_id request_id success duration_ms error_type "
        "tool_input_size_bytes tool_result_size_bytes"
    )
    | AGENT_IDS,
    "tool_decision": words(
        "tool_name tool_use_id request_id decision source tool_source permission_mode"
    ),
    "user_prompt": words("prompt_length command_name command_source"),
    "compaction": words("trigger success duration_ms pre_tokens post_tokens agent_id"),
    "subagent_completed": words("agent_type model total_tokens total_tool_uses is_async"),
    "plugin_loaded": PLUGIN_KEYS,
    "plugin_installed": PLUGIN_KEYS,
    "mcp_server_connection": words("server_name status transport_type server_scope is_plugin"),
}
ALL_OTEL_KEYS = sorted(set().union(*TABLE.values()))
CONSUMED_KEYS = ordered(
    "session.id prompt.id event.name event.timestamp event.sequence user.id enduser.id "
    "user.account_uuid user.account_id user.email organization.id"
)
DENY_NAMES = ordered(
    "prompt prompt_text response tool_input tool_parameters tool_result tool_response "
    "command_args bash_command last_assistant_message compact_summary transcript_path cwd "
    "error full_command file_path"
)
HOOK_EVENT_NAMES = ordered(
    "session.started session.ended skill.agent_chosen skill.loaded skill.load_failed "
    "skill.user_typed skill.shell_injected subagent.started subagent.stopped tool.called"
)
HOOK_CONSUMED_KEYS = ordered("emitted_at event session_id prompt_id agent user_ref team is_eval")
HOOK_KEPT_KEYS = words(
    "schema envelope_id agent_id tool_use_id skill skill_version skill_sha256 expansion_type "
    "command_source invoked_by has_args args_len success duration_ms tool_name mcp_server source "
    "model reason agent_type"
)
INT_SUFFIXES = ("_tokens", "_ms", "_bytes", "_count")
INT_NAMES = {"prompt_length", "total_tool_uses", "args_len", "schema", "cost_usd_micros"}
BOOL_NAMES = {"success", "is_async", "has_hooks", "has_mcp", "is_plugin", "has_args"}


def sample(key: str) -> object:
    """A valid value for `key` that every cast keeps unchanged."""
    if key in BOOL_NAMES:
        return True
    if key == "cost_usd":
        return 0.25
    if key in INT_NAMES or key.endswith(INT_SUFFIXES):
        return 7
    return "v1"


def invalid_name(text: str) -> str:
    return "invalid:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def project(scope: str, event: str, attrs: Mapping[str, object]) -> tuple[dict[str, Scalar], int]:
    if scope == "otel":
        return oa.project_otel(event, attrs)
    return oa.project_hook_attrs(event, attrs)


def hook_envelope() -> dict[str, object]:
    """The T1 PreToolUse envelope of the spec."""
    return {
        "schema": 1,
        "envelope_id": "01JD0000000000000000000001",
        "emitted_at": "2026-11-26T10:00:03.600Z",
        "agent": "claude-code",
        "event": "skill.agent_chosen",
        "session_id": "391f3fdd-ec91-41a6-9d59-be5834a03a5c",
        "prompt_id": "297d0420-186a-4a8c-b1ad-9c1a72006e91",
        "tool_use_id": HIGH_ENTROPY_ID,
        "skill": "probe-skill",
        "skill_version": "1.2.0",
        "skill_sha256": "a" * 64,
        "has_args": False,
        "args_len": 0,
        "user_ref": "ur-1",
        "is_eval": False,
    }


# --- the table -------------------------------------------------------------------------------


def test_the_allowlists_equal_the_transcribed_table() -> None:
    assert {event: set(keys) for event, keys in oa.ALLOWLISTS.items()} == TABLE
    assert all(isinstance(keys, frozenset) for keys in oa.ALLOWLISTS.values())
    table = cast("MutableMapping[str, frozenset[str]]", oa.ALLOWLISTS)
    with pytest.raises(TypeError):
        table["extra"] = frozenset()


@pytest.mark.parametrize("event", sorted(TABLE))
def test_each_row_of_the_4_3_table_keeps_exactly_its_attributes(event: str) -> None:
    attrs: dict[str, object] = {key: sample(key) for key in ALL_OTEL_KEYS}
    attrs["terminal.type"] = "iTerm"
    kept, dropped = oa.project_otel(event, attrs)
    assert set(kept) == TABLE[event]
    assert kept == {key: sample(key) for key in TABLE[event]}
    assert dropped == len(set(ALL_OTEL_KEYS) - TABLE[event]) + 1


def test_the_semicolon_splits_of_the_table_keep_the_two_lists_apart() -> None:
    assert "pre_tokens" in TABLE["compaction"] and "agent_type" not in TABLE["compaction"]
    kept_c, _ = oa.project_otel("compaction", {"pre_tokens": 5, "agent_type": "x"})
    kept_s, _ = oa.project_otel("subagent_completed", {"pre_tokens": 5, "agent_type": "x"})
    assert kept_c == {"pre_tokens": 5}
    assert kept_s == {"agent_type": "x"}
    kept_p, _ = oa.project_otel("plugin_loaded", {"server_name": "s", "plugin.scope": "user"})
    kept_m, _ = oa.project_otel("mcp_server_connection", {"server_name": "s", "plugin.scope": "u"})
    assert kept_p == {"plugin.scope": "user"}
    assert kept_m == {"server_name": "s"}


@pytest.mark.parametrize("event", ["", "nope", "claude_code.api_request", "API_REQUEST", "session"])
def test_unknown_event_returns_empty_and_zero(event: str) -> None:
    attrs: dict[str, object] = {"model": "m", "cwd": "/x", "terminal.type": "t"}
    assert oa.project_otel(event, attrs) == ({}, 0)


@pytest.mark.parametrize("event", ["", "tool_result", "session.paused", "SESSION.STARTED"])
def test_unknown_hook_event_returns_empty_and_zero(event: str) -> None:
    assert oa.project_hook_attrs(event, {"model": "m", "cwd": "/x"}) == ({}, 0)


# --- T2 and the consumed keys ----------------------------------------------------------------


def t2_records() -> list[tuple[str, dict[str, object], dict[str, object], int]]:
    """R-a, R-b and R-c of the spec T2: (event, attributes, expected kept, expected dropped)."""
    common: dict[str, object] = {
        "session.id": "S1",
        "prompt.id": "P1",
        "event.timestamp": "2026-11-26T10:00:00.000Z",
        "user.id": "u-9",
        "terminal.type": "iTerm.app",
    }
    r_a: dict[str, object] = {
        **common,
        "event.name": "claude_code.skill_activated",
        "event.sequence": 0,
        "skill.name": "alpha",
        "invocation_trigger": "user-slash",
        "skill.source": "projectSettings",
    }
    r_b: dict[str, object] = {
        **common,
        "event.name": "claude_code.api_request",
        "event.sequence": 1,
        "model": "claude-haiku-5-5",
        "cost_usd": 0.00022101,
        "cost_usd_micros": "221",
        "input_tokens": 4,
        "output_tokens": "66",
        "cache_read_tokens": "18431",
        "cache_creation_tokens": "18667",
        "request_id": "req-1",
        "query_source": "sdk",
        "skill.name": "alpha",
        "anthropic.provider": "bedrock",
    }
    r_c: dict[str, object] = {
        **common,
        "event.name": "claude_code.user_prompt",
        "event.sequence": 2,
        "prompt": "TOPSECRET-SENTINEL-1",
        "prompt_text": "TOPSECRET-SENTINEL-1",
        "prompt_length": 20,
        "command_name": "alpha",
        "command_source": "custom",
    }
    return [
        (
            "skill_activated",
            r_a,
            {
                "skill.name": "alpha",
                "invocation_trigger": "user-slash",
                "skill.source": "projectSettings",
            },
            1,
        ),
        (
            "api_request",
            r_b,
            {
                "model": "claude-haiku-5-5",
                "cost_usd": 0.00022101,
                "cost_usd_micros": 221,
                "input_tokens": 4,
                "output_tokens": 66,
                "cache_read_tokens": 18431,
                "cache_creation_tokens": 18667,
                "request_id": "req-1",
                "query_source": "sdk",
                "skill.name": "alpha",
            },
            2,
        ),
        (
            "user_prompt",
            r_c,
            {"command_name": "alpha", "command_source": "custom", "prompt_length": 20},
            3,
        ),
    ]


def test_the_t2_records_drop_6_attributes_in_total() -> None:
    total = 0
    for event, attrs, expected_kept, expected_dropped in t2_records():
        kept, dropped = oa.project_otel(event, attrs)
        assert kept == expected_kept
        assert dropped == expected_dropped
        assert "TOPSECRET-SENTINEL-1" not in repr(kept)
        total += dropped
    assert total == 6


def test_the_t2_cost_is_the_sent_micros() -> None:
    kept, _ = oa.project_otel("api_request", t2_records()[1][1])
    assert oa.derive_cost_micros(kept) == 221


def test_the_consumed_set_is_the_eleven_decoder_columns() -> None:
    assert frozenset(CONSUMED_KEYS) == oa.CONSUMED


@pytest.mark.parametrize("key", CONSUMED_KEYS)
def test_consumed_keys_are_neither_kept_nor_counted(key: str) -> None:
    for event in TABLE:
        attrs: dict[str, object] = {key: "x"}
        assert oa.project_otel(event, attrs) == ({}, 0)
    kept, dropped = oa.project_otel("api_request", {key: "x", "model": "claude-haiku-5-5"})
    assert kept == {"model": "claude-haiku-5-5"}
    assert dropped == 0


@pytest.mark.parametrize("key", HOOK_CONSUMED_KEYS)
def test_hook_consumed_columns_are_neither_kept_nor_counted(key: str) -> None:
    kept, dropped = oa.project_hook_attrs("skill.loaded", {key: "x", "model": "m"})
    assert kept == {"model": "m"}
    assert dropped == 0


# --- the denylist ----------------------------------------------------------------------------


def test_the_denylist_is_the_16_spec_names() -> None:
    assert len(DENY_NAMES) == 16
    assert frozenset(DENY_NAMES) == privacy.DENYLIST


@pytest.mark.parametrize("name", DENY_NAMES)
def test_denylist_is_disjoint_from_every_allowlist_and_from_the_hook_kept_set(name: str) -> None:
    assert name in privacy.DENYLIST
    assert all(name not in keys for keys in oa.ALLOWLISTS.values())
    assert name not in oa.HOOK_KEPT
    assert name not in oa.CONSUMED
    assert name not in oa.HOOK_CONSUMED


@pytest.mark.parametrize("name", DENY_NAMES)
def test_a_denylisted_key_is_dropped_and_counted_in_both_scopes(name: str) -> None:
    attrs: dict[str, object] = {name: SENTINEL, "model": "m"}
    for event in TABLE:
        kept, dropped = oa.project_otel(event, attrs)
        assert SENTINEL not in repr(kept)
        assert dropped >= 1
    kept, dropped = oa.project_hook_attrs("tool.called", attrs)
    assert kept == {"model": "m"}
    assert dropped == 1


# --- casts -----------------------------------------------------------------------------------

BOOL_PLACES = [
    ("tool_result", "success"),
    ("compaction", "success"),
    ("subagent_completed", "is_async"),
    ("plugin_loaded", "has_hooks"),
    ("plugin_loaded", "has_mcp"),
    ("mcp_server_connection", "is_plugin"),
]
BOOL_GOOD = [(True, True), (False, False), ("true", True), ("false", False)]
BOOL_JUNK = ["True", "FALSE", "yes", "no", "1", "0", 1, 0, "", " true", None, 1.0, [True]]


@pytest.mark.parametrize(("event", "key"), BOOL_PLACES)
def test_success_string_casts_to_bool_and_junk_is_dropped(event: str, key: str) -> None:
    for raw, expected in BOOL_GOOD:
        kept, dropped = oa.project_otel(event, {key: raw})
        assert kept == {key: expected}
        assert isinstance(kept[key], bool)
        assert dropped == 0
    for junk in BOOL_JUNK:
        assert oa.project_otel(event, {key: junk}) == ({}, 1)


def test_hook_has_args_follows_the_same_bool_rule() -> None:
    assert oa.project_hook_attrs("skill.user_typed", {"has_args": "true"}) == (
        {"has_args": True},
        0,
    )
    assert oa.project_hook_attrs("skill.user_typed", {"has_args": "false"}) == (
        {"has_args": False},
        0,
    )
    assert oa.project_hook_attrs("skill.user_typed", {"has_args": "no"}) == ({}, 1)


INT_PLACES = [
    ("api_request", "input_tokens"),
    ("api_request", "duration_ms"),
    ("api_request", "cost_usd_micros"),
    ("compaction", "pre_tokens"),
    ("tool_result", "tool_input_size_bytes"),
    ("subagent_completed", "total_tool_uses"),
    ("user_prompt", "prompt_length"),
]
INT_GOOD: list[tuple[object, int]] = [
    ("4", 4),
    (4, 4),
    (0, 0),
    ("-3", -3),
    ("+5", 5),
    ("007", 7),
    (INT64_MAX, INT64_MAX),
    (INT64_MIN, INT64_MIN),
    (2**70, INT64_MAX),
    (-(2**70), INT64_MIN),
    ("9" * 30, INT64_MAX),
    ("-" + "9" * 30, INT64_MIN),
]
INT_JUNK: list[object] = [
    True,
    False,
    4.0,
    "4.5",
    "",
    " 4",
    "4 ",
    "\uff14",
    "\u0664",
    "0x10",
    "1e3",
    "-",
    "+",
    None,
    [4],
]


@pytest.mark.parametrize(("event", "key"), INT_PLACES)
def test_int_suffix_keys_cast_and_clamp_to_int64_and_refuse_bool(event: str, key: str) -> None:
    for raw, expected in INT_GOOD:
        kept, dropped = oa.project_otel(event, {key: raw})
        assert kept == {key: expected}
        assert type(kept[key]) is int
        assert dropped == 0
    for junk in INT_JUNK:
        assert oa.project_otel(event, {key: junk}) == ({}, 1)


def test_an_enormous_decimal_string_never_raises() -> None:
    kept, dropped = oa.project_otel("api_request", {"duration_ms": "9" * 5000})
    assert kept in ({}, {"duration_ms": INT64_MAX})
    assert dropped == (1 if not kept else 0)


def test_every_suffix_key_of_every_allowlist_is_an_integer() -> None:
    checked = 0
    for event, keys in TABLE.items():
        for key in sorted(keys):
            if key.endswith(INT_SUFFIXES) or key in INT_NAMES:
                assert oa.project_otel(event, {key: "5"}) == ({key: 5}, 0)
                assert oa.project_otel(event, {key: "five"}) == ({}, 1)
                checked += 1
    assert checked >= 12


def test_hook_int_keys_cast_the_same_way() -> None:
    attrs: dict[str, object] = {"schema": "1", "args_len": "18", "duration_ms": 12}
    assert oa.project_hook_attrs("skill.user_typed", attrs) == (
        {"schema": 1, "args_len": 18, "duration_ms": 12},
        0,
    )
    assert oa.project_hook_attrs("skill.user_typed", {"args_len": True}) == ({}, 1)


@pytest.mark.parametrize("junk", [float("nan"), float("inf"), float("-inf")])
def test_nan_and_infinity_are_dropped(junk: float) -> None:
    kept, dropped = oa.project_otel("api_request", {"cost_usd": junk, "model": "m"})
    assert kept == {"model": "m"}
    assert dropped == 1
    assert oa.derive_cost_micros(kept) is None


def test_cost_usd_accepts_finite_numbers_only() -> None:
    assert oa.project_otel("api_request", {"cost_usd": 0.00022101}) == ({"cost_usd": 0.00022101}, 0)
    kept, dropped = oa.project_otel("api_request", {"cost_usd": 3})
    assert kept == {"cost_usd": 3.0}
    assert isinstance(kept["cost_usd"], float)
    assert dropped == 0
    assert oa.project_otel("api_request", {"cost_usd": 1e308}) == ({"cost_usd": 1e308}, 0)
    for junk in (True, "0.5", None, 10**400, [0.5]):
        assert oa.project_otel("api_request", {"cost_usd": junk}) == ({}, 1)


# --- cost derivation -------------------------------------------------------------------------

# 0.0002219 and 0.0000007 and 1.2345678 are the cases where int() truncation and round() differ.
COST_CASES = [
    (0.00022101, 221),
    (0.0002219, 222),
    (0.0000007, 1),
    (1.2345678, 1234568),
    (0.0, 0),
    (3.0, 3_000_000),
]


@pytest.mark.parametrize(("cost", "micros"), COST_CASES)
def test_cost_micros_is_rounded_not_truncated(cost: float, micros: int) -> None:
    kept, _ = oa.project_otel("api_request", {"cost_usd": cost})
    assert oa.derive_cost_micros(kept) == micros


@pytest.mark.parametrize("cost", [0.0002219, 0.0000007, 1.2345678])
def test_the_distinguishing_costs_really_differ_between_round_and_int(cost: float) -> None:
    assert int(cost * 1e6) != round(cost * 1e6)
    kept, _ = oa.project_otel("api_request", {"cost_usd": cost})
    assert oa.derive_cost_micros(kept) == round(cost * 1e6)


def test_a_sent_cost_usd_micros_wins_over_a_derived_value() -> None:
    kept, _ = oa.project_otel("api_request", {"cost_usd": 0.5, "cost_usd_micros": "7"})
    assert oa.derive_cost_micros(kept) == 7
    assert oa.derive_cost_micros({"cost_usd_micros": 0, "cost_usd": 0.5}) == 0
    assert oa.derive_cost_micros({"cost_usd_micros": 221, "cost_usd": 0.00022101}) == 221


def test_cost_micros_is_none_when_neither_is_sent() -> None:
    assert oa.derive_cost_micros({}) is None
    assert oa.derive_cost_micros({"model": "m", "input_tokens": 4}) is None
    assert oa.derive_cost_micros({"cost_usd": float("nan")}) is None
    assert oa.derive_cost_micros({"cost_usd": float("inf")}) is None


def test_cost_micros_ignores_a_bool_and_clamps_to_int64() -> None:
    assert oa.derive_cost_micros({"cost_usd_micros": True, "cost_usd": 0.5}) == 500_000
    assert oa.derive_cost_micros({"cost_usd": 1e300}) == INT64_MAX
    assert oa.derive_cost_micros({"cost_usd": -1e300}) == INT64_MIN
    assert oa.derive_cost_micros({"cost_usd": True}) is None


@SETTINGS
@given(st.floats(min_value=-1e9, max_value=1e9, allow_nan=False))
def test_cost_micros_is_within_half_a_micro_of_the_exact_value(cost: float) -> None:
    micros = oa.derive_cost_micros({"cost_usd": cost})
    assert micros is not None
    assert abs(micros - cost * 1e6) <= 0.5


@SETTINGS
@given(st.integers())
def test_any_integer_is_clamped_to_int64(number: int) -> None:
    kept, dropped = oa.project_otel("api_request", {"duration_ms": number})
    assert kept == {"duration_ms": max(INT64_MIN, min(INT64_MAX, number))}
    assert dropped == 0


# --- names, ids, text ------------------------------------------------------------------------

NAME_PLACES = [
    ("otel", "skill_activated", "skill.name"),
    ("otel", "skill_activated", "plugin.name"),
    ("otel", "user_prompt", "command_name"),
    ("hook", "skill.agent_chosen", "skill"),
    ("hook", "tool.called", "mcp_server"),
]
HOSTILE_NAMES = ["x y; rm", "../etc/passwd", "a" * 65, "", "-leading", "\u00fcn\u00ef", "a:b:c"]


@pytest.mark.parametrize(("scope", "event", "key"), NAME_PLACES)
def test_names_use_safe_name_and_hostile_names_are_hashed(scope: str, event: str, key: str) -> None:
    for good in ("alpha", "plugin:skill", "probe-skill", HIGH_ENTROPY_NAME):
        assert project(scope, event, {key: good}) == ({key: good}, 0)
    for text in HOSTILE_NAMES:
        kept, dropped = project(scope, event, {key: text})
        assert kept == {key: invalid_name(text)}
        assert dropped == 0
    for not_text in (5, True, 1.5):
        assert project(scope, event, {key: not_text}) == ({}, 1)


def test_the_high_entropy_name_would_not_survive_the_redactor() -> None:
    assert redact_text(HIGH_ENTROPY_NAME, max_chars=256) != HIGH_ENTROPY_NAME


ID_PLACES = [
    ("otel", "tool_result", "tool_use_id"),
    ("otel", "tool_result", "request_id"),
    ("otel", "api_request", "client_request_id"),
    ("otel", "api_request", "agent_id"),
    ("otel", "api_request", "parent_agent_id"),
    ("otel", "plugin_loaded", "plugin_id_hash"),
    ("hook", "skill.loaded", "tool_use_id"),
    ("hook", "skill.loaded", "agent_id"),
    ("hook", "skill.loaded", "envelope_id"),
]
BAD_IDS: list[object] = ["", "has space", "semi;colon", "x" * 129, 5, "\n", "\u00fcn\u00ef", None]


def test_the_high_entropy_id_would_not_survive_the_redactor() -> None:
    assert redact_text(HIGH_ENTROPY_ID, max_chars=256) != HIGH_ENTROPY_ID


@pytest.mark.parametrize(("scope", "event", "key"), ID_PLACES)
def test_ids_pass_clean_token_not_the_redactor_and_invalid_ids_are_dropped(
    scope: str, event: str, key: str
) -> None:
    assert project(scope, event, {key: HIGH_ENTROPY_ID}) == ({key: HIGH_ENTROPY_ID}, 0)
    assert project(scope, event, {key: "a" * 128}) == ({key: "a" * 128}, 0)
    for bad in BAD_IDS:
        assert project(scope, event, {key: bad}) == ({}, 1)


ORDINARY: list[tuple[str, dict[str, object]]] = [
    (
        "api_request",
        {
            "model": "claude-haiku-5-5",
            "query_source": "sdk",
            "speed": "normal",
            "effort": "high",
            "request_id": "req_011CQ7abCDefGhiJkLmNoPqR",
        },
    ),
    ("tool_result", {"tool_name": "Bash", "error_type": "Command failed"}),
    ("tool_result", {"tool_name": "mcp__srv__tool"}),
    (
        "tool_decision",
        {
            "decision": "accept",
            "source": "config",
            "tool_source": "builtin",
            "permission_mode": "default",
        },
    ),
    (
        "mcp_server_connection",
        {
            "status": "connected",
            "transport_type": "stdio",
            "server_scope": "user",
            "server_name": "srv",
        },
    ),
    (
        "skill_activated",
        {
            "skill.source": "projectSettings",
            "invocation_trigger": "user-slash",
            "skill.kind": "custom",
        },
    ),
    (
        "plugin_loaded",
        {"plugin.version": "1.2.0", "plugin.scope": "user", "marketplace.name": "official"},
    ),
]


@pytest.mark.parametrize(("event", "attrs"), ORDINARY, ids=[f"{e}-{len(a)}" for e, a in ORDINARY])
def test_ordinary_values_survive_redaction_unchanged(event: str, attrs: dict[str, object]) -> None:
    assert oa.project_otel(event, attrs) == (attrs, 0)


def test_free_form_strings_are_redacted_and_cut_at_256() -> None:
    secret = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    text = f"failed with {secret} today"
    kept, dropped = oa.project_otel("tool_result", {"error_type": text})
    assert dropped == 0
    assert secret not in repr(kept)
    assert kept == {"error_type": redact_text(text, max_chars=256)}
    assert "<redacted>" in str(kept["error_type"])
    long_kept, _ = oa.project_otel("tool_result", {"error_type": "x" * 300})
    assert long_kept == {"error_type": "x" * 256}
    assert oa.project_otel("tool_result", {"error_type": 5}) == ({}, 1)


@pytest.mark.parametrize("junk", [None, [], {}, [1], {"a": 1}, (1, 2), b"bytes", {"model": "m"}])
def test_nested_values_are_dropped(junk: object) -> None:
    for key in ("model", "input_tokens", "cost_usd", "request_id", "success", "skill.name"):
        assert oa.project_otel("api_request", {key: junk}) == ({}, 1)
    assert oa.project_hook_attrs("skill.loaded", {"model": junk}) == ({}, 1)


def test_the_projection_does_not_change_its_input() -> None:
    attrs: dict[str, object] = {"model": "m", "cwd": "/x", "input_tokens": "4", "session.id": "S"}
    before = dict(attrs)
    kept, _ = oa.project_otel("api_request", attrs)
    assert attrs == before
    kept["model"] = "changed"
    assert attrs == before


# --- the hook scope --------------------------------------------------------------------------


def test_the_hook_sets_are_the_canonical_ones() -> None:
    assert frozenset(HOOK_EVENT_NAMES) == oa.HOOK_EVENTS
    assert len(oa.HOOK_EVENTS) == 10
    assert frozenset(HOOK_CONSUMED_KEYS) == oa.HOOK_CONSUMED
    assert oa.HOOK_KEPT == HOOK_KEPT_KEYS
    assert set(privacy.ENVELOPE_FIELDS) == HOOK_KEPT_KEYS | set(HOOK_CONSUMED_KEYS)


def test_hook_attrs_keep_the_envelope_fields_and_drop_foreign_keys() -> None:
    kept, dropped = oa.project_hook_attrs("skill.agent_chosen", hook_envelope())
    assert kept == {
        "schema": 1,
        "envelope_id": "01JD0000000000000000000001",
        "tool_use_id": HIGH_ENTROPY_ID,
        "skill": "probe-skill",
        "skill_version": "1.2.0",
        "skill_sha256": "a" * 64,
        "has_args": False,
        "args_len": 0,
    }
    assert dropped == 0
    assert "ur-1" not in repr(kept)
    foreign: dict[str, object] = {
        **hook_envelope(),
        "cwd": "/home/x",
        "transcript_path": "/t.jsonl",
        "prompt": SENTINEL,
        "command_args": SENTINEL,
        "foo": "bar",
    }
    kept2, dropped2 = oa.project_hook_attrs("skill.agent_chosen", foreign)
    assert kept2 == kept
    assert dropped2 == 5
    assert SENTINEL not in repr(kept2)


@pytest.mark.parametrize("event", HOOK_EVENT_NAMES)
def test_every_canonical_hook_event_keeps_the_same_field_set(event: str) -> None:
    attrs: dict[str, object] = {key: sample(key) for key in sorted(HOOK_KEPT_KEYS)}
    attrs["skill_sha256"] = "b" * 64
    kept, dropped = oa.project_hook_attrs(event, attrs)
    assert set(kept) == HOOK_KEPT_KEYS
    assert dropped == 0


def test_hook_strings_must_be_clean_tokens_and_are_never_redacted() -> None:
    attrs: dict[str, object] = {
        "model": "claude haiku",
        "reason": "x" * 129,
        "tool_name": "mcp__srv__tool",
        "source": SENTINEL + " with space",
        "agent_type": 5,
    }
    kept, dropped = oa.project_hook_attrs("tool.called", attrs)
    assert kept == {"tool_name": "mcp__srv__tool"}
    assert dropped == 4
    assert oa.project_hook_attrs("tool.called", {"model": HIGH_ENTROPY_ID}) == (
        {"model": HIGH_ENTROPY_ID},
        0,
    )


@pytest.mark.parametrize("sha", ["A" * 64, "a" * 63, "a" * 65, "g" * 64, "", 5, None])
def test_skill_sha256_must_be_64_lowercase_hex(sha: object) -> None:
    assert oa.project_hook_attrs("skill.loaded", {"skill_sha256": sha}) == ({}, 1)
    good = "0123456789abcdef" * 4
    assert oa.project_hook_attrs("skill.loaded", {"skill_sha256": good}) == (
        {"skill_sha256": good},
        0,
    )


# --- properties ------------------------------------------------------------------------------

VALUES = st.one_of(
    st.text(max_size=30),
    st.integers(),
    st.floats(),
    st.booleans(),
    st.none(),
    st.lists(st.integers(), max_size=2),
    st.dictionaries(st.text(max_size=3), st.integers(), max_size=2),
    st.sampled_from(["true", "false", "123", "nan", "-5", "alpha:beta", "x y"]),
)
OTEL_KEYS = ALL_OTEL_KEYS + list(CONSUMED_KEYS) + ["terminal.type", "zzz", "anthropic.provider"]
HOOK_KEYS = sorted(HOOK_KEPT_KEYS) + list(HOOK_CONSUMED_KEYS) + ["foo", "zzz"]


def assert_scalars_only(kept: Mapping[str, Scalar]) -> None:
    for value in kept.values():
        assert isinstance(value, str | int | float)
        if isinstance(value, float):
            assert math.isfinite(value)
        elif isinstance(value, int) and not isinstance(value, bool):
            assert INT64_MIN <= value <= INT64_MAX


@SETTINGS
@given(
    event=st.sampled_from(sorted(TABLE)),
    attrs=st.dictionaries(st.sampled_from(OTEL_KEYS), VALUES, max_size=14),
)
def test_random_attribute_dicts_never_leak_a_denylisted_sentinel(
    event: str, attrs: dict[str, object]
) -> None:
    hostile: dict[str, object] = {**attrs, **{name: SENTINEL for name in DENY_NAMES}}
    kept, dropped = oa.project_otel(event, hostile)
    assert set(kept) <= TABLE[event]
    assert SENTINEL not in repr(kept)
    assert len(kept) + dropped == len([key for key in hostile if key not in CONSUMED_KEYS])
    assert_scalars_only(kept)


@SETTINGS
@given(
    event=st.sampled_from(HOOK_EVENT_NAMES),
    attrs=st.dictionaries(st.sampled_from(HOOK_KEYS), VALUES, max_size=14),
)
def test_random_hook_dicts_never_leak_a_denylisted_sentinel(
    event: str, attrs: dict[str, object]
) -> None:
    hostile: dict[str, object] = {**attrs, **{name: SENTINEL for name in DENY_NAMES}}
    kept, dropped = oa.project_hook_attrs(event, hostile)
    assert set(kept) <= HOOK_KEPT_KEYS
    assert SENTINEL not in repr(kept)
    assert len(kept) + dropped == len([key for key in hostile if key not in HOOK_CONSUMED_KEYS])
    assert_scalars_only(kept)
