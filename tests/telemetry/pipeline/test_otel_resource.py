"""S05 pipeline M1, unit U5: resource-level mapping (agent, eval tag, team, user id ranks).

Expected values are written out here from the S05 text (D-S05-16, D-S05-17, D-X-3, 4.3), not
taken from the module under test. The raw-id canaries are the spec ids (`ur-1`, `u-9`) plus a long
unique id. No guard module is imported (this module is outside the four judge-guard families).
"""

from __future__ import annotations

import ast
import copy
from collections.abc import Mapping
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from yakiire.telemetry import otel_resource as res
from yakiire.telemetry.pipeline_types import LogRecord

SETTINGS = settings(max_examples=50, deadline=None, derandomize=True)
RAW_ONE = "ur-1"
RAW_THREE = "u-9"
LONG_RAW = "ur-canary-0123456789abcdef0123456789abcdef"
ENDUSER = "enduser.id"
ACCOUNT = "user.account_uuid"
USER = "user.id"
NOT_AN_ID: list[object] = [
    "",
    None,
    7,
    0,
    True,
    1.5,
    ["ur-1"],
    {"id": "ur-1"},
    b"ur-1",
    ("ur-1",),
]


# --- canonical agent (D-S05-17) -------------------------------------------------------------


@pytest.mark.parametrize("service_name", ["claude-code", "claude-code-desktop"])
def test_claude_code_and_desktop_map_to_claude_code(service_name: str) -> None:
    assert res.canonical_agent(service_name) == "claude-code"


@pytest.mark.parametrize(
    "service_name",
    [
        "codex",
        "cursor",
        "gemini-cli",
        "Claude-Code",
        "CLAUDE-CODE-DESKTOP",
        " claude-code",
        "claude-code ",
        "claude-code-cli",
        "claude",
        "",
        None,
        42,
        True,
        1.5,
        b"claude-code",
        ["claude-code"],
        {"claude-code": 1},
        ("claude-code",),
    ],
)
def test_other_and_missing_service_names_are_unknown(service_name: object) -> None:
    assert res.canonical_agent(service_name) == "unknown"


# --- hook agent -----------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["claude-code", "codex", "cursor", "agent_1.2-rc", "a", "x" * 64])
def test_hook_agent_keeps_a_clean_token_else_unknown(value: str) -> None:
    assert res.hook_agent(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "x" * 65,
        "has space",
        "semi;colon",
        "new\nline",
        "tab\tchar",
        "quote'",
        "",
        None,
        7,
        b"codex",
    ],
)
def test_hook_agent_falls_back_to_unknown_for_anything_else(value: object) -> None:
    assert res.hook_agent(value) == "unknown"


# --- eval tag (D-S05-16, D-X-3) -------------------------------------------------------------


@pytest.mark.parametrize("value", ["1", 1, True, "true"])
def test_eval_tags_yakiire_eval_and_workshop_compile_only(value: object) -> None:
    assert res.is_eval_resource({"yakiire.eval": value}) is True
    assert res.is_eval_resource({"service.name": "claude-code", "yakiire.eval": value}) is True


def test_workshop_compile_run_kind_is_eval() -> None:
    assert res.is_eval_resource({"yakiire.run_kind": "workshop-compile"}) is True


def test_either_tag_is_enough_and_both_together_stay_eval() -> None:
    both = {"yakiire.eval": "1", "yakiire.run_kind": "workshop-compile"}
    assert res.is_eval_resource(both) is True
    assert res.is_eval_resource({"yakiire.eval": "0", "yakiire.run_kind": "workshop-compile"})
    assert res.is_eval_resource({"yakiire.eval": "1", "yakiire.run_kind": "interactive"})


@pytest.mark.parametrize(
    "run_kind",
    [
        "interactive",
        "workshop",
        "workshop-run",
        "eval",
        "compile",
        "workshop-compile ",
        "Workshop-Compile",
        "",
        None,
        1,
        True,
        ["workshop-compile"],
    ],
)
def test_other_run_kinds_are_not_eval(run_kind: object) -> None:
    assert res.is_eval_resource({"yakiire.run_kind": run_kind}) is False


@pytest.mark.parametrize(
    "value",
    ["0", "false", "", "yes", "TRUE", "True", " 1", "1 ", 0, 2, -1, False, 1.0, None, ["1"]],
)
def test_other_eval_values_are_not_eval(value: object) -> None:
    assert res.is_eval_resource({"yakiire.eval": value}) is False


def test_an_empty_or_unrelated_resource_is_not_eval() -> None:
    assert res.is_eval_resource({}) is False
    assert res.is_eval_resource({"service.name": "claude-code", "yakiire.team": "t1"}) is False
    # the env var and cwd rules belong to the emitter: they are not resource attributes
    assert (
        res.is_eval_resource({"EVAL_YAKIIRE": "1", "YAKIIRE_EVAL": "1", "cwd": "/tmp/e-x"}) is False
    )


def test_the_environment_is_never_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YAKIIRE_EVAL", "1")
    monkeypatch.setenv("EVAL_YAKIIRE", "1")
    monkeypatch.setenv("OTEL_RESOURCE_ATTRIBUTES", "yakiire.eval=1,yakiire.team=envteam")
    assert res.is_eval_resource({}) is False
    assert res.canonical_agent(None) == "unknown"
    assert res.user_candidates({}, {}) == ()


# --- team -----------------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["platform", "team-a", "acme_platform.eu", "a", "t" * 64])
def test_team_key_is_validated(value: str) -> None:
    assert res.team_key(value) == value


@pytest.mark.parametrize(
    "value", ["t" * 65, "two words", "semi;colon", "new\nline", "", None, 7, ["team"], b"team"]
)
def test_team_key_is_none_for_an_invalid_value(value: object) -> None:
    assert res.team_key(value) is None


# --- user id ranks --------------------------------------------------------------------------


def test_rank_order_is_enduser_then_account_uuid_then_user_id() -> None:
    inserted_last_first = {USER: "id-3", ACCOUNT: "id-2", ENDUSER: "id-1"}
    assert res.user_candidates(inserted_last_first, {}) == ((1, "id-1"), (2, "id-2"), (3, "id-3"))
    assert res.user_candidates({}, inserted_last_first) == ((1, "id-1"), (2, "id-2"), (3, "id-3"))


def test_rank_beats_source_a_resource_rank_1_outranks_a_record_rank_3() -> None:
    candidates = res.user_candidates({USER: RAW_THREE}, {ENDUSER: RAW_ONE})
    assert candidates == ((1, RAW_ONE), (3, RAW_THREE))
    assert res.best_user(candidates) == (1, RAW_ONE)


@pytest.mark.parametrize(("rank", "key"), [(1, ENDUSER), (2, ACCOUNT), (3, USER)])
def test_record_attribute_beats_resource_attribute_inside_a_rank(rank: int, key: str) -> None:
    both = res.user_candidates({key: "from-record"}, {key: "from-resource"})
    assert both == ((rank, "from-record"),)
    only_resource = res.user_candidates({}, {key: "from-resource"})
    assert only_resource == ((rank, "from-resource"),)
    only_record = res.user_candidates({key: "from-record"}, {})
    assert only_record == ((rank, "from-record"),)


def test_each_rank_picks_its_own_source() -> None:
    record = {ENDUSER: "rec-1", USER: "rec-3"}
    resource = {ENDUSER: "res-1", ACCOUNT: "res-2", USER: "res-3"}
    assert res.user_candidates(record, resource) == ((1, "rec-1"), (2, "res-2"), (3, "rec-3"))


@pytest.mark.parametrize("junk", NOT_AN_ID)
def test_empty_and_non_string_ids_are_skipped(junk: object) -> None:
    assert res.user_candidates({ENDUSER: junk, ACCOUNT: junk, USER: junk}, {}) == ()
    assert res.user_candidates({}, {ENDUSER: junk, ACCOUNT: junk, USER: junk}) == ()
    assert res.user_candidates({ENDUSER: junk}, {ENDUSER: junk}) == ()


@pytest.mark.parametrize("junk", NOT_AN_ID)
def test_a_skipped_record_id_does_not_mask_the_resource_id(junk: object) -> None:
    assert res.user_candidates({ENDUSER: junk}, {ENDUSER: RAW_ONE}) == ((1, RAW_ONE),)
    assert res.user_candidates({USER: junk}, {USER: RAW_THREE}) == ((3, RAW_THREE),)


def test_all_present_ranks_are_returned_for_aliasing() -> None:
    candidates = res.user_candidates(
        {ENDUSER: RAW_ONE, ACCOUNT: LONG_RAW}, {USER: RAW_THREE, ACCOUNT: "ignored-by-rank"}
    )
    assert candidates == ((1, RAW_ONE), (2, LONG_RAW), (3, RAW_THREE))
    assert [rank for rank, _ in candidates] == [1, 2, 3]
    assert res.best_user(candidates) == (1, RAW_ONE)


def test_the_same_raw_id_under_two_ranks_is_returned_under_both() -> None:
    assert res.user_candidates({ENDUSER: RAW_ONE}, {USER: RAW_ONE}) == (
        (1, RAW_ONE),
        (3, RAW_ONE),
    )


def test_other_attributes_are_never_candidates() -> None:
    noisy = {"user.email": "a@b.c", "user.account_id": "acct", "organization.id": "org", "x": "y"}
    assert res.user_candidates(noisy, noisy) == ()


def test_best_user_is_the_first_candidate_or_none() -> None:
    assert res.best_user(()) is None
    assert res.best_user([]) is None
    assert res.best_user(((2, "b"), (3, "c"))) == (2, "b")
    assert res.best_user([(1, RAW_ONE)]) == (1, RAW_ONE)


# --- hook envelope --------------------------------------------------------------------------


def test_hook_user_ref_is_rank_1() -> None:
    assert res.hook_user_candidates({"user_ref": RAW_ONE}) == ((1, RAW_ONE),)
    assert res.best_user(res.hook_user_candidates({"user_ref": LONG_RAW})) == (1, LONG_RAW)


@pytest.mark.parametrize("junk", NOT_AN_ID)
def test_hook_user_ref_must_be_a_non_empty_string(junk: object) -> None:
    assert res.hook_user_candidates({"user_ref": junk}) == ()


def test_hook_envelope_other_keys_are_not_user_ids() -> None:
    attrs = {ENDUSER: RAW_ONE, USER: RAW_THREE, "team": "t1", "agent": "claude-code"}
    assert res.hook_user_candidates(attrs) == ()
    assert res.hook_user_candidates({}) == ()


# --- purity and privacy ---------------------------------------------------------------------


def test_inputs_are_not_mutated_and_results_are_immutable_tuples() -> None:
    record = {ENDUSER: RAW_ONE, "other": 1}
    resource = {USER: RAW_THREE, "yakiire.eval": "1"}
    snapshot = (copy.deepcopy(record), copy.deepcopy(resource))
    out = res.user_candidates(record, resource)
    res.is_eval_resource(resource)
    res.hook_user_candidates(record)
    assert (record, resource) == snapshot
    assert isinstance(out, tuple)
    assert all(isinstance(pair, tuple) for pair in out)
    assert isinstance(res.hook_user_candidates({"user_ref": RAW_ONE}), tuple)


def test_a_raw_id_is_not_in_the_repr_of_a_record_that_carries_it() -> None:
    candidates = res.user_candidates({ENDUSER: RAW_ONE, ACCOUNT: LONG_RAW}, {USER: RAW_THREE})
    record = LogRecord(
        source="otel",
        event_name="user_prompt",
        ts="2026-12-20T10:00:00.000Z",
        seq=None,
        session_id="s-1",
        prompt_id=None,
        agent=res.canonical_agent("claude-code"),
        agent_version=None,
        agent_id=None,
        parent_agent_id=None,
        tool_use_id=None,
        request_id=None,
        skill_key=None,
        team_key=res.team_key("t1"),
        is_eval=res.is_eval_resource({}),
        attrs={},
        user_candidates=candidates,
    )
    text = repr(record)
    for raw in (RAW_ONE, RAW_THREE, LONG_RAW):
        assert raw not in text
    assert record.user_candidates == candidates


def test_module_imports_only_the_standard_library_and_privacy() -> None:
    source = Path(res.__file__).read_text(encoding="utf-8")
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.update(f"{node.module}.{alias.name}" for alias in node.names)
    assert imported == {
        "__future__.annotations",
        "collections.abc.Mapping",
        "collections.abc.Sequence",
        "typing.Final",
        "yakiire.telemetry.privacy",
    }


# --- properties -----------------------------------------------------------------------------

_id_values = st.one_of(
    st.none(),
    st.just(""),
    st.integers(),
    st.booleans(),
    st.floats(allow_nan=False),
    st.text(min_size=1, max_size=20),
    st.lists(st.text(max_size=3), max_size=2),
)
_attr_maps = st.dictionaries(
    st.sampled_from([ENDUSER, ACCOUNT, USER, "user.email", "other"]), _id_values, max_size=5
)


def _usable(value: object) -> bool:
    return isinstance(value, str) and value != ""


def _expected(
    record: Mapping[str, object], resource: Mapping[str, object]
) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for rank, key in ((1, ENDUSER), (2, ACCOUNT), (3, USER)):
        for source in (record, resource):
            value = source.get(key)
            if isinstance(value, str) and _usable(value):
                out.append((rank, value))
                break
    return out


@SETTINGS
@given(record=_attr_maps, resource=_attr_maps)
def test_user_candidates_match_the_rank_and_source_rules_for_any_attributes(
    record: dict[str, object], resource: dict[str, object]
) -> None:
    candidates = res.user_candidates(record, resource)
    assert list(candidates) == _expected(record, resource)
    ranks = [rank for rank, _ in candidates]
    assert ranks == sorted(set(ranks))
    assert res.best_user(candidates) == (candidates[0] if candidates else None)


@SETTINGS
@given(value=st.one_of(st.none(), st.integers(), st.text(max_size=80), st.booleans()))
def test_canonical_agent_and_hook_agent_never_raise_and_stay_clean(value: object) -> None:
    agent = res.canonical_agent(value)
    assert agent in {"claude-code", "unknown"}
    hooked = res.hook_agent(value)
    assert hooked == "unknown" or (isinstance(value, str) and value == hooked and len(hooked) <= 64)
    team = res.team_key(value)
    assert team is None or (isinstance(value, str) and team == value and len(team) <= 64)
