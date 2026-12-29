"""The strict parse of the signals file (`GateEvidence`, S02 4.2) and the null signal source.

The 4.2 example below is this module's own literal copy of the spec block; the oracle values are
read off that text, never computed from the code under test. A key at any depth that is unknown,
missing or of the wrong type, a bool in a count, a negative count, a pair that breaks its order
(retained above activated, passed above total, failed above invocations), a stamp that is not
`YYYY-MM-DDTHH:MM:SSZ`, a week that is not a Monday, a duplicate key, NaN, Infinity and a text
over 1 MiB must each be refused with a `SignalsFileError` that names the key path and never the
value that was found.

Mutation check: accepting a bool for a count, dropping the retained <= activated test, accepting
a Tuesday as week_start, dropping the S09 name from the null source, or letting an unknown nested
key through turns the tests named after each of them red.
"""

import copy
import dataclasses
import json
from collections.abc import Iterator, Mapping, MutableMapping
from datetime import UTC, date, datetime
from types import MappingProxyType
from typing import Any, Final, cast

import pytest

from tests.market.support import fixtures
from yakiire.market import errors, gate_models, signals
from yakiire.market.models import AblationVerdict, Tier

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SOURCE: Final = "signals file"
MODEL: Final = "us.anthropic.claude-sonnet-5-5"
HASH: Final = "sha256:ee2726737249153f9e98b3fbb7126b93b9362ef3ad416d748e260115fa5c8672"
MAX_BYTES: Final = 1024 * 1024
COUNT_CAP: Final = 10**9
SENTINEL: Final = "sentinel-value-77"
WRONG_FOR_TEXT: Final = 12345
GONE: Final = object()

# The 4.2 example of the spec, key for key (S02 lines 223-226).
SPEC: Final[dict[str, Any]] = json.loads(
    '{"plugin":"data-analyst","version":"0.3.0","content_hash":"'
    + HASH
    + '","current_tier":"domain",'
    '"first_released_at":"2026-11-01T00:00:00Z","hash_first_seen_at":"2026-12-01T00:00:00Z",'
    '"tier_entered_at":"2026-11-01T00:00:00Z","lint":{"blocking_failures":0,'
    '"nonblocking_passed":9,"nonblocking_total":10},"eval":{"runs_passed":20,"runs_total":20,'
    '"last_pass_at":"2026-12-17T00:00:00Z"},"ablation":[{"skill":"run-query","verdicts":{"'
    + MODEL
    + '":"helps"}}],"supported_models":["'
    + MODEL
    + '"],"usage":{"users_28d":12,"teams_28d":4,"active_users_28d":60,"p95_users_28d_in_tier":40},'
    '"retention":{"activated":12,"retained":8},"errors":{"invocations":80,"failed":2},'
    '"median_tokens_per_use":2000,"scan":{"recommendation":"SAFE","complete":true},'
    '"provenance_level":0,"maintainers":["@acme/data-team","@alice"],"readme_has_rollback":true,'
    '"weekly_quality":[],"canary_passed":null}'
)
WEEK: Final = {"week_start": "2026-12-07", "composite": 0.8076, "provisional": False}
# Every optional slot filled, one weekly score, a canary result, two skills and two models.
FULL: Final[dict[str, Any]] = {
    **SPEC,
    "ablation": [
        {"skill": "run-query", "verdicts": {MODEL: "helps", "us.anthropic.claude-opus-5": "none"}},
        {"skill": "plan-query", "verdicts": {}},
    ],
    "supported_models": [MODEL, "us.anthropic.claude-opus-5"],
    "weekly_quality": [WEEK, {"week_start": "2026-12-14", "composite": None, "provisional": True}],
    "canary_passed": True,
}
# Every optional slot empty.
NULLS: Final[dict[str, Any]] = {
    **SPEC,
    "eval": {"runs_passed": 0, "runs_total": 0, "last_pass_at": None},
    "usage": {
        "users_28d": 0,
        "teams_28d": None,
        "active_users_28d": 0,
        "p95_users_28d_in_tier": None,
    },
    "median_tokens_per_use": None,
    "maintainers": [],
    "supported_models": [],
    "ablation": [],
}
# The document the per-key tests start from: the spec example plus one weekly entry.
BASE: Final[dict[str, Any]] = {**SPEC, "weekly_quality": [WEEK]}

OBJECT_PATHS: Final = (
    (),
    ("lint",),
    ("eval",),
    ("ablation", 0),
    ("usage",),
    ("retention",),
    ("errors",),
    ("scan",),
    ("weekly_quality", 0),
)
COUNT_PATHS: Final = (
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
    ("median_tokens_per_use",),
    ("provenance_level",),
)
LEVEL_PATH: Final = ("provenance_level",)


def _label(path: tuple[str | int, ...]) -> str:
    """The key path as the error text prints it: dots between keys, [i] for a list place."""
    text = ""
    for token in path:
        if isinstance(token, int):
            text += f"[{token}]"
        else:
            text += f".{token}" if text else token
    return text


def _nodes(
    value: Any, path: tuple[str | int, ...] = ()
) -> Iterator[tuple[tuple[str | int, ...], Any]]:
    """Every node below `value`; the model-id table under `verdicts` counts as one leaf."""
    items = value.items() if isinstance(value, dict) else enumerate(value)
    for key, item in items:
        child = (*path, key)
        yield child, item
        if isinstance(item, list) or (isinstance(item, dict) and key != "verdicts"):
            yield from _nodes(item, child)


def _edit(doc: dict[str, Any], path: tuple[str | int, ...], value: object) -> dict[str, Any]:
    """A deep copy of `doc` with the node at `path` replaced (or deleted when `value` is GONE)."""
    edited = copy.deepcopy(doc)
    node: Any = edited
    for token in path[:-1]:
        node = node[token]
    if value is GONE:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return edited


def _refused(doc: Any) -> str:
    """The text of the `SignalsFileError` the document raises; fails when it parses."""
    with pytest.raises(errors.SignalsFileError) as caught:
        signals.parse_gate_evidence(doc)
    return str(caught.value)


def _as_mutable(table: Mapping[str, Any]) -> MutableMapping[str, Any]:
    """The same read-only table, typed so that the test can try to write to it."""
    return cast("MutableMapping[str, Any]", table)


def _assign(target: object, field: str, value: object) -> None:
    setattr(target, field, value)


def _refused_text(text: str | bytes) -> str:
    with pytest.raises(errors.SignalsFileError) as caught:
        signals.parse_gate_evidence(text)
    return str(caught.value)


NODES: Final = tuple(_nodes(BASE))
KEY_NODES: Final = tuple((path, item) for path, item in NODES if isinstance(path[-1], str))


# --- a good document --------------------------------------------------------------------------


def test_the_spec_example_parses_into_typed_records() -> None:
    ev = signals.parse_gate_evidence(SPEC)
    assert (ev.plugin, ev.version, ev.content_hash) == ("data-analyst", "0.3.0", HASH)
    assert ev.current_tier is Tier.DOMAIN
    assert ev.first_released_at == datetime(2026, 11, 1, tzinfo=UTC)
    assert ev.hash_first_seen_at == datetime(2026, 12, 1, tzinfo=UTC)
    assert ev.tier_entered_at == datetime(2026, 11, 1, tzinfo=UTC)
    assert ev.lint == gate_models.LintEvidence(0, 9, 10)
    assert ev.eval == gate_models.EvalEvidence(20, 20, datetime(2026, 12, 17, tzinfo=UTC))
    assert len(ev.ablation) == 1
    assert ev.ablation[0].skill == "run-query"
    assert dict(ev.ablation[0].verdicts) == {MODEL: AblationVerdict.HELPS}
    assert ev.supported_models == (MODEL,)
    assert ev.usage == gate_models.UsageEvidence(12, 4, 60, 40)
    assert ev.retention == gate_models.RetentionEvidence(12, 8)
    assert ev.errors == gate_models.ErrorEvidence(80, 2)
    assert ev.median_tokens_per_use == 2000
    assert ev.scan == gate_models.ScanEvidence("SAFE", True)
    assert ev.provenance_level == 0
    assert ev.maintainers == ("@acme/data-team", "@alice")
    assert ev.readme_has_rollback is True
    assert ev.weekly_quality == ()
    assert ev.canary_passed is None


def test_a_full_document_keeps_every_optional_slot() -> None:
    ev = signals.parse_gate_evidence(FULL)
    assert [entry.skill for entry in ev.ablation] == ["run-query", "plan-query"]
    assert dict(ev.ablation[0].verdicts) == {
        MODEL: AblationVerdict.HELPS,
        "us.anthropic.claude-opus-5": AblationVerdict.NONE,
    }
    assert dict(ev.ablation[1].verdicts) == {}
    assert ev.weekly_quality == (
        gate_models.WeeklyQuality(date(2026, 12, 7), 0.8076, False),
        gate_models.WeeklyQuality(date(2026, 12, 14), None, True),
    )
    assert ev.canary_passed is True


def test_a_document_with_empty_optional_slots_parses_to_none_and_empty() -> None:
    ev = signals.parse_gate_evidence(NULLS)
    assert ev.eval.last_pass_at is None
    assert (ev.usage.teams_28d, ev.usage.p95_users_28d_in_tier) == (None, None)
    assert ev.median_tokens_per_use is None
    assert (ev.maintainers, ev.supported_models, ev.ablation) == ((), (), ())


@pytest.mark.parametrize("doc", [SPEC, FULL, NULLS], ids=["spec", "full", "nulls"])
def test_text_bytes_and_mapping_give_the_same_record(doc: dict[str, Any]) -> None:
    text = json.dumps(doc)
    from_mapping = signals.parse_gate_evidence(doc)
    assert signals.parse_gate_evidence(text) == from_mapping
    assert signals.parse_gate_evidence(text.encode("utf-8")) == from_mapping


@pytest.mark.parametrize("doc", [SPEC, FULL, NULLS], ids=["spec", "full", "nulls"])
def test_the_dict_form_round_trips_in_the_printed_key_order(doc: dict[str, Any]) -> None:
    ev = signals.parse_gate_evidence(doc)
    out = signals.gate_evidence_to_dict(ev)
    assert out == doc
    assert list(out) == list(SPEC)
    assert signals.parse_gate_evidence(json.dumps(out)) == ev


def test_a_stamp_in_another_zone_is_written_back_in_utc() -> None:
    ev = signals.parse_gate_evidence(SPEC)
    moved = dataclasses.replace(
        ev, first_released_at=datetime.fromisoformat("2026-11-01T05:30:00+05:30")
    )
    assert signals.gate_evidence_to_dict(moved)["first_released_at"] == "2026-11-01T00:00:00Z"


def test_a_naive_stamp_is_a_programming_error_not_a_guess() -> None:
    ev = signals.parse_gate_evidence(SPEC)
    naive = dataclasses.replace(ev, first_released_at=datetime(2026, 11, 1))
    with pytest.raises(ValueError, match="timezone"):
        signals.gate_evidence_to_dict(naive)


# --- keys at every depth ----------------------------------------------------------------------


@pytest.mark.parametrize("path", OBJECT_PATHS, ids=[_label(p) or "top" for p in OBJECT_PATHS])
def test_an_unknown_key_is_refused_at_every_depth(path: tuple[str | int, ...]) -> None:
    doc = copy.deepcopy(BASE)
    node: Any = doc
    for token in path:
        node = node[token]
    node["extra_key"] = SENTINEL
    message = _refused(doc)
    assert message.startswith(f"{SOURCE}: ")
    assert "unknown key extra_key" in message
    assert (_label(path) or "the top level") in message
    assert SENTINEL not in message


@pytest.mark.parametrize("path", [p for p, _ in KEY_NODES], ids=[_label(p) for p, _ in KEY_NODES])
def test_a_missing_key_is_refused_and_named_by_its_path(path: tuple[str | int, ...]) -> None:
    assert _refused(_edit(BASE, path, GONE)) == f"{SOURCE}: {_label(path)} is missing"


@pytest.mark.parametrize("path", [p for p, _ in NODES], ids=[_label(p) for p, _ in NODES])
def test_a_value_of_the_wrong_type_is_refused_without_echoing_it(
    path: tuple[str | int, ...],
) -> None:
    current = dict(NODES)[path]
    wrong = WRONG_FOR_TEXT if isinstance(current, str) else SENTINEL
    message = _refused(_edit(BASE, path, wrong))
    assert message.startswith(f"{SOURCE}: {_label(path)} ")
    assert SENTINEL not in message
    assert str(WRONG_FOR_TEXT) not in message


def test_the_top_level_has_to_be_an_object() -> None:
    assert _refused({}) == f"{SOURCE}: plugin is missing"
    for text in ("[]", "3", '"x"', "null", "true"):
        assert _refused_text(text) == f"{SOURCE}: the top level must be an object"


# --- counts -----------------------------------------------------------------------------------


@pytest.mark.parametrize("path", COUNT_PATHS, ids=[_label(p) for p in COUNT_PATHS])
@pytest.mark.parametrize("bad", [True, False, 1.0, 2.5, "3", [3], -1, COUNT_CAP + 1])
def test_a_count_is_a_whole_number_from_zero_to_the_cap(
    path: tuple[str | int, ...], bad: object
) -> None:
    message = _refused(_edit(BASE, path, bad))
    assert message.startswith(f"{SOURCE}: {_label(path)} must be a whole number")


def test_zero_and_the_cap_are_valid_counts() -> None:
    zero = copy.deepcopy(BASE)
    cap = copy.deepcopy(BASE)
    for path in COUNT_PATHS:
        zero = _edit(zero, path, 0)
        if path != LEVEL_PATH:
            cap = _edit(cap, path, COUNT_CAP)
    assert signals.parse_gate_evidence(zero).usage.users_28d == 0
    assert signals.parse_gate_evidence(cap).usage.users_28d == COUNT_CAP


@pytest.mark.parametrize("level", [0, 1, 2, 3])
def test_a_provenance_level_is_from_zero_to_three(level: int) -> None:
    ev = signals.parse_gate_evidence(_edit(BASE, LEVEL_PATH, level))
    assert ev.provenance_level == level


@pytest.mark.parametrize("level", [4, COUNT_CAP])
def test_a_provenance_level_above_three_is_refused(level: int) -> None:
    message = _refused(_edit(BASE, LEVEL_PATH, level))
    assert message == f"{SOURCE}: provenance_level must be a whole number from 0 to 3"


@pytest.mark.parametrize(
    ("part", "whole"),
    [
        (("lint", "nonblocking_passed"), ("lint", "nonblocking_total")),
        (("eval", "runs_passed"), ("eval", "runs_total")),
        (("retention", "retained"), ("retention", "activated")),
        (("errors", "failed"), ("errors", "invocations")),
    ],
    ids=["lint", "eval", "retention", "errors"],
)
def test_a_part_above_its_whole_is_refused_and_equal_is_valid(
    part: tuple[str, str], whole: tuple[str, str]
) -> None:
    doc = _edit(_edit(BASE, whole, 5), part, 6)
    assert _refused(doc) == f"{SOURCE}: {_label(part)} must not exceed {_label(whole)}"
    assert signals.parse_gate_evidence(_edit(doc, part, 5)) is not None
    assert signals.parse_gate_evidence(_edit(doc, part, 0)) is not None


# --- stamps and weeks -------------------------------------------------------------------------

BAD_STAMPS: Final = (
    "2026-12-17",
    "2026-12-17T00:00:00",
    "2026-12-17T00:00:00+00:00",
    "2026-12-17T00:00:00.5Z",
    "2026-12-17 00:00:00Z",
    "2026-12-17t00:00:00z",
    "2026-12-17T00:00:00Z\n",
    " 2026-12-17T00:00:00Z",
    "2026-02-30T00:00:00Z",
    "2026-13-01T00:00:00Z",
    "2026-12-17T24:00:00Z",
    "2026-12-17T00:60:00Z",
    "2026-12-17T00:00:60Z",
    "0000-01-01T00:00:00Z",
    "２０２６-12-17T00:00:00Z",
    "26-12-17T00:00:00Z",
    "",
    1766000000,
    True,
)


@pytest.mark.parametrize(
    "path",
    [
        ("first_released_at",),
        ("hash_first_seen_at",),
        ("tier_entered_at",),
        ("eval", "last_pass_at"),
    ],
    ids=lambda path: _label(path),
)
@pytest.mark.parametrize("bad", BAD_STAMPS, ids=repr)
def test_a_stamp_has_to_be_yyyy_mm_ddthh_mm_ssz(path: tuple[str, ...], bad: object) -> None:
    message = _refused(_edit(BASE, path, bad))
    assert message.startswith(f"{SOURCE}: {_label(path)} must be a UTC time like ")


def test_a_leap_day_and_the_last_second_of_a_day_are_valid_stamps() -> None:
    doc = _edit(
        _edit(BASE, ("first_released_at",), "2028-02-29T23:59:59Z"),
        ("tier_entered_at",),
        "2026-12-31T00:00:00Z",
    )
    ev = signals.parse_gate_evidence(doc)
    assert ev.first_released_at == datetime(2028, 2, 29, 23, 59, 59, tzinfo=UTC)
    assert ev.first_released_at.utcoffset() is not None


@pytest.mark.parametrize("day", ["2026-12-07", "2026-12-14", "2026-12-21", "2024-02-26"])
def test_a_monday_is_a_valid_week_start(day: str) -> None:
    doc = _edit(BASE, ("weekly_quality", 0, "week_start"), day)
    assert signals.parse_gate_evidence(doc).weekly_quality[0].week_start == date.fromisoformat(day)


@pytest.mark.parametrize(
    "day",
    [
        "2026-12-08",
        "2026-12-09",
        "2026-12-10",
        "2026-12-11",
        "2026-12-12",
        "2026-12-13",
        "2026-02-30",
    ],
)
def test_a_day_that_is_not_a_monday_is_refused_as_week_start(day: str) -> None:
    message = _refused(_edit(BASE, ("weekly_quality", 0, "week_start"), day))
    assert message.startswith(f"{SOURCE}: weekly_quality[0].week_start must be a Monday date")


@pytest.mark.parametrize(
    "bad",
    [
        "2026-12-7",
        "2026-12-07T00:00:00Z",
        "2026-12-07\n",
        "07-12-2026",
        "２０２６-12-07",
        "",
        20261207,
        None,
    ],
    ids=repr,
)
def test_a_week_start_that_is_not_a_plain_date_is_refused(bad: object) -> None:
    message = _refused(_edit(BASE, ("weekly_quality", 0, "week_start"), bad))
    assert message.startswith(f"{SOURCE}: weekly_quality[0].week_start must be a Monday date")


@pytest.mark.parametrize("good", [0, 1, 0.0, 0.5, 1.0, None])
def test_a_weekly_composite_from_zero_to_one_or_null_is_valid(good: object) -> None:
    doc = _edit(BASE, ("weekly_quality", 0, "composite"), good)
    assert signals.parse_gate_evidence(doc).weekly_quality[0].composite == good


@pytest.mark.parametrize("bad", [-0.01, 1.01, 2, float("nan"), float("inf"), True, "0.5"], ids=repr)
def test_a_weekly_composite_outside_zero_to_one_is_refused(bad: object) -> None:
    message = _refused(_edit(BASE, ("weekly_quality", 0, "composite"), bad))
    assert message == f"{SOURCE}: weekly_quality[0].composite must be a number from 0 to 1"


def test_a_week_listed_twice_is_refused() -> None:
    doc = _edit(BASE, ("weekly_quality",), [WEEK, dict(WEEK, composite=0.5)])
    assert _refused(doc) == f"{SOURCE}: weekly_quality lists a week twice"


# --- the other fields -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        "sha256:" + "A" * 64,
        "sha256:" + "a" * 63,
        "sha256:" + "a" * 65,
        "a" * 64,
        "SHA256:" + "a" * 64,
        "sha256:" + "a" * 64 + "\n",
        "sha256:" + "g" * 64,
        "",
    ],
)
def test_a_content_hash_is_sha256_colon_and_64_lowercase_hex(bad: str) -> None:
    message = _refused(_edit(BASE, ("content_hash",), bad))
    assert message.startswith(f"{SOURCE}: content_hash must be sha256:")


@pytest.mark.parametrize(
    "bad", ["1.2", "1.2.3.4", "v1.2.3", "01.2.3", "1.2.3-rc1", "1.2.3\n", "a.b.c", ""]
)
def test_a_version_is_x_dot_y_dot_z(bad: str) -> None:
    assert _refused(_edit(BASE, ("version",), bad)).startswith(
        f"{SOURCE}: version must be a version"
    )


@pytest.mark.parametrize(
    "bad", ["Data-Analyst", "data_analyst", "-a", "a-", "a--b", "", "a" * 65, "a\n"]
)
def test_a_plugin_name_is_kebab_case_of_at_most_64_characters(bad: str) -> None:
    assert _refused(_edit(BASE, ("plugin",), bad)).startswith(
        f"{SOURCE}: plugin must be a kebab-case"
    )


def test_a_64_character_name_is_valid() -> None:
    assert signals.parse_gate_evidence(_edit(BASE, ("plugin",), "a" * 64)).plugin == "a" * 64


@pytest.mark.parametrize("tier", list(Tier), ids=lambda tier: tier.value)
def test_every_tier_is_valid_as_the_current_tier(tier: Tier) -> None:
    assert (
        signals.parse_gate_evidence(_edit(BASE, ("current_tier",), tier.value)).current_tier is tier
    )


@pytest.mark.parametrize("bad", ["Domain", "always_on", "retired", ""])
def test_a_tier_name_the_config_does_not_know_is_refused(bad: str) -> None:
    assert _refused(_edit(BASE, ("current_tier",), bad)).startswith(
        f"{SOURCE}: current_tier must be"
    )


@pytest.mark.parametrize("good", ["SAFE", "CAUTION", "DO_NOT_INSTALL"])
def test_every_scan_recommendation_is_valid(good: str) -> None:
    assert (
        signals.parse_gate_evidence(
            _edit(BASE, ("scan", "recommendation"), good)
        ).scan.recommendation
        == good
    )


@pytest.mark.parametrize("bad", ["safe", "UNKNOWN", "", None, 1])
def test_a_scan_recommendation_outside_the_three_is_refused(bad: object) -> None:
    message = _refused(_edit(BASE, ("scan", "recommendation"), bad))
    assert message == f"{SOURCE}: scan.recommendation must be SAFE, CAUTION or DO_NOT_INSTALL"


@pytest.mark.parametrize("good", [True, False, None])
def test_the_canary_result_is_true_false_or_null(good: object) -> None:
    assert signals.parse_gate_evidence(_edit(BASE, ("canary_passed",), good)).canary_passed is good


@pytest.mark.parametrize("bad", ["yes", 1, 0, [], "true"], ids=repr)
def test_a_canary_result_that_is_not_a_bool_or_null_is_refused(bad: object) -> None:
    assert (
        _refused(_edit(BASE, ("canary_passed",), bad))
        == f"{SOURCE}: canary_passed must be true or false"
    )


@pytest.mark.parametrize(
    "bad",
    [
        "sonnet",
        "us.anthropic.claude-sonnet-5-5\n",
        "US.Anthropic.Claude-5",
        "a b3",
        "ab",
        "no-digit-here",
        "",
    ],
)
def test_a_model_has_to_be_a_full_id_in_the_supported_list(bad: str) -> None:
    message = _refused(_edit(BASE, ("supported_models",), [bad]))
    assert message.startswith(f"{SOURCE}: supported_models[0] must be a full model id")


def test_a_model_has_to_be_a_full_id_as_a_verdict_key_and_the_id_is_not_echoed() -> None:
    doc = _edit(BASE, ("ablation", 0, "verdicts"), {"sonnet-alias": "helps"})
    message = _refused(doc)
    assert message.startswith(f"{SOURCE}: ablation[0].verdicts")
    assert "sonnet-alias" not in message


@pytest.mark.parametrize("bad", ["helpful", "HELPS", "", None, 1, ["helps"]], ids=repr)
def test_a_verdict_outside_the_five_is_refused(bad: object) -> None:
    doc = _edit(BASE, ("ablation", 0, "verdicts"), {MODEL: bad})
    message = _refused(doc)
    assert message.startswith(f"{SOURCE}: ablation[0].verdicts must hold the verdicts")


@pytest.mark.parametrize("verdict", [verdict.value for verdict in AblationVerdict])
def test_all_five_verdicts_are_valid(verdict: str) -> None:
    doc = _edit(BASE, ("ablation", 0, "verdicts"), {MODEL: verdict})
    assert signals.parse_gate_evidence(doc).ablation[0].verdicts[MODEL] is AblationVerdict(verdict)


@pytest.mark.parametrize(
    ("path", "value", "text"),
    [
        (("supported_models",), [MODEL, MODEL], "supported_models lists a model twice"),
        (("maintainers",), ["@alice", "@alice"], "maintainers lists a maintainer twice"),
        (
            ("ablation",),
            [{"skill": "a", "verdicts": {}}, {"skill": "a", "verdicts": {}}],
            "ablation lists a skill twice",
        ),
    ],
    ids=["models", "maintainers", "skills"],
)
def test_an_entry_listed_twice_is_refused(path: tuple[str, ...], value: object, text: str) -> None:
    assert _refused(_edit(BASE, path, value)) == f"{SOURCE}: {text}"


@pytest.mark.parametrize("bad", ["alice", "@", "@a b", "not an owner", "@@x", ""])
def test_a_maintainer_has_to_be_an_owner_token(bad: str) -> None:
    message = _refused(_edit(BASE, ("maintainers",), [bad]))
    assert message.startswith(f"{SOURCE}: maintainers[0] must hold owner tokens")


@pytest.mark.parametrize("good", ["@alice", "@acme/data-team", "alice@example.com"])
def test_the_three_owner_forms_are_valid_maintainers(good: str) -> None:
    assert signals.parse_gate_evidence(_edit(BASE, ("maintainers",), [good])).maintainers == (good,)


# --- the text ---------------------------------------------------------------------------------


def test_a_duplicate_key_is_refused_at_the_top_and_inside_an_object() -> None:
    top = json.dumps(BASE)[:-1] + ',"plugin":"other"}'
    nested = json.dumps(BASE).replace('"retained": 8', '"retained": 8, "retained": 9')
    assert _refused_text(top) == f"{SOURCE}: has the key plugin twice"
    assert _refused_text(nested) == f"{SOURCE}: has the key retained twice"


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_nan_and_infinity_are_refused_in_the_text(constant: str) -> None:
    text = json.dumps(BASE).replace('"composite": 0.8076', f'"composite": {constant}')
    assert _refused_text(text) == f"{SOURCE}: holds NaN or Infinity"


def test_a_number_too_big_for_a_float_is_refused_where_a_ratio_is_read() -> None:
    text = json.dumps(BASE).replace('"composite": 0.8076', '"composite": 1e999')
    assert (
        _refused_text(text) == f"{SOURCE}: weekly_quality[0].composite must be a number from 0 to 1"
    )


@pytest.mark.parametrize(
    "text", ["", "{", "{'a': 1}", '{"a": 1,}', "not json", '{"a": 1} x', "\ufeff{}"]
)
def test_text_that_is_not_json_is_refused_with_a_position_and_no_content(text: str) -> None:
    message = _refused_text(text)
    assert message.startswith(f"{SOURCE}: is not valid JSON")
    assert "not json" not in message


def test_the_content_of_a_broken_file_is_not_echoed() -> None:
    message = _refused_text('{"secret-token-xyz": ')
    assert "secret-token-xyz" not in message
    assert message.startswith(f"{SOURCE}: is not valid JSON (line 1, column ")


def test_bytes_that_are_not_utf8_are_refused() -> None:
    assert _refused_text(b'{"plugin": "\xff"}') == f"{SOURCE}: is not valid UTF-8 text"
    assert _refused_text('{"plugin": "\ud800"}') == f"{SOURCE}: is not valid UTF-8 text"


def test_a_utf_16_file_is_not_read_as_json() -> None:
    assert _refused_text(json.dumps(BASE).encode("utf-16")).startswith(
        f"{SOURCE}: is not valid UTF-8"
    )


def test_a_deeply_nested_text_is_refused_not_crashed_on() -> None:
    assert _refused_text("[" * 200_000) == f"{SOURCE}: is nested too deeply"


def test_a_number_with_thousands_of_digits_is_refused_not_crashed_on() -> None:
    text = json.dumps(BASE).replace('"users_28d": 12', '"users_28d": ' + "9" * 6000)
    assert _refused_text(text).startswith(f"{SOURCE}: is not valid JSON")


def _padded(size: int) -> str:
    body = json.dumps(BASE, separators=(",", ":"))
    return body + " " * (size - len(body.encode("utf-8")))


def test_exactly_one_mebibyte_is_read_and_one_byte_more_is_refused() -> None:
    assert len(_padded(MAX_BYTES).encode("utf-8")) == MAX_BYTES
    assert signals.parse_gate_evidence(_padded(MAX_BYTES)).plugin == "data-analyst"
    assert signals.parse_gate_evidence(_padded(MAX_BYTES).encode("utf-8")).plugin == "data-analyst"
    limit = f"{SOURCE}: is longer than {MAX_BYTES} bytes"
    assert _refused_text(_padded(MAX_BYTES + 1)) == limit
    assert _refused_text(_padded(MAX_BYTES + 1).encode("utf-8")) == limit


def test_the_size_limit_counts_bytes_not_characters() -> None:
    text = "é" * (MAX_BYTES // 2 + 1)
    assert len(text) < MAX_BYTES < len(text.encode("utf-8"))
    assert _refused_text(text) == f"{SOURCE}: is longer than {MAX_BYTES} bytes"


def test_the_signals_error_is_a_market_error_with_exit_code_two() -> None:
    error = errors.SignalsFileError("x")
    assert isinstance(error, errors.MarketError)
    assert errors.exit_code_of(error) == 2


# --- immutability -----------------------------------------------------------------------------


def test_the_records_are_frozen() -> None:
    ev = signals.parse_gate_evidence(FULL)
    for target, field in (
        (ev, "plugin"),
        (ev.lint, "blocking_failures"),
        (ev.ablation[0], "skill"),
        (ev.weekly_quality[0], "composite"),
    ):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(target, field, 1)


def test_the_verdict_table_is_read_only_and_apart_from_the_source() -> None:
    source = copy.deepcopy(FULL)
    ev = signals.parse_gate_evidence(source)
    source["ablation"][0]["verdicts"][MODEL] = "hurts"
    assert ev.ablation[0].verdicts[MODEL] is AblationVerdict.HELPS
    with pytest.raises(TypeError):
        _as_mutable(ev.ablation[0].verdicts)[MODEL] = AblationVerdict.HURTS


# --- the null source --------------------------------------------------------------------------


def test_the_null_source_has_no_evidence_and_names_the_four_adapter_families() -> None:
    source = signals.NullSignalSource()
    with pytest.raises(errors.SignalsUnavailable) as caught:
        source.gate_evidence("data-analyst", "0.3.0", now=datetime(2026, 12, 20, tzinfo=UTC))
    message = str(caught.value)
    for name in (
        "S05 telemetry usage/retention/errors/teams",
        "S08 eval runs",
        "S09 ablation verdicts",
        "S12 provenance",
    ):
        assert name in message
    assert len(caught.value.adapters) == 4
    assert errors.exit_code_of(caught.value) == 2
    assert "data-analyst" not in message


def test_the_null_source_satisfies_the_source_protocol() -> None:
    assert isinstance(signals.NullSignalSource(), signals.SignalSource)
    assert not isinstance(object(), signals.SignalSource)


# --- the gate records -------------------------------------------------------------------------


def test_a_gate_row_keeps_a_read_only_copy_of_what_it_observed() -> None:
    observed = {"age_days": 49}
    threshold = {"min_age_days": 28}
    row = gate_models.GateRow("C1", "age", True, observed, threshold)
    observed["age_days"] = 0
    threshold["min_age_days"] = 99
    assert dict(row.observed) == {"age_days": 49}
    assert dict(row.threshold) == {"min_age_days": 28}
    assert isinstance(row.observed, MappingProxyType)
    with pytest.raises(TypeError):
        _as_mutable(row.observed)["age_days"] = 1
    with pytest.raises(dataclasses.FrozenInstanceError):
        _assign(row, "passed", False)


def test_a_quality_score_keeps_read_only_copies_of_its_tables() -> None:
    components = {"lint": 0.9, "eval": None}
    weights = {"lint": 0.1, "eval": 0.25}
    score = gate_models.QualityScore(0.8, False, components, weights)
    components["lint"] = 0.0
    assert dict(score.components) == {"lint": 0.9, "eval": None}
    assert dict(score.weights) == {"lint": 0.1, "eval": 0.25}
    with pytest.raises(TypeError):
        _as_mutable(score.weights)["lint"] = 1.0


def test_a_gate_result_holds_its_rows_in_order_and_two_equal_results_are_equal() -> None:
    row = gate_models.GateRow("C1", "age", True, {"age_days": 49}, {"min_age_days": 28})
    other = gate_models.GateRow(
        "C2", "soak", True, {"stable_days": 19}, {"min_hash_stable_days": 14}
    )
    result = gate_models.GateResult("graduation", Tier.CORE, (row, other), True, "pass", None)
    same = gate_models.GateResult("graduation", Tier.CORE, (row, other), True, "pass", None)
    assert [item.id for item in result.rows] == ["C1", "C2"]
    assert result == same
    assert result != dataclasses.replace(result, outcome="fail")
    assert result.quality is None


def test_the_always_on_budget_is_four_counts() -> None:
    budget = gate_models.AlwaysOnBudget(1, 80, 2, 170)
    assert dataclasses.astuple(budget) == (1, 80, 2, 170)
    assert hash(budget) == hash(gate_models.AlwaysOnBudget(1, 80, 2, 170))
