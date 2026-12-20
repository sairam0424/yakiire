"""S05 pipeline M1, unit U2: typed errors, frozen record shapes and the two small helpers.

These are the shapes every later module of the pipeline passes around, so what is pinned here is
the part of the contract that can silently rot: the error classes and exit codes, the fields that
must stay out of a repr (raw user ids), immutability, the `records_total` invariant, and the two
helpers that must hand back NEW objects. Each expected value below is copied from the frozen
contract text, not from the code. No guard module is imported (this module is outside the four
judge-guard families), and the module under test is never mocked.
"""

from __future__ import annotations

import ast
import dataclasses
import sys
from pathlib import Path
from typing import Any

import pytest

from yakiire.core.errors import ConfigError, YakiireError
from yakiire.telemetry import pipeline_types as pt

RAW_ONE = "ur-1"
RAW_THREE = "u-9"
LONG_RAW = "ur-canary-0123456789abcdef0123456789abcdef"
SCHEMA = Path(pt.__file__).resolve().parents[1] / "core" / "store_schema.sql"


def make_record(**changes: Any) -> pt.LogRecord:
    base = pt.LogRecord(
        source="otel",
        event_name="tool_result",
        ts="2026-12-20T10:00:00.000Z",
        seq=1,
        session_id="s-1",
        prompt_id="p-1",
        agent="claude-code",
        agent_version="2.1.0",
        agent_id=None,
        parent_agent_id=None,
        tool_use_id="tu-1",
        request_id=None,
        skill_key=None,
        team_key=None,
        is_eval=False,
        attrs={"duration_ms": 12},
        user_candidates=((1, RAW_ONE), (3, RAW_THREE)),
    )
    return dataclasses.replace(base, **changes)


def make_result(**changes: Any) -> pt.DecodeResult:
    base = pt.DecodeResult(
        records=(make_record(),),
        rejected={"bad_timestamp": 2},
        ignored=1,
        attrs_dropped=3,
        unknown_events={"made_up_event": 1},
        bytes_in=100,
    )
    return dataclasses.replace(base, **changes)


def make_install_event(**changes: Any) -> pt.InstallEvent:
    base = pt.InstallEvent(
        event_key="ev-1",
        ts="2026-12-20T10:00:00.000Z",
        user_ref=LONG_RAW,
        team_key=None,
        agent="claude-code",
        skill_key="demo-skill",
        action="install",
        version="1.0.0",
        sha256=None,
    )
    return dataclasses.replace(base, **changes)


def make_summary() -> pt.IngestSummary:
    return pt.IngestSummary(
        batch_id="b-1",
        records_total=5,
        accepted=3,
        duplicate=1,
        rejected=1,
        attrs_dropped=2,
        sessions=("s-1", "s-2"),
    )


def make_skill_version() -> pt.SkillVersion:
    return pt.SkillVersion(
        skill_key="demo-skill", version="1.0.0", sha256=None, released_at="2026-12-01"
    )


MODELS = [
    pytest.param(make_record(), id="LogRecord"),
    pytest.param(make_result(), id="DecodeResult"),
    pytest.param(make_summary(), id="IngestSummary"),
    pytest.param(make_install_event(), id="InstallEvent"),
    pytest.param(make_skill_version(), id="SkillVersion"),
    pytest.param(pt.Decoded(ignored_name="x"), id="Decoded"),
]


# --- errors -----------------------------------------------------------------------------------

ERRORS = [
    pytest.param(pt.TelemetryError, ("boom",), id="TelemetryError"),
    pytest.param(pt.OtlpDecodeError, (400, "boom"), id="OtlpDecodeError"),
    pytest.param(pt.PayloadRejected, ("boom",), id="PayloadRejected"),
    pytest.param(pt.PrivacyViolation, ("boom",), id="PrivacyViolation"),
    pytest.param(pt.StoreBusy, ("boom",), id="StoreBusy"),
]


@pytest.mark.parametrize(("cls", "args"), ERRORS)
def test_every_error_derives_from_yakiire_error_and_keeps_exit_codes(
    cls: type[pt.TelemetryError], args: tuple[Any, ...]
) -> None:
    error = cls(*args)
    assert isinstance(error, YakiireError)
    assert issubclass(cls, pt.TelemetryError)
    assert error.exit_code == 1
    assert YakiireError in pt.TelemetryError.__mro__


def test_config_error_is_the_core_one_and_is_not_redefined() -> None:
    assert getattr(pt, "ConfigError", ConfigError) is ConfigError
    assert ConfigError.exit_code == 2
    assert not issubclass(ConfigError, pt.TelemetryError)


@pytest.mark.parametrize("status", [400, 413, 415])
def test_otlp_decode_error_carries_status_and_plain_message(status: int) -> None:
    message = "the body is not a valid OTLP/JSON logs request"
    error = pt.OtlpDecodeError(status, message)
    assert error.status == status
    assert str(error) == message
    assert error.args == (message,)
    assert error.exit_code == 1
    with pytest.raises(pt.OtlpDecodeError) as caught:
        raise error
    assert caught.value is error
    assert str(status) not in str(error)


def test_store_busy_retry_after_is_2() -> None:
    assert pt.StoreBusy.retry_after == 2
    busy = pt.StoreBusy("database is locked")
    assert busy.retry_after == 2
    assert "retry_after" not in vars(busy)


# --- constants --------------------------------------------------------------------------------


def test_constants_match_the_contract_and_the_store_schema() -> None:
    assert pt.CHANNELS == ("otlp-logs", "otlp-metrics", "spool", "adapter", "replay")
    assert pt.HOOK_SCOPE == "yakiire.hook"
    assert pt.MAX_UNKNOWN_NAMES == 64
    quoted = ",".join(f"'{channel}'" for channel in pt.CHANNELS)
    assert f"channel IN ({quoted})" in SCHEMA.read_text(encoding="utf-8")


def test_module_imports_only_the_standard_library_and_core_errors() -> None:
    tree = ast.parse(Path(pt.__file__).read_text(encoding="utf-8"))
    foreign: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            foreign += [
                a.name for a in node.names if a.name.split(".")[0] not in sys.stdlib_module_names
            ]
        elif isinstance(node, ast.ImportFrom):
            top = (node.module or "").split(".")[0]
            if node.level or (
                top not in sys.stdlib_module_names and node.module != "yakiire.core.errors"
            ):
                foreign.append(node.module or ".")
    assert foreign == []


# --- models -----------------------------------------------------------------------------------


def test_log_record_repr_hides_user_candidates() -> None:
    record = make_record(user_candidates=((1, RAW_ONE), (2, LONG_RAW)))
    text = repr(record)
    assert RAW_ONE not in text
    assert LONG_RAW not in text
    assert "user_candidates" not in text
    assert record.user_candidates == ((1, RAW_ONE), (2, LONG_RAW))


def test_a_container_holding_records_does_not_leak_candidates_in_its_repr() -> None:
    result = make_result(records=(make_record(user_candidates=((1, LONG_RAW),)),))
    assert LONG_RAW not in repr(result)
    assert LONG_RAW not in str(result)


def test_install_event_repr_hides_the_raw_user_ref() -> None:
    event = make_install_event(user_ref=LONG_RAW)
    assert LONG_RAW not in repr(event)
    assert "user_ref" not in repr(event)
    assert event.user_ref == LONG_RAW
    assert "demo-skill" in repr(event)


@pytest.mark.parametrize("model", MODELS)
def test_models_are_frozen_and_slotted(model: Any) -> None:
    first_field = dataclasses.fields(model)[0].name
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(model, first_field, "changed")
    assert not hasattr(model, "__dict__")


@pytest.mark.parametrize(
    ("records", "rejected", "ignored"),
    [
        (0, {}, 0),
        (2, {}, 0),
        (0, {"bad_timestamp": 3}, 0),
        (0, {}, 5),
        (2, {"bad_timestamp": 1, "bad_scope": 4}, 3),
    ],
)
def test_decode_result_records_total_counts_rejected_and_ignored(
    records: int, rejected: dict[str, int], ignored: int
) -> None:
    result = make_result(
        records=tuple(make_record(seq=i) for i in range(records)),
        rejected=rejected,
        ignored=ignored,
        attrs_dropped=9,
        unknown_events={"a": 7, "b": 8},
    )
    assert result.records_total == records + sum(rejected.values()) + ignored


def test_decode_result_content_type_defaults_to_none() -> None:
    assert make_result().content_type is None
    assert make_result(content_type="application/json").content_type == "application/json"


def test_ingest_summary_and_skill_version_keep_their_fields() -> None:
    summary = make_summary()
    assert (summary.batch_id, summary.accepted, summary.duplicate, summary.rejected) == (
        "b-1",
        3,
        1,
        1,
    )
    assert summary.sessions == ("s-1", "s-2")
    version = make_skill_version()
    assert (version.skill_key, version.version, version.sha256) == ("demo-skill", "1.0.0", None)
    assert version.released_at == "2026-12-01"


# --- Decoded ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        pytest.param({"record": make_record()}, id="record"),
        pytest.param({"rejected_reason": "bad_timestamp"}, id="rejected"),
        pytest.param({"ignored_name": "made_up_event"}, id="ignored"),
    ],
)
def test_decoded_accepts_exactly_one_outcome(kwargs: dict[str, Any]) -> None:
    decoded = pt.Decoded(dropped=2, **kwargs)
    assert decoded.dropped == 2
    set_fields = [k for k in ("record", "rejected_reason", "ignored_name") if getattr(decoded, k)]
    assert set_fields == list(kwargs)


@pytest.mark.parametrize(
    "kwargs",
    [
        pytest.param({}, id="none"),
        pytest.param({"dropped": 4}, id="only-a-drop-count"),
        pytest.param({"record": make_record(), "rejected_reason": "r-leak-77"}, id="record+reject"),
        pytest.param({"record": make_record(), "ignored_name": "i-leak-77"}, id="record+ignored"),
        pytest.param({"rejected_reason": "r-leak-77", "ignored_name": "i-leak-77"}, id="both"),
        pytest.param(
            {"record": make_record(), "rejected_reason": "r-leak-77", "ignored_name": "i-leak-77"},
            id="all-three",
        ),
    ],
)
def test_decoded_refuses_zero_or_several_outcomes_without_echoing_values(
    kwargs: dict[str, Any],
) -> None:
    with pytest.raises(ValueError, match="exactly one") as caught:
        pt.Decoded(**kwargs)
    text = str(caught.value)
    assert "leak-77" not in text
    assert RAW_ONE not in text


# --- helpers ----------------------------------------------------------------------------------


def test_with_extra_rejected_merges_counts_and_leaves_the_input_alone() -> None:
    original = make_result(rejected={"bad_timestamp": 2, "bad_scope": 1})
    before = dict(original.rejected)
    merged = pt.with_extra_rejected(original, {"bad_timestamp": 3, "oversize": 4})
    assert dict(original.rejected) == before
    assert merged is not original
    assert merged.rejected is not original.rejected
    assert dict(merged.rejected) == {"bad_timestamp": 5, "bad_scope": 1, "oversize": 4}
    assert merged.records_total == original.records_total + 7
    for name in ("records", "ignored", "attrs_dropped", "unknown_events", "bytes_in"):
        assert getattr(merged, name) == getattr(original, name)
    assert merged.content_type == original.content_type


def test_with_extra_rejected_does_not_store_zero_counts() -> None:
    original = make_result(rejected={})
    merged = pt.with_extra_rejected(original, {"bad_timestamp": 0, "oversize": 2})
    assert dict(merged.rejected) == {"oversize": 2}
    untouched = pt.with_extra_rejected(original, {"bad_timestamp": 0})
    assert dict(untouched.rejected) == {}
    assert untouched is not original


def test_with_extra_rejected_refuses_a_negative_count() -> None:
    original = make_result()
    with pytest.raises(ValueError, match="negative"):
        pt.with_extra_rejected(original, {"bad_timestamp": -1})
    assert dict(original.rejected) == {"bad_timestamp": 2}


def test_cap_unknown_keeps_the_first_64_names_in_first_seen_order() -> None:
    counts = {f"event_{i:03d}": i + 1 for i in range(100)}
    capped = pt.cap_unknown(counts)
    assert len(capped) == pt.MAX_UNKNOWN_NAMES == 64
    assert list(capped) == list(counts)[:64]
    assert capped == {name: counts[name] for name in list(counts)[:64]}
    assert len(counts) == 100


def test_cap_unknown_returns_a_new_dict_even_under_the_limit() -> None:
    counts = {"a": 1, "b": 2}
    capped = pt.cap_unknown(counts)
    assert capped == counts
    assert capped is not counts
    capped["c"] = 3
    assert "c" not in counts


@pytest.mark.parametrize(("limit", "expected"), [(0, []), (1, ["n0"]), (3, ["n0", "n1", "n2"])])
def test_cap_unknown_honours_an_explicit_limit(limit: int, expected: list[str]) -> None:
    counts = {f"n{i}": i for i in range(5)}
    assert list(pt.cap_unknown(counts, limit=limit)) == expected


def test_cap_unknown_refuses_a_negative_limit() -> None:
    with pytest.raises(ValueError, match="negative"):
        pt.cap_unknown({"a": 1}, limit=-1)
