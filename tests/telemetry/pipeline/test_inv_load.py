"""S05 pipeline M2, unit U02: constants, `norm_ts`, `DeriveConfig` and the `Invocation` row type.

Every expected value is typed by hand from the spec, never computed by the code under test. No guard
module is imported and nothing is mocked. The session loader and the row types it fills are read in
`test_inv_load_session.py`, the lane helpers in `test_inv_load_lanes.py`; the last test here pins
the names the whole unit exports.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from typing import Any

import pytest

from tests.telemetry.pipeline.inv_load_helpers import T0, T500, _overwrite
from yakiire.telemetry import invocations
from yakiire.telemetry.invocations import (
    JOIN_TOL_MS,
    KINDS,
    QUALITIES,
    SEAL_DAYS,
    SKILLS_PER_USER_DAY,
    DeriveConfig,
    Invocation,
    norm_ts,
)

NOW = "2026-11-26T10:10:00.000Z"


# -- constants -----------------------------------------------------------------------------------


def test_constants_have_the_spec_values() -> None:
    assert SEAL_DAYS == 14
    assert JOIN_TOL_MS == 5000
    assert SKILLS_PER_USER_DAY == 512
    assert KINDS == ("agent", "user", "nested", "inferred")
    assert QUALITIES == ("full", "degraded", "hook_only", "otel_only")


# -- norm_ts -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-11-26T10:00:03Z", "2026-11-26T10:00:03.000Z"),
        ("2026-11-26T10:00:03.600Z", "2026-11-26T10:00:03.600Z"),
        ("2026-11-26T10:00:03.5Z", "2026-11-26T10:00:03.500Z"),
        ("2026-11-26T10:00:03.123456Z", "2026-11-26T10:00:03.123Z"),
        ("2026-11-26T10:00:00.000Z", "2026-11-26T10:00:00.000Z"),
    ],
)
def test_norm_ts_gives_the_millisecond_form(text: str, expected: str) -> None:
    assert norm_ts(text) == expected


def test_norm_ts_fixes_the_string_order_that_z_breaks() -> None:
    # As raw text `...:03Z` sorts after `...:03.600Z` ('Z' is greater than '.'): the bug
    # that norm_ts avoids.
    assert "2026-11-26T10:00:03Z" > "2026-11-26T10:00:03.600Z"
    assert norm_ts("2026-11-26T10:00:03Z") < norm_ts("2026-11-26T10:00:03.600Z")


@pytest.mark.parametrize(
    "text",
    ["", "yesterday", "2026-11-26", "2026-11-26T10:00:00+00:00", "2026-02-31T00:00:00Z"],
)
def test_norm_ts_refuses_a_text_that_is_not_a_utc_timestamp(text: str) -> None:
    with pytest.raises(ValueError):
        norm_ts(text)


# -- DeriveConfig --------------------------------------------------------------------------------


def test_derive_config_defaults() -> None:
    cfg = DeriveConfig(now=NOW)
    assert cfg.seal_days == 14
    assert cfg.window_scope == "prompt"


@pytest.mark.parametrize(
    ("seal_days", "expected"),
    [
        (14, "2026-11-12T10:10:00.000Z"),
        (1, "2026-11-25T10:10:00.000Z"),
        (30, "2026-10-27T10:10:00.000Z"),
    ],
)
def test_horizon_is_seal_days_before_now(seal_days: int, expected: str) -> None:
    assert DeriveConfig(now=NOW, seal_days=seal_days).horizon == expected


def test_horizon_of_a_now_without_milliseconds_is_in_the_millisecond_form() -> None:
    assert DeriveConfig(now="2026-11-26T10:10:00Z").horizon == "2026-11-12T10:10:00.000Z"


def test_a_session_23_days_old_is_sealed_at_14_days_and_open_at_30() -> None:
    started = norm_ts("2026-11-03T10:10:00Z")  # 23 days before NOW
    assert started < DeriveConfig(now=NOW).horizon
    assert started >= DeriveConfig(now=NOW, seal_days=30).horizon


def test_a_session_exactly_at_the_horizon_is_not_before_it() -> None:
    cfg = DeriveConfig(now=NOW)
    assert not (norm_ts("2026-11-12T10:10:00Z") < cfg.horizon)
    assert norm_ts("2026-11-12T10:09:59.999Z") < cfg.horizon


@pytest.mark.parametrize("now", ["", "now", "2026-11-26", "2026-11-26T10:10:00+01:00"])
def test_derive_config_refuses_an_unparseable_now(now: str) -> None:
    with pytest.raises(ValueError, match="UTC"):
        DeriveConfig(now=now)


@pytest.mark.parametrize("seal_days", [0, -3, True])
def test_derive_config_refuses_a_seal_age_below_one(seal_days: int) -> None:
    with pytest.raises(ValueError, match="seal_days"):
        DeriveConfig(now=NOW, seal_days=seal_days)


def test_derive_config_refuses_a_seal_age_that_reaches_before_1970() -> None:
    with pytest.raises(ValueError, match="1970"):
        DeriveConfig(now="1970-01-05T00:00:00.000Z", seal_days=14)


@pytest.mark.parametrize("scope", ["weekly", "", "Prompt"])
def test_derive_config_refuses_an_unknown_window_scope(scope: Any) -> None:
    with pytest.raises(ValueError, match="window_scope"):
        DeriveConfig(now=NOW, window_scope=scope)


def test_derive_config_accepts_both_window_scopes() -> None:
    assert DeriveConfig(now=NOW, window_scope="sticky").window_scope == "sticky"
    assert DeriveConfig(now=NOW, window_scope="prompt").window_scope == "prompt"


def test_derive_config_is_frozen_and_has_no_instance_dict() -> None:
    cfg = DeriveConfig(now=NOW)
    with pytest.raises(dataclasses.FrozenInstanceError):
        _overwrite(cfg, "seal_days")
    assert not hasattr(cfg, "__dict__")


# -- the Invocation row type and the unit's exports ------------------------------------------------


def _invocation(**overrides: Any) -> Invocation:
    base: dict[str, Any] = {
        "inv_key": "i1",
        "session_id": "S1",
        "prompt_id": "P1",
        "lane": "main",
        "user_key": "u_1",
        "team_key": None,
        "agent": "claude-code",
        "skill_key": "plug:review",
        "plugin_name": "plug",
        "skill_source": None,
        "name_redacted": False,
        "kind": "agent",
        "tool_use_id": "tu-1",
        "skill_version": None,
        "skill_sha256": None,
        "t0": T0,
        "t1": T500,
        "day": "2026-11-26",
        "batch_size": 1,
        "batch_rank": 0,
        "decision_request_key": None,
        "cost_decision_micros": None,
        "cost_window_micros": None,
        "cost_inv_micros": None,
        "cost_tag_micros": None,
        "ctx_abs_tokens": None,
        "ctx_added_tokens": None,
        "window_requests": None,
        "owner_model": None,
        "latency_ms": None,
        "load_ms": None,
        "load_failed": False,
        "tool_calls": None,
        "error_count": None,
        "tools_json": None,
        "is_eval": False,
        "quality": "full",
    }
    base.update(overrides)
    return Invocation(**base)


@pytest.mark.parametrize("kind", KINDS)
def test_invocation_accepts_every_kind(kind: str) -> None:
    assert _invocation(kind=kind).kind == kind


@pytest.mark.parametrize("quality", QUALITIES)
def test_invocation_accepts_every_quality(quality: str) -> None:
    assert _invocation(quality=quality).quality == quality


def test_invocation_refuses_an_unknown_kind_or_quality() -> None:
    with pytest.raises(ValueError, match="kind"):
        _invocation(kind="guess")
    with pytest.raises(ValueError, match="quality"):
        _invocation(quality="great")


def test_invocation_is_frozen_and_compares_by_value() -> None:
    first = _invocation()
    assert first == _invocation()
    assert first != _invocation(inv_key="i2")
    with pytest.raises(dataclasses.FrozenInstanceError):
        _overwrite(first, "inv_key")


def test_module_exports_what_the_unit_promises() -> None:
    names: Sequence[str] = (
        "SEAL_DAYS",
        "JOIN_TOL_MS",
        "SKILLS_PER_USER_DAY",
        "KINDS",
        "QUALITIES",
        "norm_ts",
        "DeriveConfig",
        "EventRow",
        "RequestRow",
        "SessionRows",
        "Invocation",
        "load_session",
        "lane_of",
        "lane_chains",
    )
    assert all(hasattr(invocations, name) for name in names)
