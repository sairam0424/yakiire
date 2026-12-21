"""`build_graduation_payload` and `evidence_sha256_of`: the evidence object of a move (S02 4.2).

Spec (4.2 and 5.8): one object `{schema, kind, plugin, version, content_hash, from_tier, to_tier,
evaluated_at, config_sha256, signals, gates, passed, evidence_sha256}`, a demotion with `triggers`
in place of `gates`, `signals` holding aggregate counts only (no user ids), and `evidence_sha256`
the sha256 of the canonical JSON of the object without that key. The oracle for the hash is this
file's own `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)` digest, never
the code under test, and the oracle for `signals` is the fixture file read with `json.loads`.

DERIVED: the spec has no worked evidence object, so the key sets, the row shape, the demotion
`passed` (True when a trigger fired) and the sharing and error tests are named `test_derived_*`.

Mutation check: each of these turns the named tests red. A per-user list under `signals` (the
no-user-id and signals-equal-the-file tests), a hash over a payload that still holds a stale
`evidence_sha256` (the stale-key test), a demotion written under `gates` (the demotion tests) and
a payload that shares a list with the frozen row (the sharing test).
"""

import copy
import dataclasses
import hashlib
import json
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.market.config_load import load_config
from yakiire.market.config_model import MarketConfig
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.gate_evidence import build_graduation_payload, evidence_sha256_of
from yakiire.market.gate_models import (
    ErrorEvidence,
    GateEvidence,
    GateResult,
    SkillAblation,
)
from yakiire.market.gates import evaluate_gates
from yakiire.market.models import AblationVerdict, Tier
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
MODEL: Final = "us.anthropic.claude-sonnet-5-5"
EVALUATED_AT: Final = "2026-12-20T00:00:00Z"
CONFIG_DIGEST: Final = "ab12" * 16
HEX_DIGITS: Final = frozenset("0123456789abcdef")
COMMON_KEYS: Final = frozenset(
    {
        "schema",
        "kind",
        "plugin",
        "version",
        "content_hash",
        "from_tier",
        "to_tier",
        "evaluated_at",
        "config_sha256",
        "signals",
        "passed",
    }
)
GRADUATION_KEYS: Final = COMMON_KEYS | {"gates"}
DEMOTION_KEYS: Final = COMMON_KEYS | {"triggers"}
ROW_KEYS: Final = frozenset({"id", "name", "passed", "observed", "threshold"})
USAGE_KEYS: Final = frozenset(
    {"users_28d", "teams_28d", "active_users_28d", "p95_users_28d_in_tier"}
)
# The only keys of the payload that may contain "user": counts and thresholds, never ids.
USER_COUNT_KEYS: Final = frozenset(
    {"users_28d", "active_users_28d", "p95_users_28d_in_tier", "min_users"}
)


def _evidence(name: str) -> GateEvidence:
    return parse_gate_evidence((SIGNALS / f"{name}.json").read_bytes())


def _config() -> MarketConfig:
    return load_config(oracles.FIXTURE_ROOT)


def _core(name: str) -> tuple[GateResult, GateEvidence]:
    ev = _evidence(name)
    return evaluate_gates(Tier.CORE, ev, _config(), now=NOW), ev


def _payload(result: GateResult, ev: GateEvidence) -> dict[str, Any]:
    return build_graduation_payload(
        result, ev, config_sha256=CONFIG_DIGEST, evaluated_at=EVALUATED_AT
    )


def _pass_payload() -> dict[str, Any]:
    return _payload(*_core("data-analyst-pass"))


def _core_plugin(**changes: Any) -> GateEvidence:
    return dataclasses.replace(_evidence("data-analyst-pass"), current_tier=Tier.CORE, **changes)


def _demotion(ev: GateEvidence) -> tuple[GateResult, GateEvidence]:
    return evaluate_demotion(ev, _config(), now=NOW), ev


def _independent_sha256(payload: Mapping[str, Any]) -> str:
    """The digest of the payload without `evidence_sha256`, written out with the stdlib."""
    kept = {key: value for key, value in payload.items() if key != "evidence_sha256"}
    text = json.dumps(kept, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _keys(value: object) -> Iterator[str]:
    """Every mapping key at every depth."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key)
            yield from _keys(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _keys(item)


def _reordered(value: object) -> Any:
    """The same value with every mapping's keys in reverse insertion order."""
    if isinstance(value, Mapping):
        return {key: _reordered(value[key]) for key in reversed(list(value))}
    if isinstance(value, list):
        return [_reordered(item) for item in value]
    return value


def test_derived_a_graduation_payload_has_the_spec_keys_and_no_triggers_or_hash() -> None:
    payload = _pass_payload()
    assert set(payload) == GRADUATION_KEYS
    assert "triggers" not in payload
    assert "evidence_sha256" not in payload


def test_derived_the_header_echoes_the_evidence_the_result_and_the_arguments() -> None:
    payload = _pass_payload()
    fixture = json.loads((SIGNALS / "data-analyst-pass.json").read_bytes())
    assert payload["schema"] == "yakiire.market.graduation/1"
    assert payload["kind"] == "graduation"
    assert payload["plugin"] == "data-analyst"
    assert payload["version"] == "0.3.0"
    assert payload["content_hash"] == fixture["content_hash"]
    assert payload["from_tier"] == "domain"
    assert payload["to_tier"] == "core"
    assert payload["evaluated_at"] == EVALUATED_AT
    assert payload["config_sha256"] == CONFIG_DIGEST
    assert payload["passed"] is True


def test_derived_the_signals_equal_the_fixture_file_read_with_json_loads() -> None:
    fixture = json.loads((SIGNALS / "data-analyst-pass.json").read_bytes())
    assert _pass_payload()["signals"] == fixture


def test_derived_the_gates_are_the_twelve_rows_in_order_in_the_row_shape() -> None:
    result, ev = _core("data-analyst-pass")
    gates = _payload(result, ev)["gates"]
    assert [gate["id"] for gate in gates] == [f"C{number}" for number in range(1, 13)]
    for gate, row in zip(gates, result.rows, strict=True):
        assert set(gate) == ROW_KEYS
        assert gate["name"] == row.name
        assert gate["passed"] is row.passed
        assert gate["observed"] == dict(row.observed)
        assert gate["threshold"] == dict(row.threshold)


def test_derived_the_fail_error_payload_says_which_gate_failed_and_does_not_pass() -> None:
    payload = _payload(*_core("data-analyst-fail-error"))
    failed = [gate["id"] for gate in payload["gates"] if not gate["passed"]]
    assert failed == ["C7"]
    assert payload["passed"] is False


def test_derived_the_payload_is_plain_json_that_round_trips_unchanged() -> None:
    payload = _pass_payload()
    assert json.loads(json.dumps(payload)) == payload


def test_derived_the_payload_shares_no_mapping_or_list_with_the_frozen_rows() -> None:
    result, ev = _core("data-analyst-pass")
    payload = _payload(result, ev)
    c4_row = result.rows[3]
    c4_gate = payload["gates"][3]
    assert c4_gate["threshold"]["allowed"] is not c4_row.threshold["allowed"]
    assert c4_gate["observed"]["unsupported"] is not c4_row.observed["unsupported"]
    payload["gates"][0]["observed"]["age_days"] = -1
    c4_gate["threshold"]["allowed"].append("hurts")
    assert result.rows[0].observed["age_days"] == 49
    assert "hurts" not in c4_row.threshold["allowed"]


def test_derived_the_hash_is_64_lowercase_hex_with_no_prefix() -> None:
    digest = evidence_sha256_of(_pass_payload())
    assert len(digest) == 64
    assert set(digest) <= HEX_DIGITS


def test_derived_the_hash_equals_an_independent_canonical_dump_of_the_payload() -> None:
    for name in ("data-analyst-pass", "data-analyst-fail-error", "data-analyst-low-n"):
        payload = _payload(*_core(name))
        assert evidence_sha256_of(payload) == _independent_sha256(payload)


def test_derived_the_hash_does_not_depend_on_the_order_of_keys_at_any_depth() -> None:
    payload = _pass_payload()
    assert evidence_sha256_of(_reordered(payload)) == evidence_sha256_of(payload)


def test_derived_a_stale_evidence_sha256_key_never_reaches_the_digest() -> None:
    payload = _pass_payload()
    stale = {**payload, "evidence_sha256": "0" * 64}
    assert evidence_sha256_of(stale) == evidence_sha256_of(payload)
    assert evidence_sha256_of(stale) == _independent_sha256(payload)


def test_derived_the_hash_reads_a_read_only_mapping_like_a_dict() -> None:
    payload = _pass_payload()
    assert evidence_sha256_of(MappingProxyType(payload)) == evidence_sha256_of(payload)


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p.update(evaluated_at="2026-12-21T00:00:00Z"),
        lambda p: p.update(config_sha256="cd34" * 16),
        lambda p: p.update(passed=False),
        lambda p: p.update(plugin="other"),
        lambda p: p.update(to_tier="always-on"),
        lambda p: p["gates"][0]["observed"].update(age_days=50),
        lambda p: p["gates"][6]["threshold"].update(max_ub95=0.2),
        lambda p: p["signals"]["errors"].update(failed=3),
    ],
    ids=[
        "evaluated_at",
        "config_sha256",
        "passed",
        "plugin",
        "to_tier",
        "observed",
        "threshold",
        "signals",
    ],
)
def test_derived_changing_any_one_value_changes_the_hash(change: Callable[[Any], object]) -> None:
    payload = _pass_payload()
    changed = copy.deepcopy(payload)
    change(changed)
    assert evidence_sha256_of(changed) != evidence_sha256_of(payload)


def test_derived_the_hash_of_the_pass_and_fail_error_payloads_differ() -> None:
    passing = evidence_sha256_of(_payload(*_core("data-analyst-pass")))
    failing = evidence_sha256_of(_payload(*_core("data-analyst-fail-error")))
    assert passing != failing


def test_derived_a_value_json_cannot_hold_is_refused_not_turned_into_text() -> None:
    with pytest.raises(ValueError, match="Out of range"):
        evidence_sha256_of({"a": float("nan")})
    with pytest.raises(TypeError):
        evidence_sha256_of({"a": object()})


def test_derived_the_payload_carries_no_per_user_record() -> None:
    payload = _pass_payload()
    fixture = json.loads((SIGNALS / "data-analyst-pass.json").read_bytes())
    signals = payload["signals"]
    assert set(signals) == set(fixture)
    assert set(signals["usage"]) == USAGE_KEYS
    assert all(value is None or isinstance(value, int) for value in signals["usage"].values())
    user_keys = {key for key in _keys(payload) if "user" in key.lower()}
    assert user_keys <= USER_COUNT_KEYS
    assert {"users_28d", "active_users_28d"} <= user_keys


def test_derived_a_demotion_payload_has_triggers_and_no_gates() -> None:
    result, ev = _demotion(_core_plugin())
    payload = _payload(result, ev)
    assert set(payload) == DEMOTION_KEYS
    assert "gates" not in payload
    assert payload["kind"] == "demotion"
    assert payload["from_tier"] == "core"
    assert payload["to_tier"] == "domain"
    assert [trigger["id"] for trigger in payload["triggers"]] == ["D1", "D2", "D3"]
    for trigger in payload["triggers"]:
        assert set(trigger) == ROW_KEYS


def test_derived_a_clear_demotion_has_passed_false_and_no_trigger_fired() -> None:
    result, ev = _demotion(_core_plugin())
    payload = _payload(result, ev)
    assert payload["passed"] is False
    assert [trigger["passed"] for trigger in payload["triggers"]] == [False, False, False]


def test_derived_a_demotion_passes_when_a_trigger_fired_and_says_which() -> None:
    ev = _core_plugin(
        ablation=(SkillAblation("run-query", {MODEL: AblationVerdict.HURTS}),),
        errors=ErrorEvidence(50, 25),
    )
    payload = _payload(*_demotion(ev))
    assert payload["passed"] is True
    fired = {trigger["id"] for trigger in payload["triggers"] if trigger["passed"]}
    assert fired == {"D2", "D3"}


def test_derived_a_domain_plugin_demotion_has_an_empty_trigger_list_and_does_not_pass() -> None:
    payload = _payload(*_demotion(_evidence("data-analyst-pass")))
    assert payload["triggers"] == []
    assert payload["passed"] is False
    assert payload["to_tier"] == "domain"


def test_derived_a_demotion_hash_is_independent_of_a_graduation_with_the_same_evidence() -> None:
    demotion = _payload(*_demotion(_core_plugin()))
    graduation = _payload(*_core("data-analyst-pass"))
    assert evidence_sha256_of(demotion) == _independent_sha256(demotion)
    assert evidence_sha256_of(demotion) != evidence_sha256_of(graduation)
