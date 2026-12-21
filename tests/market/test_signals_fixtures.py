"""The three signals files of market-min parse through the strict reader of `signals.py`.

`test_fixture_signals` pins the bytes of the files key by key; this module checks what the
reader makes of them: the typed values of the spec gate vectors, the one leaf in which each
variant differs, and that writing a record back gives the bytes' own JSON.

Mutation check: a reader that drops a key, reads `errors.failed` from the wrong place, or
rounds a stamp turns the value tests red; a reader that accepts a bool for a count does not
affect these files but is caught by `test_signals_parse`.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.market import signals
from yakiire.market.gate_models import GateEvidence
from yakiire.market.models import AblationVerdict, Tier

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
PASS: Final = "data-analyst-pass"
FAIL_ERROR: Final = "data-analyst-fail-error"
LOW_N: Final = "data-analyst-low-n"
NAMES: Final = (PASS, FAIL_ERROR, LOW_N)
MODEL: Final = "us.anthropic.claude-sonnet-5-5"


def _path(name: str) -> Path:
    return SIGNALS / f"{name}.json"


def _read(name: str) -> GateEvidence:
    return signals.parse_gate_evidence(_path(name).read_text(encoding="utf-8"))


def _raw(name: str) -> dict[str, Any]:
    loaded = json.loads(_path(name).read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


@pytest.mark.parametrize("name", NAMES)
def test_every_signals_file_parses_and_names_the_data_analyst_tree(name: str) -> None:
    ev = _read(name)
    assert ev.plugin == "data-analyst"
    assert ev.version == "0.3.0"
    assert ev.content_hash == oracles.PLUGIN_HASHES_PREFIXED["data-analyst"]
    assert ev.current_tier is Tier.DOMAIN
    assert [entry.skill for entry in ev.ablation] == ["run-query"]
    assert dict(ev.ablation[0].verdicts) == {MODEL: AblationVerdict.HELPS}
    assert ev.supported_models == (MODEL,)
    assert ev.maintainers == ("@acme/data-team", "@alice")


@pytest.mark.parametrize("name", NAMES)
def test_the_bytes_and_the_text_of_a_file_parse_to_the_same_record(name: str) -> None:
    from_bytes = signals.parse_gate_evidence(_path(name).read_bytes())
    assert from_bytes == _read(name)
    assert from_bytes == signals.parse_gate_evidence(_raw(name))


@pytest.mark.parametrize("name", NAMES)
def test_writing_a_record_back_gives_the_json_of_the_file(name: str) -> None:
    written = signals.gate_evidence_to_dict(_read(name))
    assert written == _raw(name)
    assert list(written) == list(_raw(name))


def test_the_pass_file_holds_the_spec_gate_vectors() -> None:
    ev = _read(PASS)
    assert ev.first_released_at == datetime(2026, 11, 1, tzinfo=UTC)
    assert ev.hash_first_seen_at == datetime(2026, 12, 1, tzinfo=UTC)
    assert ev.tier_entered_at == datetime(2026, 11, 1, tzinfo=UTC)
    assert (ev.eval.runs_passed, ev.eval.runs_total) == (20, 20)
    assert ev.eval.last_pass_at == datetime(2026, 12, 17, tzinfo=UTC)
    assert (ev.usage.users_28d, ev.usage.teams_28d) == (12, 4)
    assert (ev.usage.active_users_28d, ev.usage.p95_users_28d_in_tier) == (60, 40)
    assert (ev.retention.retained, ev.retention.activated) == (8, 12)
    assert (ev.errors.failed, ev.errors.invocations) == (2, 80)
    assert (ev.lint.blocking_failures, ev.lint.nonblocking_passed, ev.lint.nonblocking_total) == (
        0,
        9,
        10,
    )
    assert ev.median_tokens_per_use == 2000
    assert (ev.scan.recommendation, ev.scan.complete) == ("SAFE", True)
    assert ev.provenance_level == 0
    assert ev.readme_has_rollback is True
    assert ev.weekly_quality == ()
    assert ev.canary_passed is None


def test_the_fail_error_file_has_three_failures_of_eighty() -> None:
    ev = _read(FAIL_ERROR)
    assert (ev.errors.failed, ev.errors.invocations) == (3, 80)


def test_the_low_n_file_has_ten_invocations_and_still_four_teams() -> None:
    ev = _read(LOW_N)
    assert (ev.errors.failed, ev.errors.invocations) == (2, 10)
    assert ev.usage.teams_28d == 4
    assert ev.eval.last_pass_at == datetime(2026, 12, 17, tzinfo=UTC)


@pytest.mark.parametrize("name", [FAIL_ERROR, LOW_N])
def test_a_variant_differs_from_the_pass_record_only_in_its_errors(name: str) -> None:
    passing = _read(PASS)
    variant = _read(name)
    assert variant != passing
    assert variant.errors != passing.errors
    unchanged = {
        field: getattr(variant, field) == getattr(passing, field)
        for field in signals.TOP_KEYS
        if field != "errors"
    }
    assert all(unchanged.values()), unchanged


@pytest.mark.parametrize("name", NAMES)
def test_a_signals_file_is_far_below_the_size_limit(name: str) -> None:
    assert 0 < len(_path(name).read_bytes()) < signals.MAX_SIGNALS_BYTES // 100
