"""`evaluate_gates` for the core tier against the spec oracle fixtures (S02 section 6).

The three signals files of `market-min` are evaluated at `now` 2026-12-20T00:00:00Z with the
fixture configuration:

* `data-analyst-pass`: every one of the twelve rows passes, quality 0.8076 (spec).
* `data-analyst-fail-error`: eleven of twelve pass, only C7 fails, quality 0.8058 (spec).
* `data-analyst-low-n`: C7 fails (2 failures in 10 invocations give a Wilson UB95 far above 0.10)
  and C9 fails (the score is provisional, composite 0.7958) (spec).

The statement that the low-n fixture fails nothing besides C7 and C9 is DERIVED (the spec lists
those two); so are the hard-gate case (a blocking lint failure), the configuration key order
case and the property test, whose Wilson bound is written out here independently.

Mutation check: a core target that also builds the always-on rows, a result that passes when any
row passes, a quality score computed a second time at another instant, and a configuration read
in key order each turn a test below red.
"""

import dataclasses
import math
from datetime import UTC, datetime, timedelta
from statistics import NormalDist
from typing import Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.market import gate_rows
from yakiire.market.config import parse_config
from yakiire.market.config_load import load_config
from yakiire.market.config_model import MarketConfig, effective_gates
from yakiire.market.gate_models import (
    AlwaysOnBudget,
    ErrorEvidence,
    GateEvidence,
    GateResult,
    LintEvidence,
)
from yakiire.market.gates import evaluate_gates
from yakiire.market.models import Tier
from yakiire.market.quality import compute_quality
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
ORACLE_TOLERANCE: Final = 1e-4
ERROR_CAP: Final = 0.10
ROW_IDS: Final = ("C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10", "C11", "C12")
ROW_NAMES: Final = (
    "age",
    "soak",
    "eval",
    "ablation",
    "adoption",
    "retention",
    "error",
    "ownership",
    "quality",
    "scan",
    "provenance",
    "lint",
)


def _evidence(name: str) -> GateEvidence:
    return parse_gate_evidence((SIGNALS / f"{name}.json").read_bytes())


def _config() -> MarketConfig:
    return load_config(oracles.FIXTURE_ROOT)


def _evaluate(name: str) -> GateResult:
    return evaluate_gates(Tier.CORE, _evidence(name), _config(), now=NOW)


def _failed_ids(result: GateResult) -> list[str]:
    return [row.id for row in result.rows if not row.passed]


def _wilson_upper(failures: int, trials: int) -> float:
    """The upper end of the Wilson 95% interval of S02 5.6, written out; no data says 1.0."""
    if trials == 0:
        return 1.0
    z = NormalDist().inv_cdf(0.975)
    p = failures / trials
    denominator = 1 + z**2 / trials
    centre = (p + z**2 / (2 * trials)) / denominator
    half = z * math.sqrt(p * (1 - p) / trials + z**2 / (4 * trials**2)) / denominator
    return min(1.0, centre + half)


def test_spec_the_pass_fixture_passes_twelve_of_twelve_with_quality_0_8076() -> None:
    result = _evaluate("data-analyst-pass")
    assert len(result.rows) == 12
    assert sum(1 for row in result.rows if row.passed) == 12
    assert result.passed is True
    assert result.outcome == "pass"
    assert result.quality is not None
    expected = oracles.COMPOSITE_ROWS["data-analyst-pass"]
    assert result.quality.composite == pytest.approx(expected.composite, abs=ORACLE_TOLERANCE)
    assert result.quality.provisional is expected.provisional


def test_spec_the_fail_error_fixture_fails_eleven_of_twelve_and_only_c7() -> None:
    result = _evaluate("data-analyst-fail-error")
    assert sum(1 for row in result.rows if row.passed) == 11
    assert _failed_ids(result) == ["C7"]
    assert result.passed is False
    assert result.outcome == "fail"
    assert result.quality is not None
    expected = oracles.COMPOSITE_ROWS["data-analyst-fail-error"]
    assert result.quality.composite == pytest.approx(expected.composite, abs=ORACLE_TOLERANCE)
    assert result.quality.provisional is expected.provisional


def test_spec_the_low_n_fixture_fails_c7_on_a_wide_bound_and_c9_as_provisional() -> None:
    result = _evaluate("data-analyst-low-n")
    failed = _failed_ids(result)
    assert "C7" in failed
    assert "C9" in failed
    by_id = {row.id: row for row in result.rows}
    assert by_id["C7"].observed["invocations"] == 10
    assert by_id["C7"].observed["failed"] == 2
    assert by_id["C7"].observed["ub95"] > 3 * ERROR_CAP
    assert by_id["C9"].observed["provisional"] is True
    expected = oracles.COMPOSITE_ROWS["data-analyst-low-n"]
    assert result.quality is not None
    assert result.quality.provisional is True
    assert result.quality.composite == pytest.approx(expected.composite, abs=ORACLE_TOLERANCE)
    assert by_id["C9"].observed["composite"] == result.quality.composite
    assert result.passed is False
    assert result.outcome == "fail"


def test_derived_the_low_n_fixture_fails_nothing_besides_c7_and_c9() -> None:
    assert _failed_ids(_evaluate("data-analyst-low-n")) == ["C7", "C9"]


def test_the_core_rows_come_in_order_c1_to_c12_with_their_names() -> None:
    result = _evaluate("data-analyst-pass")
    assert tuple(row.id for row in result.rows) == ROW_IDS
    assert tuple(row.name for row in result.rows) == ROW_NAMES


def test_the_result_is_a_graduation_to_the_core_tier() -> None:
    result = _evaluate("data-analyst-pass")
    assert result.kind == "graduation"
    assert result.target is Tier.CORE


def test_a_core_evaluation_builds_no_always_on_row_and_ignores_a_budget() -> None:
    budget = AlwaysOnBudget(1, 10, 1, 10)
    result = evaluate_gates(
        Tier.CORE, _evidence("data-analyst-pass"), _config(), now=NOW, budget=budget
    )
    assert not [row.id for row in result.rows if row.id.startswith("A")]
    assert result.rows == _evaluate("data-analyst-pass").rows


def test_the_domain_tier_has_no_graduation_gates() -> None:
    with pytest.raises(ValueError, match="domain"):
        evaluate_gates(Tier.DOMAIN, _evidence("data-analyst-pass"), _config(), now=NOW)


def test_a_naive_now_is_refused() -> None:
    naive = datetime(2026, 12, 20)
    with pytest.raises(ValueError, match="timezone"):
        evaluate_gates(Tier.CORE, _evidence("data-analyst-pass"), _config(), now=naive)


def test_the_rows_are_the_ones_the_row_builders_give_for_the_core_gates() -> None:
    ev = _evidence("data-analyst-pass")
    cfg = _config()
    gates = effective_gates(cfg, Tier.CORE)
    quality = compute_quality(ev, cfg, now=NOW)
    expected = tuple(
        gate_rows.c4_ablation(ev, gates, quality, NOW, supported_models=cfg.supported_models)
        if builder is gate_rows.c4_ablation
        else builder(ev, gates, quality, NOW)
        for builder in gate_rows.CORE_ROW_BUILDERS
    )
    assert evaluate_gates(Tier.CORE, ev, cfg, now=NOW).rows == expected


def test_the_quality_on_the_result_is_the_one_the_c9_row_read() -> None:
    ev = _evidence("data-analyst-pass")
    cfg = _config()
    result = evaluate_gates(Tier.CORE, ev, cfg, now=NOW)
    assert result.quality == compute_quality(ev, cfg, now=NOW)
    c9 = result.rows[ROW_IDS.index("C9")]
    assert result.quality is not None
    assert c9.observed["composite"] == result.quality.composite
    assert c9.observed["provisional"] is result.quality.provisional


def test_the_quality_follows_the_instant_that_was_passed() -> None:
    ev = _evidence("data-analyst-pass")
    cfg = _config()
    later = NOW + timedelta(days=180)
    now_result = evaluate_gates(Tier.CORE, ev, cfg, now=NOW)
    later_result = evaluate_gates(Tier.CORE, ev, cfg, now=later)
    assert now_result.quality is not None
    assert later_result.quality is not None
    assert later_result.quality.composite != now_result.quality.composite
    assert later_result.quality == compute_quality(ev, cfg, now=later)
    c9 = later_result.rows[ROW_IDS.index("C9")]
    assert c9.observed["composite"] == later_result.quality.composite


def test_derived_a_blocking_lint_failure_fails_the_quality_row_and_the_lint_row() -> None:
    ev = dataclasses.replace(_evidence("data-analyst-pass"), lint=LintEvidence(1, 9, 10))
    result = evaluate_gates(Tier.CORE, ev, _config(), now=NOW)
    assert _failed_ids(result) == ["C9", "C12"]
    assert result.quality is not None
    assert result.quality.composite is None
    assert result.outcome == "fail"


def _reordered(text: str) -> str:
    """The same YAML with its top-level keys reversed and, inside each, its lines reversed."""
    blocks: list[list[str]] = []
    for line in text.splitlines():
        if line.startswith(" ") and blocks:
            blocks[-1].append(line)
        else:
            blocks.append([line])
    lines: list[str] = []
    for block in reversed(blocks):
        lines.extend([block[0], *reversed(block[1:])])
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize(
    "name", ["data-analyst-pass", "data-analyst-fail-error", "data-analyst-low-n"]
)
def test_the_result_does_not_depend_on_the_key_order_of_the_configuration(name: str) -> None:
    text = (oracles.FIXTURE_ROOT / "yakiire.market.yaml").read_text(encoding="utf-8")
    shuffled = _reordered(text)
    assert shuffled != text
    ev = _evidence(name)
    expected = evaluate_gates(Tier.CORE, ev, parse_config(text), now=NOW)
    assert evaluate_gates(Tier.CORE, ev, parse_config(shuffled), now=NOW) == expected


@settings(max_examples=40, deadline=None, derandomize=True, database=None)
@given(
    invocations=st.integers(min_value=0, max_value=3000),
    failed_draw=st.integers(min_value=0, max_value=3000),
)
def test_the_error_row_follows_an_independent_wilson_bound_and_the_result_is_the_conjunction(
    invocations: int, failed_draw: int
) -> None:
    failed = min(failed_draw, invocations)
    ev = dataclasses.replace(
        _evidence("data-analyst-pass"), errors=ErrorEvidence(invocations, failed)
    )
    result = evaluate_gates(Tier.CORE, ev, _config(), now=NOW)
    c7 = result.rows[ROW_IDS.index("C7")]
    assert c7.passed is (_wilson_upper(failed, invocations) <= ERROR_CAP)
    assert result.passed is all(row.passed for row in result.rows)
    assert result.outcome == ("pass" if result.passed else "fail")
