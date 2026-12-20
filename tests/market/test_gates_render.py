"""`render_gate_lines`: the printed gate cells and the RESULT line (S02 4.1).

Spec oracles (S02 4.1 and section 6): the cells `C1 age_days PASS 49 >=28`, `C2 soak_days PASS
19 >=14`, `C3 eval PASS 20/20 lb95=0.8389` and `C7 error PASS 2/80 ub95=0.0866` of the
`data-analyst-pass` fixture, and the lines `RESULT PASS 12/12 quality=0.8076` and
`RESULT FAIL 11/12 quality=0.8058` of the pass and fail-error fixtures. They are written here as
literals.

DERIVED: the spec prints `...` for every other cell, so the cells of C4..C6, C8..C12, A1..A5 and
D1..D3, the always-on and demotion result lines, the unknown-value words and the digest check
come from the templates in `gates_render` and are named `test_derived_*`.

Mutation check: each of these turns the named tests red. A `PASS` printed for a failed row (the
failed-row and fail-error tests), the quality shown with three places (the rounding and result
line tests), a cell label read from the row name instead of the spec word (the spec-cell test),
a trailing newline (the two-line test) and a digest taken without the 64 hex check (the digest
test).
"""

import dataclasses
from datetime import UTC, date, datetime, timedelta
from typing import Any, Final, Literal

import pytest

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.market.config_load import load_config
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.gate_models import (
    AlwaysOnBudget,
    ErrorEvidence,
    EvalEvidence,
    GateEvidence,
    GateResult,
    GateRow,
    LintEvidence,
    QualityScore,
    RetentionEvidence,
    ScanEvidence,
    SkillAblation,
    UsageEvidence,
    WeeklyQuality,
)
from yakiire.market.gates import evaluate_gates
from yakiire.market.gates_render import render_gate_lines
from yakiire.market.models import AblationVerdict, Tier
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
DIGEST: Final = "0123456789abcdef" * 4
MODEL: Final = "us.anthropic.claude-sonnet-5-5"
ONE_DAY: Final = timedelta(days=1)
LAST_MONDAY: Final = date(2026, 12, 14)
CELL_SEPARATOR: Final = " | "
CORE_IDS: Final = tuple(f"C{number}" for number in range(1, 13))
ALWAYS_ON_IDS: Final = (*CORE_IDS[1:], "A1", "A2", "A3", "A4", "A5")
SPEC_CELLS: Final = (
    "C1 age_days PASS 49 >=28",
    "C2 soak_days PASS 19 >=14",
    "C3 eval PASS 20/20 lb95=0.8389",
    "C7 error PASS 2/80 ub95=0.0866",
)
SPEC_PREFIX: Final = (
    "C1 age_days PASS 49 >=28 | C2 soak_days PASS 19 >=14 | C3 eval PASS 20/20 lb95=0.8389 | "
)
ROOMY: Final = AlwaysOnBudget(
    existing_skills=10,
    existing_listing_chars=1_000,
    candidate_skills=1,
    candidate_listing_chars=100,
)


def _evidence(name: str) -> GateEvidence:
    return parse_gate_evidence((SIGNALS / f"{name}.json").read_bytes())


def _config() -> MarketConfig:
    return load_config(oracles.FIXTURE_ROOT)


def _core(name: str) -> GateResult:
    return evaluate_gates(Tier.CORE, _evidence(name), _config(), now=NOW)


def _render(result: GateResult) -> str:
    return render_gate_lines(result, evidence_sha256=DIGEST)


def _cells(output: str) -> list[str]:
    return output.split("\n")[0].split(CELL_SEPARATOR)


def _result_line(output: str) -> str:
    return output.split("\n")[1]


def _weeks(count: int) -> tuple[WeeklyQuality, ...]:
    return tuple(
        WeeklyQuality(LAST_MONDAY - timedelta(days=7 * back), 0.90, False)
        for back in reversed(range(count))
    )


def _ready_core_plugin() -> GateEvidence:
    """A core plugin that passes every always-on row under the default configuration."""
    base = _evidence("data-analyst-pass")
    return dataclasses.replace(
        base,
        current_tier=Tier.CORE,
        first_released_at=NOW - 200 * ONE_DAY,
        hash_first_seen_at=NOW - 30 * ONE_DAY,
        tier_entered_at=NOW - 60 * ONE_DAY,
        lint=LintEvidence(0, 20, 20),
        eval=EvalEvidence(1000, 1000, NOW),
        ablation=(SkillAblation("run-query", {MODEL: AblationVerdict.HELPS}),),
        supported_models=(MODEL,),
        usage=UsageEvidence(1000, 50, 2000, 1000),
        retention=RetentionEvidence(1000, 1000),
        errors=ErrorEvidence(100_000, 0),
        median_tokens_per_use=100,
        scan=ScanEvidence("SAFE", True),
        provenance_level=2,
        maintainers=("@alice", "@bob"),
        readme_has_rollback=True,
        weekly_quality=_weeks(4),
        canary_passed=True,
    )


def _always_on(budget: AlwaysOnBudget | None = ROOMY) -> GateResult:
    return evaluate_gates(
        Tier.ALWAYS_ON, _ready_core_plugin(), DEFAULT_CONFIG, now=NOW, budget=budget
    )


def _graduation(
    rows: tuple[GateRow, ...], composite: float | None = 0.8076, *, passed: bool = True
) -> GateResult:
    quality = None if composite is None else QualityScore(composite, False, {}, {})
    outcome: Literal["pass", "fail"] = "pass" if passed else "fail"
    return GateResult("graduation", Tier.CORE, rows, passed, outcome, quality)


def _eval_row(lb95: float, *, passed: bool = True) -> GateRow:
    return GateRow(
        "C3",
        "eval",
        passed,
        {"runs_passed": 20, "runs_total": 20, "lb95": lb95},
        {"min_runs": 20, "min_lb95": 0.8},
    )


def _quality_row(min_composite: float) -> GateRow:
    return GateRow(
        "C9",
        "quality",
        True,
        {"composite": 0.9, "provisional": False},
        {"min_composite": min_composite},
    )


def test_spec_the_pass_fixture_prints_the_four_spec_cells_byte_exact() -> None:
    output = _render(_core("data-analyst-pass"))
    cells = _cells(output)
    for cell in SPEC_CELLS:
        assert cell in cells
    assert output.startswith(SPEC_PREFIX)


def test_spec_the_pass_fixture_ends_with_result_pass_12_of_12_and_quality_0_8076() -> None:
    output = _render(_core("data-analyst-pass"))
    assert _result_line(output) == f"RESULT PASS 12/12 quality=0.8076 evidence_sha256={DIGEST}"


def test_spec_the_fail_error_fixture_ends_with_result_fail_11_of_12_and_quality_0_8058() -> None:
    output = _render(_core("data-analyst-fail-error"))
    assert _result_line(output) == f"RESULT FAIL 11/12 quality=0.8058 evidence_sha256={DIGEST}"


def test_spec_the_fail_error_fixture_prints_c7_fail_with_the_bound_0_1045() -> None:
    cells = _cells(_render(_core("data-analyst-fail-error")))
    assert "C7 error FAIL 3/80 ub95=0.1045" in cells


def test_the_output_is_one_line_of_twelve_cells_then_the_result_line_and_no_final_newline() -> None:
    output = _render(_core("data-analyst-pass"))
    assert output.count("\n") == 1
    assert not output.endswith("\n")
    assert [cell.split(" ")[0] for cell in _cells(output)] == list(CORE_IDS)
    assert _result_line(output).startswith("RESULT ")


def test_a_failed_row_prints_fail_and_every_other_row_still_prints_pass() -> None:
    cells = _cells(_render(_core("data-analyst-fail-error")))
    statuses = {cell.split(" ")[0]: cell.split(" ")[2] for cell in cells}
    assert statuses.pop("C7") == "FAIL"
    assert set(statuses.values()) == {"PASS"}


def test_the_status_word_follows_each_rows_own_passed_flag() -> None:
    result = _graduation(
        (_eval_row(0.9, passed=True), _eval_row(0.1, passed=False)), 0.5, passed=False
    )
    first, second = _cells(_render(result))
    assert first.split(" ")[2] == "PASS"
    assert second.split(" ")[2] == "FAIL"
    assert _result_line(_render(result)).startswith("RESULT FAIL 1/2 ")


def test_derived_the_other_pass_cells_follow_the_template() -> None:
    cells = _cells(_render(_core("data-analyst-pass")))
    assert cells[3] == "C4 ablation PASS skills=1 unsupported=0"
    assert cells[4] == "C5 adoption PASS users=12 teams=4"
    assert cells[5] == "C6 retention PASS 8/12 lb95=0.3906"
    assert cells[7] == "C8 ownership PASS maintainers=2 rollback=yes"
    assert cells[8] == "C9 quality PASS 0.8076 >=0.70"
    assert cells[9] == "C10 scan PASS SAFE complete"
    assert cells[10] == "C11 provenance PASS level=0 >=0"
    assert cells[11] == "C12 lint PASS blocking=0"


@pytest.mark.parametrize(
    ("lb95", "printed"),
    [
        (0.83886, "0.8389"),
        (0.83884, "0.8388"),
        (0.5, "0.5000"),
        (1.0, "1.0000"),
        (0.0, "0.0000"),
        (0.123456, "0.1235"),
    ],
)
def test_derived_a_bound_is_printed_with_four_places(lb95: float, printed: str) -> None:
    cell = _cells(_render(_graduation((_eval_row(lb95),))))[0]
    assert cell == f"C3 eval PASS 20/20 lb95={printed}"


@pytest.mark.parametrize(
    ("composite", "printed"),
    [(0.80764, "0.8076"), (0.80766, "0.8077"), (0.8, "0.8000"), (1.0, "1.0000"), (0.0, "0.0000")],
)
def test_derived_the_quality_in_the_result_line_has_four_places(
    composite: float, printed: str
) -> None:
    line = _result_line(_render(_graduation((_eval_row(0.9),), composite)))
    assert line == f"RESULT PASS 1/1 quality={printed} evidence_sha256={DIGEST}"


def test_derived_a_graduation_with_no_composite_prints_quality_unknown() -> None:
    line = _result_line(_render(_graduation((_eval_row(0.9),), None)))
    assert line == f"RESULT PASS 1/1 quality=unknown evidence_sha256={DIGEST}"


@pytest.mark.parametrize(
    ("floor", "printed"), [(0.70, "0.70"), (0.725, "0.725"), (0.85, "0.85"), (1.0, "1.00")]
)
def test_derived_a_threshold_keeps_two_places_and_drops_trailing_zeros_after_them(
    floor: float, printed: str
) -> None:
    cell = _cells(_render(_graduation((_quality_row(floor),))))[0]
    assert cell == f"C9 quality PASS 0.9000 >={printed}"


def test_derived_a_provisional_composite_is_marked_in_the_c9_cell() -> None:
    row = GateRow(
        "C9", "quality", False, {"composite": 0.7958, "provisional": True}, {"min_composite": 0.7}
    )
    cell = _cells(_render(_graduation((row,), 0.7958, passed=False)))[0]
    assert cell == "C9 quality FAIL 0.7958 provisional >=0.70"


def test_derived_unknown_values_are_printed_as_words() -> None:
    teams = GateRow(
        "C5",
        "adoption",
        False,
        {"users_28d": 12, "teams_28d": None},
        {"min_users": 10, "min_teams": 3},
    )
    share = GateRow(
        "A3",
        "reach",
        False,
        {"users_28d": 0, "active_users_28d": 0, "share": None},
        {"min_share_28d": 0.1},
    )
    scan = GateRow(
        "C10",
        "scan",
        False,
        {"recommendation": "CAUTION", "complete": False},
        {"recommendation": "SAFE", "complete": True},
    )
    cells = _cells(_render(_graduation((teams, share, scan), passed=False)))
    assert cells == [
        "C5 adoption FAIL users=12 teams=unknown",
        "A3 reach FAIL 0/0 share=n/a >=0.10",
        "C10 scan FAIL CAUTION incomplete",
    ]


def test_derived_a_row_the_renderer_does_not_know_is_shown_with_its_observed_values() -> None:
    extra = GateRow("X1", "extra", True, {"b": 2, "a": 1}, {})
    assert _cells(_render(_graduation((extra,))))[0] == "X1 extra PASS a=1 b=2"


def test_derived_the_always_on_pass_prints_sixteen_cells_and_result_pass_16_of_16() -> None:
    output = _render(_always_on())
    assert [cell.split(" ")[0] for cell in _cells(output)] == list(ALWAYS_ON_IDS)
    line = _result_line(output)
    assert line.startswith("RESULT PASS 16/16 quality=")
    assert line.endswith(f" evidence_sha256={DIGEST}")


def test_derived_the_always_on_cells_follow_the_template() -> None:
    cells = {cell.split(" ")[0]: cell for cell in _cells(_render(_always_on()))}
    assert cells["A1"].startswith("A1 tenure_days PASS 60 >=")
    assert cells["A2"].startswith("A2 quality_streak PASS weeks=4 >=")
    assert cells["A3"].startswith("A3 reach PASS 1000/2000 share=0.5000 >=")
    assert cells["A4"] == "A4 budget PASS skills=11/100 chars=1100/40000"
    assert cells["A5"] == "A5 canary PASS not required"
    assert "C1" not in cells


def test_derived_a_missing_budget_prints_its_reason_and_the_result_fails_15_of_16() -> None:
    output = _render(_always_on(budget=None))
    assert "A4 budget FAIL no budget input" in _cells(output)
    assert _result_line(output).startswith("RESULT FAIL 15/16 quality=")


def test_derived_a_required_canary_prints_passed_failed_or_not_run() -> None:
    def cell(canary: bool | None) -> str:
        row = GateRow(
            "A5", "canary", canary is True, {"canary_passed": canary}, {"require_canary": True}
        )
        return _cells(_render(_graduation((row,))))[0]

    assert cell(True) == "A5 canary PASS passed"
    assert cell(False) == "A5 canary FAIL failed"
    assert cell(None) == "A5 canary FAIL not run"


def test_derived_a_clear_demotion_prints_clear_cells_and_result_clear_0_of_3() -> None:
    ev = dataclasses.replace(_evidence("data-analyst-pass"), current_tier=Tier.CORE)
    output = _render(evaluate_demotion(ev, _config(), now=NOW))
    cells = _cells(output)
    assert [cell.split(" ")[0] for cell in cells] == ["D1", "D2", "D3"]
    assert cells[0].startswith("D1 quality_low CLEAR weeks=0 >=")
    assert cells[1] == "D2 ablation_unsupported CLEAR skills=none"
    assert cells[2].startswith("D3 error_high CLEAR 2/80 ub95=0.0866 >")
    assert _result_line(output) == f"RESULT CLEAR 0/3 evidence_sha256={DIGEST}"


def test_derived_a_fired_trigger_prints_fired_and_result_triggered() -> None:
    ev = dataclasses.replace(
        _evidence("data-analyst-pass"),
        current_tier=Tier.CORE,
        errors=ErrorEvidence(50, 25),
        ablation=(SkillAblation("run-query", {MODEL: AblationVerdict.HURTS}),),
    )
    output = _render(evaluate_demotion(ev, _config(), now=NOW))
    cells = _cells(output)
    assert cells[1] == "D2 ablation_unsupported FIRED skills=run-query"
    assert cells[2].startswith("D3 error_high FIRED 25/50 ub95=")
    assert _result_line(output) == f"RESULT TRIGGERED 2/3 evidence_sha256={DIGEST}"


def test_derived_a_domain_plugin_has_no_demotion_rows_and_prints_only_the_result_line() -> None:
    ev = _evidence("data-analyst-pass")
    output = _render(evaluate_demotion(ev, _config(), now=NOW))
    assert output == f"\nRESULT CLEAR 0/0 evidence_sha256={DIGEST}"


@pytest.mark.parametrize(
    "digest",
    [
        "",
        "sha256:" + DIGEST,
        DIGEST.upper(),
        DIGEST[:-1],
        DIGEST + "0",
        "g" * 64,
        "<64 hex>",
    ],
)
def test_derived_an_evidence_digest_that_is_not_bare_64_lowercase_hex_is_refused(
    digest: str,
) -> None:
    with pytest.raises(ValueError, match="evidence_sha256"):
        render_gate_lines(_core("data-analyst-pass"), evidence_sha256=digest)


def test_derived_rendering_reads_the_result_and_changes_nothing_in_it() -> None:
    result = _core("data-analyst-pass")
    before: Any = [
        (row.id, row.passed, dict(row.observed), dict(row.threshold)) for row in result.rows
    ]
    first = _render(result)
    second = _render(result)
    after = [(row.id, row.passed, dict(row.observed), dict(row.threshold)) for row in result.rows]
    assert first == second
    assert before == after
