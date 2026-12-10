"""The exit code of the scan commands: 2 beats 1, 1 beats 3, 3 beats 0 (D-S12-28, plan D8).

`scan skill` and `scan plugin` end with 1 when the band of some path reaches `--fail-on` (the band,
not `scan_status`: an incomplete scan of a clean skill is not a failed gate), else with 3 when some
path was only partly read, else with 0; a path that could not be scanned at all (a bad path, an
internal error) makes it 2 whatever else was found. `scan text` is 1 for any finding, else 3 for an
incomplete scan, else 0.
"""

import pytest

from tests.security.score_helpers import scored
from yakiire.core.exitcodes import ExitCode
from yakiire.security.exit_policy import FailOn, PathOutcome, path_exit_code, text_exit_code
from yakiire.security.models import Recommendation, TextScanResult

SAFE = Recommendation.SAFE
CAUTION = Recommendation.CAUTION
DNI = Recommendation.DO_NOT_INSTALL


def outcome(band: Recommendation, *, complete: bool = True) -> PathOutcome:
    return PathOutcome(band, complete)


def code(
    *outcomes: PathOutcome, fail_on: FailOn = FailOn.DO_NOT_INSTALL, error: bool = False
) -> ExitCode:
    return path_exit_code(outcomes, fail_on=fail_on, had_error=error)


# --- the threshold --------------------------------------------------------------------------------


def test_the_two_thresholds_are_written_as_the_command_line_writes_them() -> None:
    assert [each.value for each in FailOn] == ["caution", "do-not-install"]


@pytest.mark.parametrize(
    ("band", "fail_on", "expected"),
    [
        (SAFE, FailOn.DO_NOT_INSTALL, ExitCode.OK),
        (CAUTION, FailOn.DO_NOT_INSTALL, ExitCode.OK),
        (DNI, FailOn.DO_NOT_INSTALL, ExitCode.NEGATIVE),
        (SAFE, FailOn.CAUTION, ExitCode.OK),
        (CAUTION, FailOn.CAUTION, ExitCode.NEGATIVE),
        (DNI, FailOn.CAUTION, ExitCode.NEGATIVE),
    ],
    ids=lambda value: getattr(value, "name", str(value)),
)
def test_a_complete_path_fails_when_its_band_reaches_the_threshold(
    band: Recommendation, fail_on: FailOn, expected: ExitCode
) -> None:
    assert code(outcome(band), fail_on=fail_on) is expected


def test_the_default_threshold_in_use_is_do_not_install() -> None:
    assert code(outcome(CAUTION)) is ExitCode.OK
    assert code(outcome(DNI)) is ExitCode.NEGATIVE


# --- partial coverage -----------------------------------------------------------------------------


def test_an_incomplete_scan_of_a_clean_skill_is_3_not_1() -> None:
    """F07: the band is SAFE, so the gate is not failed; the scan is only partial."""
    assert code(outcome(SAFE, complete=False)) is ExitCode.PARTIAL


def test_an_incomplete_scan_below_the_threshold_is_3() -> None:
    assert code(outcome(CAUTION, complete=False)) is ExitCode.PARTIAL


def test_an_incomplete_scan_at_the_threshold_is_1_because_1_beats_3() -> None:
    assert code(outcome(DNI, complete=False)) is ExitCode.NEGATIVE
    assert code(outcome(CAUTION, complete=False), fail_on=FailOn.CAUTION) is ExitCode.NEGATIVE


# --- several paths --------------------------------------------------------------------------------


def test_one_failing_path_among_clean_ones_is_1() -> None:
    assert code(outcome(SAFE), outcome(DNI), outcome(SAFE)) is ExitCode.NEGATIVE


def test_one_partial_path_among_clean_ones_is_3() -> None:
    assert code(outcome(SAFE), outcome(SAFE, complete=False), outcome(SAFE)) is ExitCode.PARTIAL


def test_a_failing_path_beats_a_partial_one_in_either_order() -> None:
    partial = outcome(SAFE, complete=False)
    assert code(partial, outcome(DNI)) is ExitCode.NEGATIVE
    assert code(outcome(DNI), partial) is ExitCode.NEGATIVE


def test_all_clean_and_complete_is_0() -> None:
    assert code(outcome(SAFE), outcome(CAUTION), outcome(SAFE)) is ExitCode.OK


def test_no_path_scanned_and_no_error_is_0() -> None:
    assert code() is ExitCode.OK


# --- an error -------------------------------------------------------------------------------------


def test_an_error_alone_is_2() -> None:
    assert code(error=True) is ExitCode.USAGE


def test_an_error_beats_a_failing_path() -> None:
    assert code(outcome(DNI), error=True) is ExitCode.USAGE


def test_an_error_beats_a_partial_path() -> None:
    assert code(outcome(SAFE, complete=False), error=True) is ExitCode.USAGE


def test_an_error_beats_a_clean_path() -> None:
    assert code(outcome(SAFE), error=True) is ExitCode.USAGE


def test_the_outcomes_are_not_changed_by_asking() -> None:
    outcomes = (outcome(DNI), outcome(SAFE, complete=False))
    assert path_exit_code(outcomes, fail_on=FailOn.CAUTION, had_error=False) is ExitCode.NEGATIVE
    assert outcomes == (outcome(DNI), outcome(SAFE, complete=False))


# --- scan text ------------------------------------------------------------------------------------


def text_result(*, findings: int = 0, complete: bool = True) -> TextScanResult:
    reasons = () if complete else ("over_max_chars",)
    return TextScanResult(tuple(scored() for _ in range(findings)), complete, reasons)


def test_a_clean_and_complete_text_is_0() -> None:
    assert text_exit_code(text_result()) is ExitCode.OK


def test_any_finding_of_a_text_is_1() -> None:
    assert text_exit_code(text_result(findings=1)) is ExitCode.NEGATIVE
    assert text_exit_code(text_result(findings=3)) is ExitCode.NEGATIVE


def test_an_incomplete_text_without_findings_is_3() -> None:
    assert text_exit_code(text_result(complete=False)) is ExitCode.PARTIAL


def test_an_incomplete_text_with_a_finding_is_1() -> None:
    assert text_exit_code(text_result(findings=1, complete=False)) is ExitCode.NEGATIVE
