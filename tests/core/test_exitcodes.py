"""The group exit codes: 0 pass, 1 gate fails, 2 usage, 3 partial coverage; 1 beats 3."""

import inspect
import itertools

from yakiire.core.exitcodes import ExitCode, group_exit_code


def test_the_four_codes_have_their_documented_values() -> None:
    assert int(ExitCode.OK) == 0
    assert int(ExitCode.NEGATIVE) == 1
    assert int(ExitCode.USAGE) == 2
    assert int(ExitCode.PARTIAL) == 3
    assert [code.name for code in ExitCode] == ["OK", "NEGATIVE", "USAGE", "PARTIAL"]


def test_an_exit_code_is_an_integer_and_can_be_made_from_one() -> None:
    assert isinstance(ExitCode.PARTIAL, int)
    assert ExitCode(1) is ExitCode.NEGATIVE
    assert ExitCode(3) is ExitCode.PARTIAL


def test_a_clean_run_exits_zero() -> None:
    assert group_exit_code(negative=False, partial=False) is ExitCode.OK


def test_a_failed_gate_exits_one() -> None:
    assert group_exit_code(negative=True, partial=False) is ExitCode.NEGATIVE


def test_partial_coverage_exits_three() -> None:
    assert group_exit_code(negative=False, partial=True) is ExitCode.PARTIAL


def test_a_failed_gate_beats_partial_coverage() -> None:
    assert group_exit_code(negative=True, partial=True) is ExitCode.NEGATIVE


def test_the_result_is_never_the_usage_code() -> None:
    """Usage errors are raised by the command line layer, never computed from results."""
    for negative, partial in itertools.product([False, True], repeat=2):
        assert group_exit_code(negative=negative, partial=partial) is not ExitCode.USAGE


def test_the_flags_are_keyword_only() -> None:
    parameters = inspect.signature(group_exit_code).parameters
    assert {name: p.kind for name, p in parameters.items()} == {
        "negative": inspect.Parameter.KEYWORD_ONLY,
        "partial": inspect.Parameter.KEYWORD_ONLY,
    }
