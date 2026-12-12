"""core.stats.mean_se: the spec vectors, the exact zero, exact references, the refusals.

New file (wave B1, lane S, step 5). Oracle policy is OD11: literal vectors from the build spec and
references derived here with exact fractions and without the statistics module, no scipy,
statsmodels or numpy.

Every test reaches the module through ``_mean_se``, which imports it at call time, so a missing
module is a counted failure and not a collection error.

``mean_se(xs)`` is the suite statistic of S08 5.3: the case rates ``p_i`` of the ``m`` cases that
have a valid run give ``macro_pass_rate = mean(p_i)`` and ``se = stdev(p_i, ddof=1) / sqrt(m)``.
The sample standard deviation needs two values, so ``se`` is ``None`` when ``m < 2``. S09 5.7 uses
the same helper for ``SE_AA`` over the per-prompt A/A scores and needs it to be exactly 0 when every
score is equal (a judge that always names slot A, or always answers tie).

Decisions pinned here (PLAN-B1 OD10): an empty list raises ValueError, because the null for
``m = 0`` is the caller's (S08 5.3); the mean is ``statistics.mean`` and not ``statistics.fmean``;
the standard deviation is ``statistics.stdev``. Beyond the plan, and from the module's own rule
that a helper which quietly computes from nonsense would fail open: a NaN or an infinity is refused
with ValueError (``statistics.mean`` would return NaN or inf, ``statistics.stdev`` raises ValueError
on Python 3.13 and AttributeError on 3.12), and so is a spread too large for a float, which
``statistics.stdev`` reports as OverflowError.
"""

import math
import re
from collections.abc import Sequence
from fractions import Fraction
from itertools import product

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

TOLERANCE = 1e-4  # BUILD-SPEC 8 criterion 7: vectors at 1e-4
REFERENCE_RELATIVE_TOLERANCE = 1e-12  # float sqrt against an exact fraction: a few ulp at most
PROPERTY_SETTINGS = settings(max_examples=500, deadline=None)
RATE_STEPS = 1_000  # case rates are multiples of 1/1000
QUARTER_RATES = (0.0, 0.25, 0.5, 0.75, 1.0)
EXACT_SWEEP_MAX_LENGTH = 4
LARGE_OFFSET = 1e8  # one ulp of 1e8 is 1.5e-8: far below the spread of 1.0 used with it
SPREAD_LIMIT = 1.7e308  # two values of +/-1.7e308 have a standard deviation above the float range
PLAN_FMEAN_VALUE = 0.10000000000000002  # statistics.fmean([0.1] * 3), reproduced by the reviser

Result = tuple[float, float | None]


def _mean_se(xs: Sequence[float]) -> Result:
    from yakiire.core.stats import mean_se

    return mean_se(xs)


RATES = st.integers(min_value=0, max_value=RATE_STEPS).map(lambda step: step / RATE_STEPS)
RATE_LISTS = st.lists(RATES, min_size=1, max_size=40)
SPREAD_RATE_LISTS = st.lists(RATES, min_size=2, max_size=40)
MODERATE_FLOATS = st.floats(
    min_value=-1e6, max_value=1e6, allow_nan=False, allow_infinity=False, allow_subnormal=False
)
MODERATE_LISTS = st.lists(MODERATE_FLOATS, min_size=1, max_size=30)
EVERY_FLOAT = st.floats(allow_nan=False, allow_infinity=False)


# ---- references that do not use the statistics module ----


def _reference(xs: Sequence[float]) -> tuple[Fraction, float | None]:
    """The exact mean, and se as a float from the exact variance: sqrt(variance / m)."""
    exact = [Fraction(x) for x in xs]
    count = len(exact)
    mean = sum(exact, Fraction(0)) / count
    if count < 2:
        return mean, None
    variance = sum(((x - mean) ** 2 for x in exact), Fraction(0)) / (count - 1)
    return mean, math.sqrt(float(variance / count))


# ---- the spec vectors ----


@pytest.mark.parametrize(
    ("rates", "mean", "standard_deviation", "se"),
    [
        ([1.0, 0.8, 0.6, 0.8], 0.8, 0.1633, 0.0816),  # S08 section 6 line 432 and 5.3
        ([0.8, 1.0], 0.9, 0.1414, 0.1),  # the 4.2 example: mean 0.9, SE 0.1
    ],
)
def test_the_suite_se_vectors_of_the_spec(
    rates: list[float], mean: float, standard_deviation: float, se: float
) -> None:
    got_mean, got_se = _mean_se(rates)
    assert got_mean == pytest.approx(mean, abs=TOLERANCE)
    assert got_se == pytest.approx(se, abs=TOLERANCE)
    assert got_se is not None
    assert got_se * math.sqrt(len(rates)) == pytest.approx(standard_deviation, abs=TOLERANCE)


def test_one_case_gives_that_rate_and_a_null_se() -> None:
    """S08 section 6: [1.0] (one case) gives mean 1.0 and SE null, as None."""
    assert _mean_se([1.0]) == (1.0, None)
    assert _mean_se([0.0]) == (0.0, None)
    assert _mean_se([0.37]) == (0.37, None)


def test_the_se_uses_the_sample_standard_deviation_and_the_square_root_of_the_count() -> None:
    """Hand values: [0, 1] gives 0.5 and 0.5; [0, 0, 1, 1] has variance 1/3 and se sqrt(1/12).

    The population deviation would give 0.25 for the second (0.5 / 2), and a division by m instead
    of by the square root of m would give 0.144 for it.
    """
    mean, se = _mean_se([0.0, 1.0])
    assert mean == 0.5
    assert se == pytest.approx(0.5, rel=REFERENCE_RELATIVE_TOLERANCE, abs=0.0)
    mean, se = _mean_se([0.0, 0.0, 1.0, 1.0])
    assert mean == 0.5
    assert se == pytest.approx(math.sqrt(1 / 12), rel=REFERENCE_RELATIVE_TOLERANCE, abs=0.0)


def test_the_result_is_a_tuple_of_two_and_a_float_mean_even_for_whole_numbers() -> None:
    for values in ([1, 1], [0, 1, 1], [2, 2, 2, 2], [5, 7]):
        result = _mean_se(values)
        assert type(result) is tuple
        assert len(result) == 2
        assert type(result[0]) is float
        assert type(result[1]) is float
    assert _mean_se([1, 1]) == (1.0, 0.0)
    only = _mean_se([3])
    assert type(only[0]) is float
    assert only == (3.0, None)


# ---- the exact zero (S09 5.7: SE_AA is 0 when every a_i is equal) ----


def test_equal_values_give_the_exact_value_and_an_exactly_zero_se() -> None:
    """``mean_se([0.1, 0.1, 0.1]) == (0.1, 0.0)``, by exact equality (S09 5.7, PLAN-B1 step 5).

    The assertion is not loosened and two mutations turn it red, which is the point of it:

    * ``statistics.fmean`` for ``statistics.mean``: ``fmean([0.1] * 3)`` is 0.10000000000000002 (a
      sum in floating point), so the first element of the tuple is wrong;
    * a hand-written ``sqrt(sum((x - mean) ** 2) / (m - 1))`` over that float mean: the deviations
      are 1.4e-17 and not 0, which gives an se of about 9.8e-18 and not 0.0.

    ``statistics.mean`` sums exact fractions and rounds once, so it returns 0.1, and then
    ``statistics.stdev`` works from that exact mean and returns 0.0.
    """
    assert _mean_se([0.1, 0.1, 0.1]) == (0.1, 0.0)
    assert _mean_se([0.1] * 10) == (0.1, 0.0)
    assert _mean_se([0.7] * 7) == (0.7, 0.0)
    assert _mean_se([1 / 3] * 6) == (1 / 3, 0.0)
    assert _mean_se([0.0, 0.0]) == (0.0, 0.0)
    assert _mean_se([1.0, 1.0]) == (1.0, 0.0)
    assert _mean_se([0.5] * 30) == (0.5, 0.0)


def test_the_mean_of_equal_values_is_not_the_float_sum_divided_by_the_count() -> None:
    """Pins the premise of the test above: the naive mean really is 0.10000000000000002."""
    assert sum([0.1] * 3) / 3 == PLAN_FMEAN_VALUE
    assert PLAN_FMEAN_VALUE != 0.1
    assert _mean_se([0.1] * 3)[0] == 0.1
    assert _mean_se([0.1] * 3)[0] != PLAN_FMEAN_VALUE


@PROPERTY_SETTINGS
@given(value=EVERY_FLOAT, count=st.integers(min_value=2, max_value=40))
def test_every_list_of_two_or_more_equal_floats_gives_the_value_and_an_exactly_zero_se(
    value: float, count: int
) -> None:
    assert _mean_se([value] * count) == (value, 0.0)


@PROPERTY_SETTINGS
@given(value=EVERY_FLOAT)
def test_one_float_gives_itself_and_a_null_se(value: float) -> None:
    """The plan words the property for every non-empty list; with one value S08 5.3 says None."""
    assert _mean_se([value]) == (value, None)


@PROPERTY_SETTINGS
@given(rates=SPREAD_RATE_LISTS)
def test_the_se_is_zero_exactly_when_all_the_values_are_equal(rates: list[float]) -> None:
    _, se = _mean_se(rates)
    assert se is not None
    assert se >= 0.0
    assert (se == 0.0) == (len(set(rates)) == 1)


# ---- exact references ----


@PROPERTY_SETTINGS
@given(rates=RATE_LISTS)
def test_the_mean_is_the_exactly_rounded_mean_and_the_se_matches_the_exact_variance(
    rates: list[float],
) -> None:
    mean, se = _mean_se(rates)
    reference_mean, reference_se = _reference(rates)
    assert mean == float(reference_mean)
    if reference_se is None:
        assert se is None
        return
    assert se == pytest.approx(reference_se, rel=REFERENCE_RELATIVE_TOLERANCE, abs=0.0)


@PROPERTY_SETTINGS
@given(values=MODERATE_LISTS)
def test_the_reference_also_holds_for_arbitrary_floats_of_moderate_size(
    values: list[float],
) -> None:
    mean, se = _mean_se(values)
    reference_mean, reference_se = _reference(values)
    assert mean == float(reference_mean)
    if reference_se is None:
        assert se is None
        return
    # abs: two values apart by less than 1e-150 have a variance below the float range
    assert se == pytest.approx(reference_se, rel=REFERENCE_RELATIVE_TOLERANCE, abs=1e-150)


def test_every_short_list_of_quarter_rates_matches_the_exact_reference() -> None:
    visited = 0
    for length in range(1, EXACT_SWEEP_MAX_LENGTH + 1):
        for values in product(QUARTER_RATES, repeat=length):
            mean, se = _mean_se(list(values))
            reference_mean, reference_se = _reference(values)
            assert mean == float(reference_mean), values
            if reference_se is None:
                assert se is None, values
            else:
                assert se == pytest.approx(
                    reference_se, rel=REFERENCE_RELATIVE_TOLERANCE, abs=0.0
                ), values
            visited += 1
    assert visited == sum(5**length for length in range(1, EXACT_SWEEP_MAX_LENGTH + 1)) == 780


def test_a_large_common_offset_does_not_cost_the_spread_its_digits() -> None:
    """A one-pass sum of squares loses the spread here: 1e8 squared is 1e16, spread 1 is gone."""
    values = [LARGE_OFFSET + 0.5, LARGE_OFFSET + 1.5, LARGE_OFFSET + 2.5]
    mean, se = _mean_se(values)
    assert mean == LARGE_OFFSET + 1.5
    assert se == pytest.approx(1 / math.sqrt(3), rel=REFERENCE_RELATIVE_TOLERANCE, abs=0.0)


@PROPERTY_SETTINGS
@example(values=[0.1, 0.1, 0.1])
@given(values=MODERATE_LISTS)
def test_the_mean_never_leaves_the_range_of_the_values(values: list[float]) -> None:
    """Exact summing keeps it; a float sum (fmean) gives 0.10000000000000002 for [0.1] * 3."""
    mean, _ = _mean_se(values)
    assert min(values) <= mean <= max(values)


# ---- properties of the function ----


@PROPERTY_SETTINGS
@given(rates=RATE_LISTS, data=st.data())
def test_the_result_does_not_depend_on_the_order_of_the_values(
    rates: list[float], data: st.DataObject
) -> None:
    order = data.draw(st.permutations(range(len(rates))))
    assert _mean_se([rates[i] for i in order]) == _mean_se(rates)


@PROPERTY_SETTINGS
@given(rates=RATE_LISTS)
def test_the_result_is_the_same_for_tuples_and_does_not_change_the_input(
    rates: list[float],
) -> None:
    before = list(rates)
    result = _mean_se(rates)
    assert rates == before
    assert _mean_se(tuple(rates)) == result


@PROPERTY_SETTINGS
@given(rates=RATE_LISTS)
def test_the_se_is_null_for_one_value_and_a_float_for_two_or_more(rates: list[float]) -> None:
    mean, se = _mean_se(rates)
    assert type(mean) is float
    if len(rates) == 1:
        assert se is None
        return
    assert type(se) is float


@PROPERTY_SETTINGS
@given(rates=SPREAD_RATE_LISTS, factor=st.integers(min_value=2, max_value=8))
def test_repeating_the_list_keeps_the_mean_and_scales_the_se_by_the_counts(
    rates: list[float], factor: int
) -> None:
    """The list repeated ``factor`` times has the same mean (exactly) and a smaller se.

    With m values and a sum of squared deviations S, se^2 is S / (m (m - 1)). Repeating the list
    f times multiplies S by f and makes the count m f, so se^2 becomes S / (m (m f - 1)): the se
    is multiplied by sqrt((m - 1) / (m f - 1)).
    """
    count = len(rates)
    mean, se = _mean_se(rates)
    repeated_mean, repeated_se = _mean_se(rates * factor)
    assert repeated_mean == mean
    assert se is not None
    assert repeated_se is not None
    expected = se * math.sqrt((count - 1) / (count * factor - 1))
    assert repeated_se == pytest.approx(expected, rel=REFERENCE_RELATIVE_TOLERANCE, abs=0.0)


# ---- the refusals ----


def test_an_empty_list_is_refused_because_the_null_for_no_cases_is_the_callers() -> None:
    """PLAN-B1 OD10 (3): S08 5.3 makes macro_pass_rate null for m = 0; the return type cannot."""
    with pytest.raises(ValueError, match=r"^xs must not be empty$"):
        _mean_se([])
    with pytest.raises(ValueError, match=r"^xs must not be empty$"):
        _mean_se(())


@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf])
@pytest.mark.parametrize(
    ("before", "after"),
    [([], []), ([0.5], []), ([], [0.5]), ([0.25, 0.5], [0.75]), ([0.5] * 5, [0.5] * 5)],
)
def test_a_value_that_is_not_finite_is_refused_wherever_it_stands(
    bad: float, before: list[float], after: list[float]
) -> None:
    message = (
        rf"^xs must hold finite numbers only, got {re.escape(repr(bad))} at index {len(before)}$"
    )
    with pytest.raises(ValueError, match=message):
        _mean_se([*before, bad, *after])


def test_the_first_value_that_is_not_finite_is_the_one_named() -> None:
    with pytest.raises(ValueError, match=r"got inf at index 1$"):
        _mean_se([0.5, math.inf, math.nan])
    with pytest.raises(ValueError, match=r"got nan at index 0$"):
        _mean_se((math.nan, 0.5, -math.inf))


def test_one_value_that_is_not_finite_is_refused_and_not_returned_as_the_mean() -> None:
    """statistics.mean([nan]) is nan and a one-value list never reaches stdev: both must refuse."""
    for bad in (math.nan, math.inf, -math.inf):
        with pytest.raises(ValueError, match="finite"):
            _mean_se([bad])


def test_a_spread_too_large_for_a_float_is_refused_with_value_error_and_keeps_its_cause() -> None:
    """The mean of [+1.7e308, -1.7e308] is 0.0, but its standard deviation 2.4e308 is no float."""
    with pytest.raises(
        ValueError, match=r"^the standard deviation of xs is too large for a float$"
    ) as raised:
        _mean_se([SPREAD_LIMIT, -SPREAD_LIMIT])
    assert isinstance(raised.value.__cause__, OverflowError)


def test_a_spread_just_inside_the_float_range_is_still_computed() -> None:
    mean, se = _mean_se([1e308, -1e308])
    assert mean == 0.0
    assert se is not None
    assert math.isfinite(se)
    assert se == pytest.approx(1e308, rel=REFERENCE_RELATIVE_TOLERANCE, abs=0.0)
    assert _mean_se([1.7e308, 1.7e308]) == (1.7e308, 0.0)


def test_the_refusals_come_before_any_number_is_computed_from_the_values() -> None:
    """A list with a NaN and a huge pair is refused for the NaN, not for the overflow."""
    with pytest.raises(ValueError, match="finite numbers only"):
        _mean_se([SPREAD_LIMIT, -SPREAD_LIMIT, math.nan])
