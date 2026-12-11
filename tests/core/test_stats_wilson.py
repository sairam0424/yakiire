"""core.stats.wilson_interval: the spec vectors, the closed forms, the clamp and the refusals.

New file (wave B1, lane S, step 2). Oracle policy is OD11: literal vectors from the build spec
only, no scipy, statsmodels or numpy. Only 3 of the vectors were ever run against a library
(PROBE-05); the rest are formula-derived in the spec, so this file also pins closed forms that do
not share the interval formula (the zero-failure and zero-success ends, and the mirror symmetry).

Every test reaches the module through ``_wilson``, which imports it at call time, so a missing
module is a counted failure and not a collection error.

Decisions pinned here (PLAN-B1 OD9): the ends are clamped to the proportion so that
``lower <= k/n <= upper`` holds exactly; ``k`` is a float (S09 5.6 allows fractional counts);
invalid input raises ValueError. The literal formula of S02 5.6 breaks the first of these by float
noise: ``k = 0`` gives a lower end up to 1.4e-17 and ``k = n`` gives an upper end below 1.0 for
6,324 of the first 20,000 values of ``n`` (measured with z = inv_cdf(0.975)).
"""

import math
from statistics import StatisticsError

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

TOLERANCE = 1e-4  # BUILD-SPEC 8 criterion 7: "Wilson vectors ... (tolerance 1e-4)"
MAX_COUNT = 2**53  # the largest n at which every integer is still exact in a float
# Exact adjacent-k monotonicity is asserted up to here. Measured: from about n = 1e15 (k = n - 2)
# the unclamped arithmetic moves an end by one ulp the wrong way; containment still holds to 2**53.
MONOTONE_MAX_COUNT = 10**12
CLAMP_SWEEP = 20_000
EXHAUSTIVE_MONOTONE_MAX_N = 300
LOW_CONFIDENCE_HALF_WIDTH = 0.25  # S08 5.4: low_confidence = (hi - lo) / 2 > 0.25

# Standard normal quantiles for the two-sided alphas used in the spec (published constants).
Z_BY_ALPHA = {0.10: 1.644854, 0.05: 1.959964, 0.01: 2.575829}

# Alpha for the property tests: wide enough to matter, far from the refused ends.
ALPHAS = st.floats(min_value=1e-9, max_value=0.99)
PROPERTY_SETTINGS = settings(max_examples=500, deadline=None)


def _wilson(k: float, n: int, alpha: float | None = None) -> tuple[float, float]:
    from yakiire.core.stats import wilson_interval

    if alpha is None:
        return wilson_interval(k, n)
    return wilson_interval(k, n, alpha)


# (k, n, lower, upper): both ends are printed in the spec.
# Sources: S02 line 487, S04 F1 line 358 and F2 line 360, S07 lines 301 and 414,
# S08 section 6 lines 425-427, PROBE-05 line 15.
FULL_VECTORS = [
    (8, 10, 0.4902, 0.9433),
    (10, 10, 0.7225, 1.0),
    (20, 20, 0.8389, 1.0),
    (19, 20, 0.7639, 0.9911),
    (0, 0, 0.0, 1.0),
    (18, 20, 0.6990, 0.9721),
    (12, 40, 0.1807, 0.4543),
    (2, 400, 0.0014, 0.0180),
    (8, 20, 0.2188, 0.6134),
    (85, 100, 0.7672, 0.9069),
    (80, 100, 0.7112, 0.8666),
    # S08 section 6 line 427: the five-run rows, k = 0 to 5.
    (0, 5, 0.0, 0.4345),
    (1, 5, 0.0362, 0.6245),
    (2, 5, 0.1176, 0.7693),
    (3, 5, 0.2307, 0.8824),
    (4, 5, 0.3755, 0.9638),
    (5, 5, 0.5655, 1.0),
]

# (k, n, lower): only the lower end is printed.
LOWER_VECTORS = [
    (15, 15, 0.7961),
    (16, 16, 0.8064),
    (8, 12, 0.3906),
    (6, 12, 0.2538),
    (9, 10, 0.5958),
    (4, 50, 0.0315),
    (3, 50, 0.0206),
    (5, 50, 0.0435),
]

# (k, n, upper): only the upper end is printed.
UPPER_VECTORS = [
    (2, 80, 0.0866),
    (3, 80, 0.1045),
]

# S09 vectors: fractional counts (5.6) and the other alphas. T2 is p_hat 0.75 over 30 prompts
# (k = 22.5), T10 p_hat 0.5 over 100, T22 the calibration gate, T27 p_hat 0.60 over 100.
# (k, n, alpha, lower, upper)
ALPHA_VECTORS = [
    (22.5, 30, 0.05, 0.5730, 0.8702),
    (22.5, 30, 0.10, 0.6031, 0.8556),
    (50, 100, 0.10, 0.4188, 0.5812),
    (60, 100, 0.05, 0.5020, 0.6906),
    (68, 80, 0.05, 0.7559, 0.9121),
]


@pytest.mark.parametrize(("k", "n", "lower", "upper"), FULL_VECTORS)
def test_both_ends_match_the_spec_vector(k: int, n: int, lower: float, upper: float) -> None:
    got_lower, got_upper = _wilson(k, n)
    assert got_lower == pytest.approx(lower, abs=TOLERANCE)
    assert got_upper == pytest.approx(upper, abs=TOLERANCE)


@pytest.mark.parametrize(("k", "n", "lower"), LOWER_VECTORS)
def test_the_lower_end_matches_the_spec_vector(k: int, n: int, lower: float) -> None:
    assert _wilson(k, n)[0] == pytest.approx(lower, abs=TOLERANCE)


@pytest.mark.parametrize(("k", "n", "upper"), UPPER_VECTORS)
def test_the_upper_end_matches_the_spec_vector(k: int, n: int, upper: float) -> None:
    assert _wilson(k, n)[1] == pytest.approx(upper, abs=TOLERANCE)


@pytest.mark.parametrize(("k", "n", "alpha", "lower", "upper"), ALPHA_VECTORS)
def test_fractional_counts_and_other_alphas_match_the_s09_vectors(
    k: float, n: int, alpha: float, lower: float, upper: float
) -> None:
    got_lower, got_upper = _wilson(k, n, alpha)
    assert got_lower == pytest.approx(lower, abs=TOLERANCE)
    assert got_upper == pytest.approx(upper, abs=TOLERANCE)


def test_the_spec_vector_tables_hold_the_27_distinct_vectors_of_the_plan() -> None:
    keys = {(k, n) for k, n, _, _ in FULL_VECTORS}
    keys |= {(k, n) for k, n, _ in LOWER_VECTORS}
    keys |= {(k, n) for k, n, _ in UPPER_VECTORS}
    assert len(keys) == 27
    assert len(FULL_VECTORS) + len(LOWER_VECTORS) + len(UPPER_VECTORS) == 27


def test_the_ends_the_spec_prints_as_one_and_zero_are_exactly_one_and_zero() -> None:
    assert _wilson(10, 10)[1] == 1.0
    assert _wilson(20, 20)[1] == 1.0
    assert _wilson(0, 5)[0] == 0.0
    assert _wilson(0, 400)[0] == 0.0


def test_it_returns_a_pair_of_floats() -> None:
    for result in (_wilson(8, 10), _wilson(10, 10), _wilson(0, 0), _wilson(2.5, 10)):
        assert isinstance(result, tuple)
        assert len(result) == 2
        assert all(type(end) is float for end in result)


def test_sixteen_clean_runs_are_the_smallest_that_clear_a_lower_end_of_0_80() -> None:
    smallest = next(n for n in range(1, 100) if _wilson(n, n)[0] >= 0.80)
    assert smallest == 16
    assert _wilson(15, 15)[0] < 0.80 <= _wilson(16, 16)[0]


def test_thirty_five_clean_invocations_are_the_smallest_with_an_upper_end_of_at_most_0_10() -> None:
    smallest = next(n for n in range(1, 200) if _wilson(0, n)[1] <= 0.10)
    assert smallest == 35
    assert _wilson(0, 34)[1] == pytest.approx(0.1015, abs=TOLERANCE)


@pytest.mark.parametrize(
    ("passes", "half_width"),
    [(0, 0.2172), (1, 0.2941), (2, 0.3258), (3, 0.3258), (4, 0.2941), (5, 0.2172)],
)
def test_five_runs_give_the_half_widths_of_the_low_confidence_flag(
    passes: int, half_width: float
) -> None:
    lower, upper = _wilson(passes, 5)
    assert (upper - lower) / 2 == pytest.approx(half_width, abs=TOLERANCE)
    is_low_confidence = (upper - lower) / 2 > LOW_CONFIDENCE_HALF_WIDTH
    assert is_low_confidence is (1 <= passes <= 4)


def test_the_default_alpha_is_0_05() -> None:
    assert _wilson(60, 100) == _wilson(60, 100, 0.05)
    assert _wilson(60, 100) != _wilson(60, 100, 0.10)


def test_a_larger_alpha_gives_a_narrower_interval() -> None:
    low90, high90 = _wilson(60, 100, 0.10)
    low95, high95 = _wilson(60, 100, 0.05)
    assert low95 < low90 < 0.6 < high90 < high95


@pytest.mark.parametrize(("k", "n"), [(8, 10), (12, 40), (60, 100), (3, 80)])
def test_the_width_grows_as_alpha_shrinks(k: int, n: int) -> None:
    widths = [_wilson(k, n, alpha)[1] - _wilson(k, n, alpha)[0] for alpha in (0.2, 0.1, 0.05, 0.01)]
    assert widths == sorted(widths)
    assert len(set(widths)) == len(widths)


@pytest.mark.parametrize(("alpha", "z"), sorted(Z_BY_ALPHA.items()))
@pytest.mark.parametrize("n", [1, 7, 20, 100, 400])
def test_with_no_failure_the_lower_end_is_n_over_n_plus_z_squared(
    alpha: float, z: float, n: int
) -> None:
    """With p = 1 the Wilson lower end reduces to n / (n + z^2): no use of the interval formula."""
    assert _wilson(n, n, alpha)[0] == pytest.approx(n / (n + z * z), abs=TOLERANCE)


@pytest.mark.parametrize(("alpha", "z"), sorted(Z_BY_ALPHA.items()))
@pytest.mark.parametrize("n", [1, 7, 20, 100, 400])
def test_with_no_success_the_upper_end_is_z_squared_over_n_plus_z_squared(
    alpha: float, z: float, n: int
) -> None:
    assert _wilson(0, n, alpha)[1] == pytest.approx(z * z / (n + z * z), abs=TOLERANCE)


def test_no_data_is_the_whole_range_at_every_alpha() -> None:
    for alpha in (None, 0.5, 0.10, 0.05, 0.001):
        assert _wilson(0, 0, alpha) == (0.0, 1.0)


def test_a_fractional_count_lies_between_its_whole_neighbours() -> None:
    below, middle, above = _wilson(2, 10), _wilson(2.5, 10), _wilson(3, 10)
    assert below[0] < middle[0] < above[0]
    assert below[1] < middle[1] < above[1]


def test_a_tiny_alpha_that_the_quantile_function_can_still_serve_is_accepted() -> None:
    lower, upper = _wilson(8, 10, 1e-10)
    assert 0.0 <= lower < _wilson(8, 10, 0.01)[0]
    assert _wilson(8, 10, 0.01)[1] < upper <= 1.0


def test_an_alpha_close_to_one_is_accepted_and_gives_a_narrow_interval() -> None:
    lower, upper = _wilson(8, 10, 0.999999)
    assert 0.0 <= lower <= 0.8 <= upper <= 1.0
    assert upper - lower < 0.01


def test_the_same_call_gives_the_same_result() -> None:
    first = _wilson(12, 40, 0.05)
    assert _wilson(12, 40, 0.05) == first


# ---- the clamp (OD9): the containment the literal formula breaks by float noise ----


def test_a_run_with_no_success_never_has_a_lower_end_above_zero() -> None:
    above_zero = [n for n in range(1, CLAMP_SWEEP + 1) if _wilson(0, n)[0] != 0.0]
    assert above_zero == []


def test_a_run_with_no_failure_never_has_an_upper_end_below_one() -> None:
    below_one = [n for n in range(1, CLAMP_SWEEP + 1) if _wilson(n, n)[1] != 1.0]
    assert below_one == []


def test_the_one_ulp_cases_of_the_literal_formula_are_contained() -> None:
    """k = 0, n = 29 gives a lower end of 1.39e-17 in the literal formula (PLAN-B1 OD9)."""
    lower, upper = _wilson(0, 29)
    assert lower == 0.0
    assert 0.0 < upper <= 1.0


@pytest.mark.parametrize("n", [1, 2, 3, 29, 100, 2**40, MAX_COUNT - 1, MAX_COUNT])
def test_the_extreme_counts_are_contained_to_two_to_the_53(n: int) -> None:
    for k in (0.0, 5e-324, n / 2, math.nextafter(float(n), 0.0), float(n)):
        lower, upper = _wilson(k, n)
        assert 0.0 <= lower <= k / n <= upper <= 1.0


@PROPERTY_SETTINGS
@given(
    n=st.integers(min_value=1, max_value=MAX_COUNT),
    share=st.floats(min_value=0.0, max_value=1.0),
    alpha=ALPHAS,
)
def test_the_interval_contains_the_proportion_and_stays_in_zero_to_one(
    n: int, share: float, alpha: float
) -> None:
    """S08 line 443, S02 line 521, S04 line 401, S07 T24 and S09 property 2, held exactly."""
    k = min(share * n, float(n))
    lower, upper = _wilson(k, n, alpha)
    assert 0.0 <= lower <= k / n <= upper <= 1.0


@PROPERTY_SETTINGS
@given(
    n=st.integers(min_value=1, max_value=MONOTONE_MAX_COUNT),
    data=st.data(),
    alpha=ALPHAS,
)
def test_both_ends_never_fall_when_one_more_success_is_added(
    n: int, data: st.DataObject, alpha: float
) -> None:
    k = data.draw(st.integers(min_value=0, max_value=n - 1))
    lower, upper = _wilson(k, n, alpha)
    next_lower, next_upper = _wilson(k + 1, n, alpha)
    assert lower <= next_lower
    assert upper <= next_upper


def test_both_ends_never_fall_with_k_for_every_small_n() -> None:
    falls: list[tuple[int, int]] = []
    for n in range(1, EXHAUSTIVE_MONOTONE_MAX_N + 1):
        ends = [_wilson(k, n) for k in range(n + 1)]
        for k in range(n):
            if ends[k + 1][0] < ends[k][0] or ends[k + 1][1] < ends[k][1]:
                falls.append((k, n))
    assert falls == []


@PROPERTY_SETTINGS
@given(
    n=st.integers(min_value=1, max_value=MONOTONE_MAX_COUNT),
    share=st.floats(min_value=0.0, max_value=1.0),
    alpha=ALPHAS,
)
def test_doubling_both_counts_never_widens_the_interval(n: int, share: float, alpha: float) -> None:
    """S08 'widens as n falls': (2k, 2n) is at most as wide as (k, n).

    Bounded at MONOTONE_MAX_COUNT like the k-monotone test above, for the same reason: from about
    n = 1e15 the two widths are a few ulp apart and float noise can order them either way (seen at
    k = n, n = 3,973,086,690,932,365, alpha = 0.25: widths 3e-16 against 1e-16). Containment of the
    proportion, which is the guarantee, is still asserted up to 2**53 by the containment test.
    """
    k = min(share * n, float(n))
    lower, upper = _wilson(k, n, alpha)
    lower2, upper2 = _wilson(2 * k, 2 * n, alpha)
    assert upper2 - lower2 <= upper - lower


@PROPERTY_SETTINGS
@given(
    n=st.integers(min_value=1, max_value=10**9),
    data=st.data(),
    alpha=ALPHAS,
)
def test_swapping_successes_and_failures_mirrors_the_interval(
    n: int, data: st.DataObject, alpha: float
) -> None:
    k = data.draw(st.integers(min_value=0, max_value=n))
    lower, upper = _wilson(k, n, alpha)
    mirror_lower, mirror_upper = _wilson(n - k, n, alpha)
    assert mirror_lower == pytest.approx(1.0 - upper, abs=1e-12)
    assert mirror_upper == pytest.approx(1.0 - lower, abs=1e-12)


@PROPERTY_SETTINGS
@given(alpha=ALPHAS)
def test_no_data_is_the_whole_range_for_any_alpha(alpha: float) -> None:
    assert _wilson(0, 0, alpha) == (0.0, 1.0)


# ---- refusals (OD9): ValueError for k < 0, k > n, n < 0 and alpha outside (0, 1) ----


@pytest.mark.parametrize(
    ("k", "n"),
    [
        (-1, 10),
        (-0.001, 10),
        (11, 10),
        (10.5, 10),
        (1, 0),
        (math.nan, 10),
        (math.inf, 10),
        (-math.inf, 10),
        (0.5, 0),
    ],
)
def test_a_count_outside_zero_to_n_is_refused(k: float, n: int) -> None:
    with pytest.raises(ValueError, match=r"^k must be between 0 and n"):
        _wilson(k, n)


@pytest.mark.parametrize(("k", "n"), [(0, -1), (-1, -1), (5, -10)])
def test_a_negative_n_is_refused(k: float, n: int) -> None:
    with pytest.raises(ValueError, match=r"^n must be"):
        _wilson(k, n)


@pytest.mark.parametrize("alpha", [0.0, 1.0, -0.05, 1.5, 2.0, math.nan, math.inf, -math.inf])
def test_an_alpha_outside_zero_to_one_is_refused(alpha: float) -> None:
    with pytest.raises(ValueError, match=r"^alpha must be strictly between 0 and 1"):
        _wilson(8, 10, alpha)


def test_an_alpha_outside_zero_to_one_is_refused_even_when_there_is_no_data() -> None:
    with pytest.raises(ValueError, match=r"^alpha must be strictly between 0 and 1"):
        _wilson(0, 0, 2.0)


def test_a_count_outside_zero_to_n_is_refused_even_when_alpha_is_also_wrong() -> None:
    with pytest.raises(ValueError, match=r"^k must be between 0 and n"):
        _wilson(11, 10, 2.0)


@pytest.mark.parametrize("alpha", [1e-17, 1e-100, 5e-324])
def test_an_alpha_too_small_for_the_quantile_is_refused_with_a_clear_message(alpha: float) -> None:
    """1 - alpha / 2 is 1.0 in a float for these, where inv_cdf has no answer."""
    with pytest.raises(ValueError, match="too small"):
        _wilson(8, 10, alpha)


def test_an_alpha_too_small_for_the_quantile_keeps_the_quantile_error_as_its_cause() -> None:
    """The refusal is raised from the StatisticsError of inv_cdf, so the chain stays readable."""
    with pytest.raises(ValueError, match="too small") as raised:
        _wilson(8, 10, 1e-17)
    assert isinstance(raised.value.__cause__, StatisticsError)


@pytest.mark.parametrize(("k", "n"), [(0, 1), (1, 1), (0.0, 7), (7.0, 7), (0, 0)])
def test_the_ends_of_the_valid_range_are_accepted(k: float, n: int) -> None:
    lower, upper = _wilson(k, n)
    assert 0.0 <= lower <= upper <= 1.0
