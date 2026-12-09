"""core.stats.pass_hat_k and pass_at_k: the spec vectors, exact references, orderings, refusals.

New file (wave B1, lane S, step 3). Oracle policy is OD11: literal vectors from the build spec and
references derived here without the formula under test, no scipy, statsmodels or numpy.

Every test reaches the module through ``_pass_hat_k`` and ``_pass_at_k``, which import it at call
time, so a missing module is a counted failure and not a collection error.

The two statistics (S08 5.3): of ``n`` valid runs, ``c`` passed; draw ``k`` of the runs without
replacement. ``pass_hat_k`` is the chance that all ``k`` passed, C(c,k)/C(n,k); ``pass_at_k`` is the
chance that at least one passed.

Decisions pinned here (PLAN-B1 OD10): ``pass_at_k`` is computed in the integer-numerator form
(C(n,k) - C(n-c,k)) / C(n,k), because the literal ``1 - C(n-c,k)/C(n,k)`` of S08 5.3 breaks the
ordering ``pass_hat_1 <= pass_at_k`` of S08 section 6 by one ulp (``n=5, c=1, k=1`` gives
0.19999999999999996, below ``c/n = 0.2``; the literal form fails it in 1,360 triples with n <= 120).
Invalid input raises ValueError (D-S08-4: the callers guard ``n >= k``). The row ``0.75^3 =
0.421875`` that S08 line 428 prints next to the vectors is the independent-trials value p^k, not a
``pass_hat_k`` output (``pass_hat_k(4, 3, 3)`` is 0.25), so it is documented and never asserted.
"""

import functools
import math
from collections.abc import Callable
from fractions import Fraction
from itertools import combinations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

TOLERANCE = 1e-12  # PLAN-B1 step 3: the spec vectors at 1e-12
SWEEP_MAX_N = 150  # PLAN-B1 step 3: every 0 <= c <= n <= 150 and 1 <= k <= n, exact comparison
BRUTE_FORCE_MAX_N = 9  # subsets are enumerated, so this stays small
EXACT_REFERENCE_MAX_N = 300  # Fraction products of up to 300 factors per example
LARGE_MAX_N = 2000  # binomials of 600 digits: the integer division handles them, a float cannot
BEYOND_FLOAT_RANGE_N = 4000  # C(4000, 2000) is above 1e308, so float() of it overflows
PROPERTY_SETTINGS = settings(max_examples=300, deadline=None)

Triple = tuple[int, int, int]
PassFunction = Callable[[int, int, int], float]


def _pass_hat_k(n: int, c: int, k: int) -> float:
    from yakiire.core.stats import pass_hat_k

    return pass_hat_k(n, c, k)


def _pass_at_k(n: int, c: int, k: int) -> float:
    from yakiire.core.stats import pass_at_k

    return pass_at_k(n, c, k)


# (n, c, k, pass_hat_k, pass_at_k): S08 section 6 line 428.
VECTORS = [
    (5, 4, 3, 0.4, 1.0),
    (5, 2, 3, 0.0, 0.9),
    (5, 3, 2, 0.3, 0.9),
]

BOTH_FUNCTIONS = [_pass_hat_k, _pass_at_k]


# ---- references that do not use the binomial-ratio formula under test ----


def _enumerated_pass_counts(n: int, c: int, k: int) -> tuple[int, int, int]:
    """Count the k-subsets of n runs (runs 0..c-1 passed): all of them, those with all passing,
    those with at least one passing."""
    subsets = list(combinations(range(n), k))
    all_pass = sum(1 for subset in subsets if all(run < c for run in subset))
    any_pass = sum(1 for subset in subsets if any(run < c for run in subset))
    return len(subsets), all_pass, any_pass


def _chance_all_pass(n: int, c: int, k: int) -> Fraction:
    """k draws without replacement: the product of (c - i) / (n - i), exact."""
    chance = Fraction(1)
    for draw in range(k):
        chance *= Fraction(c - draw, n - draw)
    return chance


def _chance_some_pass(n: int, c: int, k: int) -> Fraction:
    """One minus the chance that every one of the k draws is a failure, exact."""
    chance_none = Fraction(1)
    for draw in range(k):
        chance_none *= Fraction(n - c - draw, n - draw)
    return 1 - chance_none


RUN_COUNTS = st.integers(min_value=1, max_value=LARGE_MAX_N).flatmap(
    lambda n: st.tuples(st.just(n), st.integers(0, n), st.integers(1, n))
)
SMALL_RUN_COUNTS = st.integers(min_value=1, max_value=EXACT_REFERENCE_MAX_N).flatmap(
    lambda n: st.tuples(st.just(n), st.integers(0, n), st.integers(1, n))
)


# ---- the spec vectors ----


@pytest.mark.parametrize(("n", "c", "k", "hat", "at"), VECTORS)
def test_both_functions_match_the_spec_vector(
    n: int, c: int, k: int, hat: float, at: float
) -> None:
    assert _pass_hat_k(n, c, k) == pytest.approx(hat, abs=TOLERANCE)
    assert _pass_at_k(n, c, k) == pytest.approx(at, abs=TOLERANCE)


def test_the_independent_trials_row_of_the_spec_is_p_to_the_k_and_not_a_pass_hat_k_output() -> None:
    """S08 line 428 prints 0.75^3 = 0.421875: p^k, the limit for many runs, never reached."""
    assert 0.75**3 == 0.421875
    assert _pass_hat_k(4, 3, 3) == 0.25
    for n in (4, 8, 40, 400):
        assert _pass_hat_k(n, 3 * n // 4, 3) < 0.421875


def test_the_literal_one_minus_ratio_form_would_break_the_ordering_at_5_1_1() -> None:
    """PLAN-B1 OD10: 1 - C(4,1)/C(5,1) is 0.19999999999999996, one ulp below c/n = 0.2."""
    literal = 1 - math.comb(4, 1) / math.comb(5, 1)
    assert literal < 1 / 5
    assert _pass_at_k(5, 1, 1) == 1 / 5
    assert _pass_hat_k(5, 1, 1) <= _pass_at_k(5, 1, 1)


@pytest.mark.parametrize("function", BOTH_FUNCTIONS)
def test_the_result_is_a_float_even_at_the_exact_ends(function: PassFunction) -> None:
    for n, c, k in [(1, 0, 1), (1, 1, 1), (5, 0, 3), (5, 5, 3), (5, 2, 3), (5, 4, 3)]:
        assert type(function(n, c, k)) is float


@pytest.mark.parametrize(
    ("n", "c", "k", "hat", "at"),
    [
        (1, 0, 1, 0.0, 0.0),
        (1, 1, 1, 1.0, 1.0),
        (5, 0, 5, 0.0, 0.0),
        (5, 5, 5, 1.0, 1.0),
        (5, 1, 5, 0.0, 1.0),
        (5, 4, 5, 0.0, 1.0),
    ],
)
def test_the_corners_of_the_valid_range_are_accepted_with_their_exact_values(
    n: int, c: int, k: int, hat: float, at: float
) -> None:
    assert _pass_hat_k(n, c, k) == hat
    assert _pass_at_k(n, c, k) == at


# ---- exact references (independent of the formula under test) ----


@pytest.mark.parametrize("n", range(1, BRUTE_FORCE_MAX_N + 1))
def test_both_functions_match_a_count_of_the_k_subsets_of_the_runs(n: int) -> None:
    for c in range(n + 1):
        for k in range(1, n + 1):
            total, all_pass, any_pass = _enumerated_pass_counts(n, c, k)
            assert _pass_hat_k(n, c, k) == float(Fraction(all_pass, total)), (n, c, k)
            assert _pass_at_k(n, c, k) == float(Fraction(any_pass, total)), (n, c, k)


@PROPERTY_SETTINGS
@given(counts=SMALL_RUN_COUNTS)
def test_both_functions_equal_the_exact_chance_of_k_draws_without_replacement(
    counts: Triple,
) -> None:
    n, c, k = counts
    assert _pass_hat_k(n, c, k) == float(_chance_all_pass(n, c, k))
    assert _pass_at_k(n, c, k) == float(_chance_some_pass(n, c, k))


@PROPERTY_SETTINGS
@given(counts=RUN_COUNTS)
def test_the_closed_forms_of_the_edge_cases_hold_exactly(counts: Triple) -> None:
    n, c, k = counts
    assert _pass_hat_k(n, c, 1) == c / n
    assert _pass_at_k(n, c, 1) == c / n
    assert _pass_hat_k(n, n, k) == 1.0
    assert _pass_at_k(n, 0, k) == 0.0
    assert _pass_at_k(n, 1, k) == k / n
    assert _pass_hat_k(n, n - 1, k) == (n - k) / n
    assert _pass_hat_k(n, c, n) == (1.0 if c == n else 0.0)
    assert _pass_at_k(n, c, n) == (1.0 if c >= 1 else 0.0)


def test_binomials_beyond_the_float_range_still_give_exact_answers() -> None:
    """The ratio of two huge integers is exact, where float(C(n, k)) would overflow."""
    n, k = BEYOND_FLOAT_RANGE_N, BEYOND_FLOAT_RANGE_N // 2
    with pytest.raises(OverflowError):
        float(math.comb(n, k))
    assert _pass_hat_k(n, n - 1, k) == 0.5
    assert _pass_at_k(n, 1, k) == 0.5
    assert _pass_at_k(n, 1, n) == 1.0
    assert _pass_hat_k(n, n, k) == 1.0


# ---- the orderings (S08 section 6 property tests), compared exactly ----


@PROPERTY_SETTINGS
@given(counts=RUN_COUNTS)
def test_pass_hat_k_is_at_most_pass_hat_1_which_is_at_most_pass_at_k(counts: Triple) -> None:
    n, c, k = counts
    hat_k, hat_1, at_k = _pass_hat_k(n, c, k), _pass_hat_k(n, c, 1), _pass_at_k(n, c, k)
    assert 0.0 <= hat_k <= hat_1 == c / n <= at_k <= 1.0


@PROPERTY_SETTINGS
@given(counts=RUN_COUNTS)
def test_asking_for_one_more_run_never_helps_pass_hat_k_and_never_hurts_pass_at_k(
    counts: Triple,
) -> None:
    n, c, k = counts
    if k == n:
        return
    assert _pass_hat_k(n, c, k + 1) <= _pass_hat_k(n, c, k)
    assert _pass_at_k(n, c, k + 1) >= _pass_at_k(n, c, k)


@PROPERTY_SETTINGS
@given(counts=RUN_COUNTS)
def test_one_more_pass_never_hurts_either_statistic(counts: Triple) -> None:
    n, c, k = counts
    if c == n:
        return
    assert _pass_hat_k(n, c + 1, k) >= _pass_hat_k(n, c, k)
    assert _pass_at_k(n, c + 1, k) >= _pass_at_k(n, c, k)


# ---- the exhaustive sweep of PLAN-B1 step 3: every 0 <= c <= n <= 150 and 1 <= k <= n ----

SWEEP_PROPERTIES = (
    "pass_hat_k <= pass_hat_1",
    "pass_hat_1 <= pass_at_k",
    "pass_hat_1 == c/n",
    "pass_hat_k <= (c/n)^k",
    "pass_hat_k falls with k",
    "pass_at_k rises with k",
    "pass_hat_k rises with c",
    "pass_at_k rises with c",
    "pass_at_k(n, 0, k) == 0.0",
    "pass_at_k(n, n, k) == 1.0",
    "pass_hat_k(n, n, k) == 1.0",
    "pass_hat_k == 0.0 when c < k",
    "pass_at_k == 1.0 when n - c < k",
)


def _note_row_violations(
    found: dict[str, list[Triple]], n: int, c: int, hat: list[float], at: list[float]
) -> None:
    """Add to ``found`` the triples of one (n, c) row where a property fails; k = index + 1."""
    share = c / n
    if hat[0] != share:
        found["pass_hat_1 == c/n"].append((n, c, 1))
    for index, (hat_k, at_k) in enumerate(zip(hat, at, strict=True)):
        k = index + 1
        holds = {
            "pass_hat_k <= pass_hat_1": hat_k <= hat[0],
            "pass_hat_1 <= pass_at_k": hat[0] <= at_k,
            "pass_hat_k <= (c/n)^k": hat_k <= share**k,
            "pass_hat_k falls with k": index == 0 or hat_k <= hat[index - 1],
            "pass_at_k rises with k": index == 0 or at_k >= at[index - 1],
            "pass_at_k(n, 0, k) == 0.0": c != 0 or at_k == 0.0,
            "pass_at_k(n, n, k) == 1.0": c != n or at_k == 1.0,
            "pass_hat_k(n, n, k) == 1.0": c != n or hat_k == 1.0,
            "pass_hat_k == 0.0 when c < k": c >= k or hat_k == 0.0,
            "pass_at_k == 1.0 when n - c < k": n - c >= k or at_k == 1.0,
        }
        for name, is_true in holds.items():
            if not is_true:
                found[name].append((n, c, k))


def _note_rise_violations(
    found: dict[str, list[Triple]],
    n: int,
    c: int,
    below: tuple[list[float], list[float]],
    row: tuple[list[float], list[float]],
) -> None:
    """Add to ``found`` the (n, c, k) where one more pass (c-1 -> c) lowers a statistic."""
    for index, (hat_below, at_below, hat_k, at_k) in enumerate(zip(*below, *row, strict=True)):
        if hat_k < hat_below:
            found["pass_hat_k rises with c"].append((n, c, index + 1))
        if at_k < at_below:
            found["pass_at_k rises with c"].append((n, c, index + 1))


@functools.cache
def _sweep() -> tuple[int, dict[str, list[Triple]]]:
    """(triples visited, violations by property) over every n <= SWEEP_MAX_N."""
    visited = 0
    found: dict[str, list[Triple]] = {name: [] for name in SWEEP_PROPERTIES}
    for n in range(1, SWEEP_MAX_N + 1):
        below: tuple[list[float], list[float]] | None = None
        for c in range(n + 1):
            hat = [_pass_hat_k(n, c, k) for k in range(1, n + 1)]
            at = [_pass_at_k(n, c, k) for k in range(1, n + 1)]
            visited += n
            _note_row_violations(found, n, c, hat, at)
            if below is not None:
                _note_rise_violations(found, n, c, below, (hat, at))
            below = (hat, at)
    return visited, found


def test_the_sweep_visits_every_triple_of_the_plan() -> None:
    visited, _ = _sweep()
    assert visited == sum(n * (n + 1) for n in range(1, SWEEP_MAX_N + 1)) == 1_147_600


@pytest.mark.parametrize("name", SWEEP_PROPERTIES)
def test_the_exhaustive_sweep_finds_no_violation_of_the_property(name: str) -> None:
    _, found = _sweep()
    assert found[name] == []


# ---- refusals (OD10, D-S08-4): ValueError for k < 1, k > n, c < 0 and c > n ----


@pytest.mark.parametrize("function", BOTH_FUNCTIONS)
@pytest.mark.parametrize(("n", "c", "k"), [(5, 2, 0), (5, 2, -1), (0, 0, 0), (5, 5, -3)])
def test_a_k_below_one_is_refused(function: PassFunction, n: int, c: int, k: int) -> None:
    with pytest.raises(ValueError, match=rf"^k must be at least 1, got {k}$"):
        function(n, c, k)


@pytest.mark.parametrize("function", BOTH_FUNCTIONS)
@pytest.mark.parametrize(
    ("n", "c", "k"), [(5, 2, 6), (5, 2, 100), (1, 0, 2), (0, 0, 1), (-1, 0, 1), (-3, -3, 1)]
)
def test_a_k_above_n_is_refused_before_any_division(
    function: PassFunction, n: int, c: int, k: int
) -> None:
    with pytest.raises(ValueError, match=rf"^k must not exceed n={n}, got {k}$"):
        function(n, c, k)


@pytest.mark.parametrize("function", BOTH_FUNCTIONS)
@pytest.mark.parametrize(("n", "c", "k"), [(5, -1, 3), (5, -100, 1), (1, -1, 1), (5, -1, 5)])
def test_a_negative_c_is_refused(function: PassFunction, n: int, c: int, k: int) -> None:
    with pytest.raises(ValueError, match=rf"^c must be between 0 and n={n}, got {c}$"):
        function(n, c, k)


@pytest.mark.parametrize("function", BOTH_FUNCTIONS)
@pytest.mark.parametrize(("n", "c", "k"), [(5, 6, 3), (5, 100, 5), (1, 2, 1), (5, 6, 1)])
def test_a_c_above_n_is_refused(function: PassFunction, n: int, c: int, k: int) -> None:
    with pytest.raises(ValueError, match=rf"^c must be between 0 and n={n}, got {c}$"):
        function(n, c, k)


@pytest.mark.parametrize("function", BOTH_FUNCTIONS)
def test_k_is_checked_before_c_so_the_first_wrong_argument_is_the_one_named(
    function: PassFunction,
) -> None:
    with pytest.raises(ValueError, match=r"^k must be at least 1, got 0$"):
        function(5, -1, 0)
    with pytest.raises(ValueError, match=r"^k must be at least 1, got 0$"):
        function(-2, 0, 0)  # k is also above this negative n: the k < 1 refusal comes first
    with pytest.raises(ValueError, match=r"^k must not exceed n=5, got 6$"):
        function(5, 9, 6)
