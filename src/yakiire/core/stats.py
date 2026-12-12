"""Statistics helpers shared by the market, find, eval and workshop code.

Standard library only (math and statistics.NormalDist): no scipy, statsmodels or numpy, here or in
the tests (PLAN-B1 OD11). Every helper is a pure function over plain numbers and refuses invalid
input with ValueError, because a gate that quietly computes a number from nonsense would fail open.

``wilson_interval`` is the one Wilson implementation of the product (BUILD-SPEC 10.7, S02 5.6).
``pass_hat_k`` and ``pass_at_k`` are the two run statistics of S08 5.3. ``cohen_kappa`` is the
agreement of two raters that the judge calibration gate reads (S08 5.3, 5.11). ``mean_se`` is the
suite statistic of S08 5.3 and the noise-band statistic ``SE_AA`` of S09 5.7.
"""

import math
from collections import Counter
from collections.abc import Sequence
from statistics import NormalDist, StatisticsError, mean, stdev

DEFAULT_ALPHA = 0.05
_NO_DATA_INTERVAL = (0.0, 1.0)
_MIN_K = 1
_MIN_COUNT_FOR_SE = 2  # a sample standard deviation divides by m - 1, so it needs two values


def _two_sided_z(alpha: float) -> float:
    """z = NormalDist().inv_cdf(1 - alpha / 2): 1.959964 for 0.05, 1.644854 for 0.10 (S02 5.6)."""
    if not 0.0 < alpha < 1.0:  # written so that a NaN fails it
        raise ValueError(f"alpha must be strictly between 0 and 1, got {alpha!r}")
    try:
        return NormalDist().inv_cdf(1.0 - alpha / 2.0)
    except StatisticsError as error:
        raise ValueError(
            f"alpha {alpha!r} is too small: 1 - alpha / 2 is 1.0 in floating point"
        ) from error


def wilson_interval(k: float, n: int, alpha: float = DEFAULT_ALPHA) -> tuple[float, float]:
    """The Wilson score interval for ``k`` successes in ``n`` trials, at confidence 1 - ``alpha``.

    With p = k / n, d = 1 + z^2 / n, c = (p + z^2 / 2n) / d and h = z sqrt(p(1-p)/n + z^2/4n^2) / d
    the interval is (c - h, c + h) (S02 5.6, S08 5.3). Decisions of PLAN-B1 OD9:

    * Both ends are clamped to the proportion: ``0.0 <= lower <= k / n <= upper <= 1.0`` holds
      exactly. The literal formula breaks it by float noise (``k = 0`` can give a lower end of
      1.4e-17, ``k = n`` an upper end below 1.0), which would fail the spec's own containment
      property. No spec vector moves.
    * ``k`` is a float, so fractional counts are allowed (S09 5.6 passes ``p_hat * n``).
    * ``n == 0`` returns ``(0.0, 1.0)``: no data says nothing.
    * Invalid input raises ValueError: ``n < 0``, ``k`` outside ``[0, n]`` (a NaN too), ``alpha``
      outside ``(0, 1)`` (a NaN too), or an ``alpha`` so small that ``1 - alpha / 2`` is 1.0 in a
      float (below about 1.1e-16). The arguments are checked before the ``n == 0`` shortcut.

    Both ends are non-decreasing in an integer ``k``. In floating point that is exact for the
    counts a run produces; around ``n`` of 1e15 and beyond, neighbouring ends can differ by one
    ulp the wrong way, while the containment above still holds up to ``n = 2**53``.
    """
    if n < 0:
        raise ValueError(f"n must be a count of zero or more, got {n!r}")
    if not 0 <= k <= n:  # written so that a NaN fails it
        raise ValueError(f"k must be between 0 and n={n}, got {k!r}")
    z = _two_sided_z(alpha)
    if n == 0:
        return _NO_DATA_INTERVAL
    proportion = k / n
    z_squared = z * z
    divisor = 1.0 + z_squared / n
    centre = (proportion + z_squared / (2.0 * n)) / divisor
    half_width = (
        z * math.sqrt(proportion * (1.0 - proportion) / n + z_squared / (4.0 * n * n)) / divisor
    )
    lower = max(0.0, min(centre - half_width, proportion))
    upper = min(1.0, max(centre + half_width, proportion))
    return lower, upper


def _check_run_counts(n: int, c: int, k: int) -> None:
    """Refuse the (n, c, k) the two pass statistics are not defined for (PLAN-B1 OD10, D-S08-4)."""
    if k < _MIN_K:
        raise ValueError(f"k must be at least {_MIN_K}, got {k!r}")
    if k > n:
        raise ValueError(f"k must not exceed n={n}, got {k!r}")
    if not 0 <= c <= n:
        raise ValueError(f"c must be between 0 and n={n}, got {c!r}")


def pass_hat_k(n: int, c: int, k: int) -> float:
    """The chance that ``k`` runs drawn without replacement from ``n`` runs all passed.

    ``c`` of the ``n`` valid runs passed; the result is C(c, k) / C(n, k) (S08 5.3, written
    pass^k there). It is 0.0 when ``c < k``, 1.0 when ``c == n``, and for ``k == 1`` it is exactly
    ``c / n``. It never rises with ``k``, and it never exceeds the independent-trials value
    ``(c / n) ** k``: the row ``0.75^3 = 0.421875`` that S08 section 6 prints is that value, not
    an output of this function (``pass_hat_k(4, 3, 3)`` is 0.25).

    The quotient is of two integers, so it is correctly rounded however large the binomials are.

    Raises ValueError for ``k < 1``, ``k > n``, ``c < 0`` or ``c > n``; the callers guard
    ``n >= k`` (D-S08-4). The checks run in that order, so the first wrong argument is named.
    """
    _check_run_counts(n, c, k)
    return math.comb(c, k) / math.comb(n, k)


def pass_at_k(n: int, c: int, k: int) -> float:
    """The chance that at least one of ``k`` runs drawn without replacement from ``n`` passed.

    ``c`` of the ``n`` valid runs passed; the result is 1 - C(n-c, k) / C(n, k) (S08 5.3, which
    adds "1 if n - c < k"), computed in the integer-numerator form (PLAN-B1 OD10)::

        (C(n, k) - C(n - c, k)) / C(n, k)

    The literal ``1 - C(n-c, k) / C(n, k)`` breaks the ordering ``pass_hat_1 <= pass_at_k`` of S08
    section 6 by one ulp (``n=5, c=1, k=1`` gives 0.19999999999999996, below ``c / n``) in 1,360
    triples with ``n <= 120``; the integer form is one correctly rounded quotient and breaks it
    in none. ``math.comb(n - c, k)`` is 0 when ``n - c < k``, which is the spec's 1.0 case: no
    separate branch is needed. The result is 0.0 when ``c == 0`` and 1.0 when ``n - c < k``, and
    for ``k == 1`` it is exactly ``c / n``. It never falls as ``k`` grows.

    Raises ValueError for ``k < 1``, ``k > n``, ``c < 0`` or ``c > n``, as ``pass_hat_k`` does.
    """
    _check_run_counts(n, c, k)
    draws = math.comb(n, k)
    return (draws - math.comb(n - c, k)) / draws


def cohen_kappa(a: Sequence[str], b: Sequence[str]) -> float:
    """Cohen's kappa of two raters who gave a label to each of the same items.

    ``a[i]`` and ``b[i]`` are the two labels of item ``i``; the labels are any strings, any number
    of them (the calibration gate of S08 5.11 uses pass, fail and unknown). The result is
    ``(p_o - p_e) / (1 - p_e)``: ``p_o`` is the share of items the raters label alike and ``p_e``
    the share they would label alike by chance, from each rater's own label counts.

    With ``n`` items, ``m`` agreements and ``E`` the sum over labels of the two raters' counts
    multiplied, ``p_o = m / n`` and ``p_e = E / n^2``, so the value is computed as the one integer
    quotient ``(n * m - E) / (n * n - E)`` (PLAN-B1 OD10 style). It is correctly rounded however
    many items there are, which makes the properties below exact and not "within a tolerance":

    * symmetric in ``a`` and ``b``, and unchanged by renaming the labels or reordering the items;
    * exactly 1.0 for two equal lists that hold at least two labels, exactly -1.0 for two raters
      who split two balanced labels the opposite way, and always within ``[-1, 1]``;
    * exactly 0.0 when one rater gives every item the same label, whatever the other one says
      (unless the other one does the same with that very label, which is refused below).

    Raises ValueError for lists of different lengths (checked first), for empty lists, and when
    ``p_e`` is 1, that is when both raters gave every item one and the same label: the value is
    then 0/0, and the S08 calibration gate treats a kappa that is not computable as failed. The
    messages carry counts and never a label, because labels come from a judge and from a human.
    """
    if len(a) != len(b):
        raise ValueError(f"a and b must be the same length, got {len(a)} and {len(b)}")
    items = len(a)
    if items == 0:
        raise ValueError("a and b must not be empty")
    counts_a = Counter(a)
    counts_b = Counter(b)
    agreements = sum(1 for first, second in zip(a, b, strict=True) if first == second)
    chance_pairs = sum(count * counts_b[label] for label, count in counts_a.items())
    disagreement_room = items * items - chance_pairs
    if disagreement_room == 0:
        raise ValueError(
            "kappa is not computable: both raters gave every item the same single label"
            " (chance agreement is 1)"
        )
    return (items * agreements - chance_pairs) / disagreement_room


def mean_se(xs: Sequence[float]) -> tuple[float, float | None]:
    """The mean of ``xs`` and the standard error of that mean, ``(mean, se)``.

    ``se`` is ``stdev(xs, ddof=1) / sqrt(m)`` for ``m`` values (S08 5.3: the suite rate over the
    ``m`` case rates; S09 5.7: ``SE_AA`` over the A/A scores). The sample standard deviation needs
    two values, so ``se`` is ``None`` when ``m == 1``, which is the JSON ``null`` of the spec.

    Decisions of PLAN-B1 OD10:

    * The mean is ``statistics.mean``, which sums exact fractions and rounds once, and the standard
      deviation is ``statistics.stdev``, which works from that exact mean. Equal values therefore
      give the value itself and an ``se`` of exactly 0.0, which S09 5.7 needs for ``SE_AA`` when
      every score is equal: ``mean_se([0.1, 0.1, 0.1]) == (0.1, 0.0)``. ``statistics.fmean`` would
      give 0.10000000000000002 and a hand-written sum of squares about 9.8e-18. The mean also never
      leaves ``[min(xs), max(xs)]``, and neither value depends on the order of ``xs``.
    * An empty ``xs`` raises ValueError: the null of ``m = 0`` (``macro_pass_rate`` null, S08 5.3)
      is the caller's, because the return type holds no null mean.

    Beyond the plan, from the module's rule that no gate may compute from nonsense, a NaN or an
    infinity raises ValueError naming the first one: ``statistics.mean`` would return NaN or inf,
    ``statistics.stdev`` raises ValueError on Python 3.13 and AttributeError on 3.12, and a list of
    one value would never reach it. A spread beyond the float range (two values of +/-1.7e308) is
    ValueError as well, with the OverflowError of ``statistics.stdev`` as its cause. The values are
    read and never changed; ``xs`` may be any sequence of ints and floats and the result is floats.
    """
    count = len(xs)
    if count == 0:
        raise ValueError("xs must not be empty")
    for index, value in enumerate(xs):
        if not math.isfinite(value):
            raise ValueError(f"xs must hold finite numbers only, got {value!r} at index {index}")
    average = float(mean(xs))
    if count < _MIN_COUNT_FOR_SE:
        return average, None
    try:
        spread = stdev(xs)
    except OverflowError as error:
        raise ValueError("the standard deviation of xs is too large for a float") from error
    return average, spread / math.sqrt(count)
