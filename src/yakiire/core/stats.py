"""Statistics helpers shared by the market, find, eval and workshop code.

Standard library only (math and statistics.NormalDist): no scipy, statsmodels or numpy, here or in
the tests (PLAN-B1 OD11). Every helper is a pure function over plain numbers and refuses invalid
input with ValueError, because a gate that quietly computes a number from nonsense would fail open.

``wilson_interval`` is the one Wilson implementation of the product (BUILD-SPEC 10.7, S02 5.6).
``pass_hat_k`` and ``pass_at_k`` are the two run statistics of S08 5.3.
"""

import math
from statistics import NormalDist, StatisticsError

DEFAULT_ALPHA = 0.05
_NO_DATA_INTERVAL = (0.0, 1.0)
_MIN_K = 1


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
