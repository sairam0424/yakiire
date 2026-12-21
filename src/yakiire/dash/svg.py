"""Inline sparklines for the static pages: one `<svg>` string per series, no script, no style.

The output carries no namespace attribute, no link, no `style` attribute and no script, so a page
that embeds it stays static. A value that is None, NaN or infinite breaks the line: each run of
consecutive finite values is one `<polyline>`. The same input gives the same bytes.
"""

from __future__ import annotations

import html
import math
from collections.abc import Sequence
from typing import Final

from yakiire.core.terminal import printable

_PAD: Final[float] = 1.0
_MIN_SIZE: Final[int] = 4
_NO_DATA: Final[str] = "n/a"


def _finite(value: int | float | None) -> float | None:
    """`value` as a finite float; None for None, NaN, infinity and an int past the float range."""
    if value is None:
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _ratio(value: float, low: float, high: float) -> float:
    """Where `value` sits between `low` and `high` as a number from 0 to 1 (0.5 when flat)."""
    span = high - low
    if span == 0.0:
        return 0.5
    if math.isfinite(span):
        return (value - low) / span
    return (value / 2 - low / 2) / (high / 2 - low / 2)  # a span past the float range, halved


def _runs(points: Sequence[tuple[float, float] | None]) -> list[list[tuple[float, float]]]:
    """The runs of consecutive points; a None breaks the line."""
    runs: list[list[tuple[float, float]]] = []
    current: list[tuple[float, float]] = []
    for point in points:
        if point is None:
            if current:
                runs.append(current)
            current = []
        else:
            current.append(point)
    if current:
        runs.append(current)
    return runs


def _polyline(run: Sequence[tuple[float, float]]) -> str:
    """One polyline; a run of a single value is drawn as the same point twice (a round dot)."""
    drawn = list(run) if len(run) > 1 else [run[0], run[0]]
    coordinates = " ".join(f"{x:.1f},{y:.1f}" for x, y in drawn)
    return (
        f'<polyline points="{coordinates}" fill="none" stroke="currentColor" stroke-width="1.5"'
        ' stroke-linejoin="round" stroke-linecap="round"/>'
    )


def sparkline(
    values: Sequence[int | float | None], *, label: str, width: int = 120, height: int = 24
) -> str:
    """The sparkline of `values` as one `<svg role="img">`; `label` is its accessible name.

    The label goes through `printable` and then `html.escape(quote=True)`. Y is scaled to the
    smallest and the largest finite value (a flat series is drawn at mid height). An empty series,
    or one without a finite value, gives the same svg with no polyline and the text `n/a`.
    """
    if width < _MIN_SIZE or height < _MIN_SIZE:
        raise ValueError(f"the sparkline must be at least {_MIN_SIZE} by {_MIN_SIZE}")
    numbers = [_finite(value) for value in values]
    finite = [number for number in numbers if number is not None]
    head = (
        f'<svg role="img" aria-label="{html.escape(printable(label), quote=True)}"'
        f' viewBox="0 0 {width} {height}" width="{width}" height="{height}">'
    )
    if not finite:
        return (
            f'{head}<text x="{width / 2:.1f}" y="{height / 2:.1f}" text-anchor="middle"'
            f' dominant-baseline="middle" font-size="10" fill="currentColor">{_NO_DATA}</text>'
            "</svg>"
        )
    low, high = min(finite), max(finite)
    step = (width - 2 * _PAD) / (len(numbers) - 1) if len(numbers) > 1 else 0.0
    left = _PAD if len(numbers) > 1 else width / 2
    drawable = height - 2 * _PAD
    points = [
        None
        if number is None
        else (left + index * step, height - _PAD - _ratio(number, low, high) * drawable)
        for index, number in enumerate(numbers)
    ]
    body = "".join(_polyline(run) for run in _runs(points))
    return f"{head}{body}</svg>"
