"""Manifest of the pure lane (layers, catalog, arms, estimator, planner)."""

from typing import Final

OWNED: Final[dict[str, int]] = {
    "05": 3,
    "06": 2,
    "07": 2,
    "08": 2,
    "09": 5,
    "15": 10,
    "23": 10,
    "27": 3,
    "28": 10,
    "30": 4,
    "31/parse": 4,
}
LANDED: Final = frozenset(
    {"05", "06", "07", "08", "09", "15", "23", "27", "28", "30", "31/parse"}
)  # steps 2 to 5 and 10
PENDING: Final = frozenset(OWNED) - LANDED
