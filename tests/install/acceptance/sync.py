"""Manifest of the sync lane (git runner, releases, feed checks). Steps are S03 plan steps.

The owner deferred part 32 (`deferred.DEFERRED`).
"""

from typing import Final

from tests.install.acceptance.deferred import DEFERRED

OWNED: Final[dict[str, int]] = {
    "17": 14,
    "18": 14,
    "31/checks": 14,
    "32": 14,
}
LANDED: Final = frozenset({"17", "18", "31/checks"})
PENDING: Final = frozenset(OWNED) - LANDED - frozenset(DEFERRED)
