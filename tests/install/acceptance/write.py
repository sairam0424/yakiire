"""Manifest of the write lane: AT part -> owning S03 plan step, and what is still pending.

A part is `NN` or `NN/qualifier` (AT-S03-NN). Its tests are named `test_at_s03_NN_...` or
`test_at_s03_NN_<qualifier>_...`. The write lane deletes a part from PENDING when its step lands.
"""

from typing import Final

OWNED: Final[dict[str, int]] = {
    "01": 1,
    "02": 1,
    "03": 1,
    "04": 1,
    "10": 13,
    "11": 13,
    "12": 13,
    "13": 13,
    "14/refusals": 6,
    "14/BAN-10": 19,
    "16": 6,
    "21": 11,
    "22": 12,
    "24": 13,
    "25": 13,
    "29": 13,
    "33": 9,
    "34": 13,
}
K_OWNED: Final[dict[str, int]] = {"K-S03-1": 11, "K-S03-2": 11, "K-S03-11": 7}
"""Known unknowns of the S03 spec table that this lane answers with a test (K-S03-N -> step).
K-S03-1 and K-S03-2 are the free real-claude probes of step 11 (human-run, `requires_claude`);
K-S03-11 is the swap-seam test of step 7. Their tests are named `test_k_s03_NN_...`. The other
K-S03 items are tracked in `deferred.py`."""
K_PENDING: Final[frozenset[str]] = frozenset()
PENDING: Final[frozenset[str]] = frozenset()  # "14/BAN-10" is in `deferred.DEFERRED`
LANDED: Final = frozenset({"10", "11", "12", "13", "24", "25", "29", "34"})
"""The parts whose flow tests landed with W8; the inventory test unions it with the rest."""
