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
PENDING: Final = frozenset(
    {
        "10",
        "11",
        "12",
        "13",
        "14/refusals",
        "14/BAN-10",
        "16",
        "21",
        "22",
        "24",
        "25",
        "29",
        "33",
        "34",
    }
)
