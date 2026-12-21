"""Shared support for the `test_inv_load*.py` modules (unit U02): two timestamps and two probes.

Not a test module. `test_inv_load.py`, `test_inv_load_session.py` and `test_inv_load_lanes.py`
import what they share from here, so no helper or constant is written twice.
"""

from __future__ import annotations

from typing import Any

T0 = "2026-11-26T10:00:00.000Z"
T500 = "2026-11-26T10:00:00.500Z"


def _assign(target: Any) -> None:
    target["added"] = 1


def _overwrite(target: Any, name: str) -> None:
    setattr(target, name, 3)
