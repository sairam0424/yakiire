"""The least a scan option may be: one byte for each size cap, and any positive time budget.

`test_models.py` refuses zero and a negative number. The other side of each edge is held here: the
smallest value that is allowed must be accepted, since a cap of one byte is a legitimate way to
ask a scan to read next to nothing.
"""

from collections.abc import Callable

import pytest

from yakiire.security.models import ScanOptions

CAPS: dict[str, Callable[[int], ScanOptions]] = {
    "max_file_bytes": lambda size: ScanOptions(max_file_bytes=size),
    "max_ast_bytes": lambda size: ScanOptions(max_ast_bytes=size),
}


@pytest.mark.parametrize("field", sorted(CAPS))
def test_a_size_cap_of_one_byte_is_accepted_and_one_of_zero_is_not(field: str) -> None:
    build = CAPS[field]
    assert getattr(build(1), field) == 1
    with pytest.raises(ValueError, match=field):
        build(0)


def test_the_smallest_positive_time_budget_is_accepted() -> None:
    assert ScanOptions(time_budget_s=1e-9).time_budget_s == 1e-9
    for refused in (0.0, -1.0, float("nan")):
        with pytest.raises(ValueError, match="time_budget_s"):
            ScanOptions(time_budget_s=refused)
