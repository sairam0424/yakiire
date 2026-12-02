"""The edges of the read budget: nothing at all is a valid budget, and it refuses every read."""

from pathlib import Path

import pytest

from tests.support.trees import write_tree
from yakiire.core.skillfmt.tree import ReadBudget, read_text


@pytest.mark.parametrize(
    "kwargs", [{"max_bytes": 0}, {"max_files": 0}, {"max_bytes": 0, "max_files": 0}]
)
def test_a_budget_of_zero_is_valid_and_refuses_the_first_read(
    tmp_path: Path, kwargs: dict[str, int]
) -> None:
    skill = write_tree(tmp_path / "skill", {"a.txt": b"a"})
    budget = ReadBudget(**kwargs)
    assert read_text(skill, "a.txt", budget=budget) is None
    assert budget.exhausted is True
