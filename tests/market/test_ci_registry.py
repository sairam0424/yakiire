"""The check registry (`checks.registry`): sorted by id, unique, well formed.

Mutation check: dropping the sort, the duplicate refusal or the id-format refusal turns the tests
named after each of them red. The registry itself has no entry yet and later units add theirs, so
the tests of `all_checks` hold for any number of entries.
"""

import re
from typing import Final

import pytest

from tests.market.support import fakechecks, fixtures
from yakiire.market import ci_model
from yakiire.market.checks import registry

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

ID_FORM: Final = re.compile(r"MK-[0-9]{3}")


def test_the_ordered_checks_come_back_sorted_by_id() -> None:
    shuffled = [fakechecks.FakeCheck(check_id) for check_id in ("MK-010", "MK-002", "MK-025")]
    assert [check.id for check in registry.ordered_checks(shuffled)] == [
        "MK-002",
        "MK-010",
        "MK-025",
    ]


def test_the_ordered_checks_are_a_tuple_of_the_same_objects() -> None:
    first, second = fakechecks.FakeCheck("MK-002"), fakechecks.FakeCheck("MK-001")
    ordered = registry.ordered_checks(iter([first, second]))
    assert isinstance(ordered, tuple)
    assert ordered[0] is second
    assert ordered[1] is first


def test_no_checks_is_an_empty_tuple() -> None:
    assert registry.ordered_checks([]) == ()


def test_two_checks_with_the_same_id_are_refused() -> None:
    twins = [fakechecks.FakeCheck("MK-003"), fakechecks.FakeCheck("MK-003")]
    with pytest.raises(ValueError, match="MK-003"):
        registry.ordered_checks(twins)


@pytest.mark.parametrize("bad", ["", "MK-1", "MK-0001", "mk-001", "XX-001", "MK-00a", " MK-001"])
def test_an_id_that_is_not_mk_and_three_digits_is_refused(bad: str) -> None:
    with pytest.raises(ValueError, match="MK-nnn"):
        registry.ordered_checks([fakechecks.FakeCheck(bad)])


def test_all_checks_is_a_sorted_tuple_of_unique_well_formed_checks() -> None:
    checks = registry.all_checks()
    ids = [check.id for check in checks]
    assert isinstance(checks, tuple)
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)
    assert all(ID_FORM.fullmatch(check_id) for check_id in ids)
    assert all(isinstance(check, ci_model.Check) for check in checks)
    assert all(check.name for check in checks)
