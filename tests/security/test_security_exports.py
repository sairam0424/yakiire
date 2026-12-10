"""The public names of `yakiire.security`: every name it lists is there, and the scan functions
come from the scanner when they are asked for (and not before)."""

import pytest

import yakiire.security as package
from yakiire.security import scanner


def test_every_name_the_package_lists_can_be_asked_for() -> None:
    assert package.__all__
    for name in package.__all__:
        assert getattr(package, name) is not None, name


def test_the_list_has_no_name_twice_and_holds_the_scan_functions() -> None:
    assert len(set(package.__all__)) == len(package.__all__)
    assert {"scan_skill", "scan_text"} <= set(package.__all__)


def test_the_scan_functions_are_those_of_the_scanner() -> None:
    assert package.scan_skill is scanner.scan_skill
    assert package.scan_text is scanner.scan_text


def test_a_name_the_package_does_not_have_is_an_attribute_error() -> None:
    name = "no_such_name"
    with pytest.raises(AttributeError, match="has no attribute 'no_such_name'"):
        getattr(package, name)
