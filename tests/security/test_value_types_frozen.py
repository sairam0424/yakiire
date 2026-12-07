"""Every value type of the scanner is frozen and slotted, and the seven that hold a mapping or a
clock compare by identity.

The scanner builds its results once and hands them on: nothing may change one afterwards. Earlier
tests pin this for the types they exercise; this one walks every module of the package, so a type
added later, or a `frozen=True` or `slots=True` dropped from an old one, is caught wherever it is.
"""

import dataclasses
import importlib
import pkgutil
from typing import Any, cast

import pytest

import yakiire.security as security

# What compares by identity (`eq=False`): a value that holds a mapping, a clock or a callable.
BY_IDENTITY = frozenset(
    {
        "yakiire.security.features.FeatureInputs",
        "yakiire.security.frontmatter._Block",
        "yakiire.security.frontmatter.Frontmatter",
        "yakiire.security.rules.layout._Tree",
        "yakiire.security.rules.view.ScanContext",
        "yakiire.security.scanner._Tree",
        "yakiire.security.tree.TreeHash",
    }
)
# What is built by keyword only: the two finding types, whose many fields of one type each are
# too easy to put in the wrong order by position.
KEYWORD_ONLY = frozenset({"yakiire.security.models.RawFinding", "yakiire.security.models.Finding"})
MIN_VALUE_TYPES = 40


def value_types() -> list[type]:
    found: list[type] = []
    for info in pkgutil.walk_packages(security.__path__, f"{security.__name__}."):
        module = importlib.import_module(info.name)
        found.extend(
            obj
            for obj in vars(module).values()
            if isinstance(obj, type)
            and obj.__module__ == module.__name__
            and dataclasses.is_dataclass(obj)
        )
    return found


def qualified(cls: type) -> str:
    return f"{cls.__module__}.{cls.__qualname__}"


TYPES = value_types()


def test_the_walk_finds_every_value_type_of_the_package() -> None:
    assert len(TYPES) >= MIN_VALUE_TYPES
    assert {qualified(cls) for cls in TYPES} >= BY_IDENTITY | KEYWORD_ONLY


@pytest.mark.parametrize("cls", TYPES, ids=qualified)
def test_a_value_type_is_frozen_and_slotted(cls: type) -> None:
    params = cast(Any, cls).__dataclass_params__
    assert params.frozen, f"{qualified(cls)} must be frozen"
    assert "__slots__" in vars(cls), f"{qualified(cls)} must have slots"


@pytest.mark.parametrize("cls", TYPES, ids=qualified)
def test_a_value_type_compares_by_value_unless_it_is_listed_as_by_identity(cls: type) -> None:
    compares_by_value = cast(Any, cls).__dataclass_params__.eq
    assert compares_by_value is (qualified(cls) not in BY_IDENTITY), qualified(cls)


@pytest.mark.parametrize("cls", TYPES, ids=qualified)
def test_a_value_type_takes_its_fields_by_keyword_only_where_it_is_listed(cls: type) -> None:
    keyword_only = cast(Any, cls).__dataclass_params__.kw_only
    assert keyword_only is (qualified(cls) in KEYWORD_ONLY), qualified(cls)
