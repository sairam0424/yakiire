"""Every value of the lint engine is a frozen, slotted dataclass.

The engine hands the same finding, outcome and result to the rules, the gate, the report and the
event sinks, so none of them may change it. This test walks the modules that define values
instead of listing instances, so a value added later is held to the same rule without a new test.
A value that holds a mapping or a function compares by identity; a plain value compares by value.
"""

import dataclasses
from types import ModuleType

import pytest

from yakiire.core.lint import models, registry, runner, suppress
from yakiire.core.lint.rules import common

MODULES: tuple[ModuleType, ...] = (models, registry, runner, suppress, common)

EXPECTED_VALUES = frozenset(
    {
        "models.Finding",
        "models.InternalError",
        "models.LintContext",
        "models.LintReport",
        "models.PluginFacts",
        "models.PluginRule",
        "models.Rule",
        "models.RuleOutcome",
        "models.RuleSpec",
        "models.SkillFacts",
        "models.SkillResult",
        "models.Summary",
        "models.Totals",
        "registry.Selection",
        "registry._Known",
        "runner.Job",
        "runner.RunOutput",
        "runner.RunPlan",
        "runner.Row",
        "suppress.IgnoreComment",
        "suppress.MalformedIgnore",
        "common.BodyLine",
    }
)

COMPARED_BY_IDENTITY = frozenset(
    {
        "models.Finding",
        "models.LintContext",
        "models.LintReport",
        "models.PluginFacts",
        "models.RuleOutcome",
        "models.RuleSpec",
        "models.SkillFacts",
        "models.SkillResult",
        "registry.Selection",
        "runner.RunPlan",
    }
)


def _label(cls: type) -> str:
    return f"{cls.__module__.rsplit('.', 1)[-1]}.{cls.__name__}"


def _value_classes() -> tuple[type, ...]:
    found = [
        value
        for module in MODULES
        for value in vars(module).values()
        if isinstance(value, type)
        and dataclasses.is_dataclass(value)
        and value.__module__ == module.__name__
    ]
    return tuple(sorted(found, key=_label))


def test_the_walk_finds_every_value_of_the_engine() -> None:
    labels = {_label(cls) for cls in _value_classes()}
    assert labels >= EXPECTED_VALUES


@pytest.mark.parametrize("cls", _value_classes(), ids=_label)
def test_a_value_is_a_frozen_dataclass(cls: type) -> None:
    assert vars(cls)["__dataclass_params__"].frozen is True


@pytest.mark.parametrize("cls", _value_classes(), ids=_label)
def test_a_value_compares_by_identity_only_where_it_holds_a_mapping_or_a_function(
    cls: type,
) -> None:
    compares_by_value = vars(cls)["__dataclass_params__"].eq
    assert compares_by_value is (_label(cls) not in COMPARED_BY_IDENTITY)


@pytest.mark.parametrize("cls", _value_classes(), ids=_label)
def test_a_value_is_slotted(cls: type) -> None:
    assert "__slots__" in vars(cls)
    assert "__dict__" not in dir(cls)
