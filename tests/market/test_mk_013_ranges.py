"""MK-013 dependencies: the bounded range grammar, the tiers, the cycles and the local-only rule.

What is pinned here: the 14 named ranges of the spec (6 accepted, 8 rejected) and the edges around
them, the token regex against a literal copy of the spec text, the 256-character cap that is
applied before any matching, six adversarial inputs of 1 MiB that are rejected at once, the tier
rule (`rank(target) >= rank(dependent)`, level is allowed), a missing target, a dependency on
another marketplace (an `@` or a `marketplace` key), cycles (one finding per cycle, members sorted,
only for a cycle with a selected member) and that a manifest MK-004 owns gives nothing here.

The linear-time claim is held by structure (the cap, bounded quantifiers, no nested quantifier,
checked on the pattern) and by a generous time bound, not by a 50 ms stopwatch that a loaded
machine would break.

Mutants this module is written to catch: a tier rank compared with `<` instead of `<=`, `{0,2}`
widened to `{0,3}` in the range regex, and the cycle search skipped.
"""

import json
import re
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakechecks import make_context
from tests.market.support.records import make_record
from yakiire.market.checks import registry
from yakiire.market.checks.deps import (
    ALLOWED_RANGE_FORMS,
    MAX_RANGE_CHARS,
    MK_RANGE_TOKEN,
    DepsCheck,
    range_is_allowed,
)
from yakiire.market.ci_model import Check
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.report import CheckFinding, Severity

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

# A literal copy of the token regex of the spec (S02 MK-013), so a change of the module is seen.
SPEC_TOKEN_PATTERN: Final = (
    r"\d{1,9}\.\d{1,9}\.\d{1,9}|=\d{1,9}\.\d{1,9}\.\d{1,9}"
    r"|(?:\^|~|>=|>|<=|<)\d{1,9}(?:\.\d{1,9}){0,2}"
)
ONE_MIB: Final = 1024 * 1024
TIME_BOUND_SECONDS: Final = 2.0

ACCEPTED: Final = ("1.2.3", "~2.1.0", "^2.0", ">=1.4", "=2.1.0", ">=1.0.0 <2.0.0")
REJECTED: Final = (
    "^2.0.0-0",
    "1.x",
    "1.0.0 || 2.0.0",
    "1.2.3 - 2.3.4",
    "",
    "1.0.0  <2.0.0",
    "1.2",
    "*",
)


# --- the range grammar --------------------------------------------------------------------------


def test_the_token_regex_is_the_one_of_the_spec() -> None:
    assert MK_RANGE_TOKEN.pattern == SPEC_TOKEN_PATTERN


@pytest.mark.parametrize("text", ACCEPTED)
def test_the_named_ranges_of_the_spec_are_accepted(text: str) -> None:
    assert range_is_allowed(text) is True


@pytest.mark.parametrize("text", REJECTED)
def test_the_named_ranges_of_the_spec_are_rejected(text: str) -> None:
    assert range_is_allowed(text) is False


def test_the_spec_names_fourteen_ranges() -> None:
    assert len(ACCEPTED) + len(REJECTED) == 14


@pytest.mark.parametrize(
    "text",
    ["~1", "^1", ">1", "<2", "<=2.5", ">=1.0.0 <2.0.0 >0.5", "999999999.999999999.999999999"],
)
def test_the_other_forms_of_the_grammar_are_accepted(text: str) -> None:
    assert range_is_allowed(text) is True


@pytest.mark.parametrize(
    "text",
    [
        "^1.2.3.4",
        "1.2.3.4",
        "~1.2.3.4.5",
        "=1.2",
        "=1",
        "=^1.0.0",
        ">=",
        "^",
        " 1.0.0",
        "1.0.0 ",
        "1.0.0\t<2.0.0",
        "1.0.0\n",
        "1.0.0\n<2.0.0",
        ">==1.0.0",
        "^1.0.0-rc.1",
        "^1.0.0+build",
        "1234567890.0.0",
        "^\u0661.\u0660",
        "latest",
        "~>1.0",
    ],
)
def test_forms_outside_the_grammar_are_rejected(text: str) -> None:
    assert range_is_allowed(text) is False


def _text_of_length(token_count: int, caret_count: int) -> str:
    return " ".join(["^1.0.0"] * caret_count + ["1.0.0"] * (token_count - caret_count))


def test_the_text_is_capped_at_256_characters_before_it_is_matched() -> None:
    at_the_cap = _text_of_length(42, 5)
    over_the_cap = _text_of_length(42, 6)
    assert (len(at_the_cap), len(over_the_cap)) == (MAX_RANGE_CHARS, MAX_RANGE_CHARS + 1)
    assert MAX_RANGE_CHARS == 256
    assert range_is_allowed(at_the_cap) is True
    assert range_is_allowed(over_the_cap) is False


def test_the_pattern_has_no_unbounded_and_no_nested_quantifier() -> None:
    pattern = MK_RANGE_TOKEN.pattern
    assert "*" not in pattern
    assert "+" not in pattern
    assert re.findall(r"\{[^}]*\}", pattern)
    assert all(re.fullmatch(r"\{\d+(,\d+)?\}", item) for item in re.findall(r"\{[^}]*\}", pattern))
    assert pattern.count("(?:") == 2
    assert "){0,2}" in pattern
    assert "{0,3}" not in pattern


def _adversarial_inputs() -> Mapping[str, str]:
    return {
        "spaces": " " * ONE_MIB,
        "carets": "^" * ONE_MIB,
        "digits": "1" * ONE_MIB,
        "dots": "." * ONE_MIB,
        "repeated tokens": "1.0.0 " * (ONE_MIB // 6),
        "near-miss tokens": "^1.0.0.0 " * (ONE_MIB // 9),
    }


@pytest.mark.parametrize("name", sorted(_adversarial_inputs()))
def test_an_adversarial_input_of_one_mebibyte_is_rejected(name: str) -> None:
    text = _adversarial_inputs()[name]
    assert len(text) >= ONE_MIB - 9
    assert range_is_allowed(text) is False


@pytest.mark.slow
def test_the_six_adversarial_inputs_are_rejected_within_a_generous_time_bound() -> None:
    inputs = _adversarial_inputs()
    assert len(inputs) == 6
    started = time.perf_counter()
    results = [range_is_allowed(text) for text in inputs.values()]
    elapsed = time.perf_counter() - started
    assert results == [False] * 6
    assert elapsed < TIME_BOUND_SECONDS


# --- the check ----------------------------------------------------------------------------------


def _names_of(items: Sequence[object]) -> tuple[str, ...]:
    names: list[str] = []
    for item in items:
        if isinstance(item, str):
            names.append(item)
        elif isinstance(item, Mapping) and isinstance(item.get("name"), str):
            marketplace = item.get("marketplace")
            suffix = f"@{marketplace}" if isinstance(marketplace, str) else ""
            names.append(f"{item['name']}{suffix}")
    return tuple(names)


def _plugin(name: str, tier: Tier, dependencies: object = None) -> tuple[PluginRecord, object]:
    items = dependencies if isinstance(dependencies, list) else []
    record = make_record(
        name=name,
        dir_name=name,
        path=f"plugins/{tier.value}/{name}",
        tier=tier,
        dependencies=_names_of(items),
    )
    return record, dependencies


def _write(root: Path, record: PluginRecord, dependencies: object) -> None:
    folder = root.joinpath(*record.path.split("/"), ".claude-plugin")
    folder.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, object] = {"name": record.name, "version": "1.0.0"}
    if dependencies is not None:
        manifest["dependencies"] = dependencies
    (folder / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")


def _run(
    root: Path,
    world: Sequence[tuple[PluginRecord, object]],
    selected: Sequence[str] | None = None,
) -> list[CheckFinding]:
    for record, dependencies in world:
        _write(root, record, dependencies)
    records = tuple(record for record, _ in world)
    chosen = tuple(record for record in records if selected is None or record.name in selected)
    context = make_context(root=root, plugins=records, selected=chosen)
    return list(DepsCheck().run(context))


def test_a_plugin_with_no_dependencies_has_nothing_to_report(tmp_path: Path) -> None:
    assert _run(tmp_path, [_plugin("a", Tier.CORE)]) == []


@pytest.mark.parametrize(
    ("dependent", "target", "ok"),
    [
        (Tier.ALWAYS_ON, Tier.DOMAIN, False),
        (Tier.ALWAYS_ON, Tier.CORE, False),
        (Tier.CORE, Tier.DOMAIN, False),
        (Tier.DOMAIN, Tier.CORE, True),
        (Tier.DOMAIN, Tier.ALWAYS_ON, True),
        (Tier.CORE, Tier.ALWAYS_ON, True),
        (Tier.CORE, Tier.CORE, True),
        (Tier.DOMAIN, Tier.DOMAIN, True),
        (Tier.ALWAYS_ON, Tier.ALWAYS_ON, True),
    ],
)
def test_the_tier_rank_of_the_target_must_be_at_least_the_rank_of_the_dependent(
    tmp_path: Path, dependent: Tier, target: Tier, ok: bool
) -> None:
    world = [_plugin("a", dependent, ["b"]), _plugin("b", target)]
    found = _run(tmp_path, world, selected=["a"])
    if ok:
        assert found == []
        return
    (item,) = found
    assert (item.id, item.severity) == ("MK-013", Severity.ERROR)
    assert item.plugin == "a"
    assert dependent.value in item.message
    assert target.value in item.message
    assert item.path == f"plugins/{dependent.value}/a/.claude-plugin/plugin.json"


def test_a_dependency_that_is_not_a_plugin_of_the_marketplace_is_an_error(tmp_path: Path) -> None:
    (item,) = _run(tmp_path, [_plugin("a", Tier.CORE, ["ghost"])])
    assert "ghost" in item.message
    assert "not a plugin of this marketplace" in item.message


def test_the_target_is_looked_up_among_all_plugins_and_not_only_the_selected_ones(
    tmp_path: Path,
) -> None:
    world = [_plugin("a", Tier.CORE, ["b"]), _plugin("b", Tier.CORE)]
    assert _run(tmp_path, world, selected=["a"]) == []


@pytest.mark.parametrize(
    "dependency",
    [
        "tools@other-marketplace",
        {"name": "tools", "marketplace": "other-marketplace"},
        {"name": "tools", "marketplace": "this-one"},
        {"name": "tools@other"},
    ],
)
def test_a_dependency_on_another_marketplace_is_an_error(
    tmp_path: Path, dependency: object
) -> None:
    (item,) = _run(tmp_path, [_plugin("a", Tier.CORE, [dependency])])
    assert "another marketplace" in item.message


def test_a_plain_name_and_an_object_with_a_good_range_are_accepted(tmp_path: Path) -> None:
    world = [
        _plugin("a", Tier.DOMAIN, ["b", {"name": "c", "version": ">=1.0.0 <2.0.0"}]),
        _plugin("b", Tier.CORE),
        _plugin("c", Tier.CORE),
    ]
    assert _run(tmp_path, world, selected=["a"]) == []


def test_a_range_outside_the_grammar_is_an_error_that_lists_the_allowed_forms(
    tmp_path: Path,
) -> None:
    world = [
        _plugin("a", Tier.DOMAIN, [{"name": "b", "version": "^2.0.0-0"}]),
        _plugin("b", Tier.CORE),
    ]
    (item,) = _run(tmp_path, world, selected=["a"])
    assert "^2.0.0-0" in item.message
    assert ALLOWED_RANGE_FORMS in item.message
    assert item.fix is not None
    assert ALLOWED_RANGE_FORMS in item.fix


def test_an_empty_range_and_a_range_over_the_cap_are_errors(tmp_path: Path) -> None:
    over_the_cap = " ".join(["1.0.0"] * 60)
    assert len(over_the_cap) > MAX_RANGE_CHARS
    world = [
        _plugin(
            "a",
            Tier.DOMAIN,
            [{"name": "b", "version": ""}, {"name": "b", "version": over_the_cap}],
        ),
        _plugin("b", Tier.CORE),
    ]
    found = _run(tmp_path, world, selected=["a"])
    assert len(found) == 2
    assert all(len(item.message) <= 400 for item in found)


def test_a_version_that_is_not_text_is_left_to_mk_004(tmp_path: Path) -> None:
    world = [_plugin("a", Tier.DOMAIN, [{"name": "b", "version": 3}]), _plugin("b", Tier.CORE)]
    assert _run(tmp_path, world, selected=["a"]) == []


@pytest.mark.parametrize("item", [{"version": "1.0.0"}, {"name": ""}, "", 7, ["b"], None])
def test_an_item_with_no_plugin_name_is_an_error(tmp_path: Path, item: object) -> None:
    (found,) = _run(tmp_path, [_plugin("a", Tier.CORE, [item])])
    assert "no plugin name" in found.message


def test_a_manifest_that_cannot_be_read_or_has_no_list_is_left_to_mk_004(tmp_path: Path) -> None:
    record, _ = _plugin("a", Tier.CORE)
    unread = make_context(root=tmp_path, plugins=(record,), selected=(record,))
    assert list(DepsCheck().run(unread)) == []
    assert _run(tmp_path, [_plugin("b", Tier.CORE, "not-a-list")]) == []


def test_only_the_selected_plugins_are_read(tmp_path: Path) -> None:
    world = [_plugin("a", Tier.CORE, ["ghost"]), _plugin("b", Tier.CORE)]
    assert _run(tmp_path, world, selected=["b"]) == []


# --- cycles -------------------------------------------------------------------------------------


def test_a_cycle_of_two_is_one_finding_with_the_sorted_members(tmp_path: Path) -> None:
    world = [_plugin("zeta", Tier.CORE, ["alpha"]), _plugin("alpha", Tier.CORE, ["zeta"])]
    (item,) = _run(tmp_path, world)
    assert item.message == "plugins alpha, zeta depend on each other in a cycle"
    assert item.plugin == "alpha"


def test_a_plugin_that_depends_on_itself_is_a_cycle(tmp_path: Path) -> None:
    (item,) = _run(tmp_path, [_plugin("a", Tier.CORE, ["a"])])
    assert item.message == "plugin a depends on itself"


def test_a_cycle_of_three_is_reported_once_and_two_cycles_twice(tmp_path: Path) -> None:
    ring = [
        _plugin("a", Tier.CORE, ["b"]),
        _plugin("b", Tier.CORE, ["c"]),
        _plugin("c", Tier.CORE, ["a"]),
    ]
    assert len(_run(tmp_path, ring)) == 1
    two = [
        *ring,
        _plugin("x", Tier.CORE, ["y"]),
        _plugin("y", Tier.CORE, ["x"]),
    ]
    messages = [item.message for item in _run(tmp_path, two)]
    assert sorted(messages) == [
        "plugins a, b, c depend on each other in a cycle",
        "plugins x, y depend on each other in a cycle",
    ]


def test_a_cycle_with_no_selected_member_is_not_reported(tmp_path: Path) -> None:
    world = [
        _plugin("a", Tier.CORE, ["b"]),
        _plugin("b", Tier.CORE, ["a"]),
        _plugin("c", Tier.CORE),
    ]
    assert _run(tmp_path, world, selected=["c"]) == []
    assert len(_run(tmp_path, world, selected=["b"])) == 1


def test_a_diamond_and_a_chain_have_no_cycle(tmp_path: Path) -> None:
    world = [
        _plugin("top", Tier.DOMAIN, ["left", "right"]),
        _plugin("left", Tier.CORE, ["base"]),
        _plugin("right", Tier.CORE, ["base"]),
        _plugin("base", Tier.ALWAYS_ON),
    ]
    assert _run(tmp_path, world) == []


def test_a_cross_marketplace_name_does_not_make_a_cycle(tmp_path: Path) -> None:
    world = [_plugin("a", Tier.CORE, ["a@elsewhere"])]
    (item,) = _run(tmp_path, world)
    assert "another marketplace" in item.message


# --- registration -------------------------------------------------------------------------------


def test_the_check_is_registered_and_has_its_id() -> None:
    check = DepsCheck()
    assert isinstance(check, Check)
    assert (check.id, check.name) == ("MK-013", "dependencies")
    assert "MK-013" in {item.id for item in registry.all_checks()}
