"""MK-005 names: plugin names are global and never reused, skill names are unique per plugin.

What is pinned here: the same plugin name in `core` and in `domain/x` is an error for each selected
plugin, also when only one of the two is selected, and a name that differs only in case is the same
name; a name in `retired.yaml` (at head, or at the base) is an error, matched ignoring case, and a
`retired.yaml` that could not be read adds nothing; two skills of one plugin with one name (ignoring
case) are one error, while the same skill name in two plugins is fine; a plugin that is not selected
is not judged; a plugin with no usable name is not judged for its name.

Mutants this module is written to catch: a case-sensitive comparison of plugin names, a check that
ignores `ctx.retired`, a check that judges only the selected plugins against each other, and a skill
comparison that is case-sensitive.
"""

from datetime import date
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakechecks import make_context
from tests.market.support.records import make_record, make_skill
from yakiire.market.area import RetiredEntry
from yakiire.market.checks import registry
from yakiire.market.checks.names import NamesCheck
from yakiire.market.ci_model import Check, RetiredLoad
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.report import CheckFinding, Severity

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

RETIRED_ON: Final = date(2026, 1, 15)


def _core(name: str = "demo", **changes: object) -> PluginRecord:
    return make_record(name=name, dir_name=name, path=f"plugins/core/{name}", **changes)


def _domain(name: str = "demo", area: str = "x", **changes: object) -> PluginRecord:
    return make_record(
        name=name,
        dir_name=name,
        tier=Tier.DOMAIN,
        area=area,
        path=f"plugins/domain/{area}/{name}",
        **changes,
    )


def _run(
    plugins: tuple[PluginRecord, ...],
    selected: tuple[PluginRecord, ...] | None = None,
    **changes: object,
) -> list[CheckFinding]:
    chosen = plugins if selected is None else selected
    return list(NamesCheck().run(make_context(plugins=plugins, selected=chosen, **changes)))


def _retired(name: str, replaced_by: str | None = None) -> RetiredLoad:
    return RetiredLoad((RetiredEntry(name, RETIRED_ON, "superseded", replaced_by),), None)


def _skills(*names: str, plugin: str = "plugins/core/demo") -> tuple[object, ...]:
    return tuple(make_skill(name=name, path=f"{plugin}/skills/{name}") for name in names)


# --- the check ----------------------------------------------------------------------------------


def test_the_check_is_mk_005_and_is_registered() -> None:
    check = NamesCheck()
    assert (check.id, check.name) == ("MK-005", "names")
    assert isinstance(check, Check)
    assert "MK-005" in {registered.id for registered in registry.all_checks()}


def test_unique_names_pass_and_a_plugin_is_not_its_own_duplicate() -> None:
    assert _run((_core("demo"), _core("other"), _domain("third"))) == []
    assert _run((_core("demo"),)) == []


# --- plugin names across tiers ------------------------------------------------------------------


def test_the_same_name_in_core_and_a_domain_area_is_an_error_for_each_selected_plugin() -> None:
    core, domain = _core(), _domain()
    found = _run((core, domain))
    assert [(item.path, item.plugin) for item in found] == [
        ("plugins/core/demo", "demo"),
        ("plugins/domain/x/demo", "demo"),
    ]
    assert "also the name of plugins/domain/x/demo" in found[0].message
    assert "also the name of plugins/core/demo" in found[1].message
    for item in found:
        assert item.id == "MK-005"
        assert item.severity is Severity.ERROR
        assert not item.skipped
        assert item.fix


def test_only_the_selected_plugin_is_reported_when_its_twin_is_not_selected() -> None:
    core, domain = _core(), _domain()
    found = _run((core, domain), selected=(domain,))
    assert [item.path for item in found] == ["plugins/domain/x/demo"]
    assert "also the name of plugins/core/demo" in found[0].message


def test_a_twin_in_the_unselected_part_of_the_tree_is_still_a_twin() -> None:
    newcomer = _domain("demo", area="y")
    found = _run((_core(), _domain("demo", area="x"), newcomer), selected=(newcomer,))
    assert len(found) == 1
    assert "plugins/core/demo, plugins/domain/x/demo" in found[0].message


def test_a_name_that_differs_only_in_case_is_the_same_name() -> None:
    upper = make_record(name="Demo", dir_name="Demo", path="plugins/core/Demo")
    found = _run((_core("demo"), upper))
    assert [item.path for item in found] == ["plugins/core/Demo", "plugins/core/demo"]
    assert "ignoring case" in found[0].message


def test_a_plugin_that_is_not_selected_is_not_judged() -> None:
    assert _run((_core(), _domain()), selected=()) == []


def test_plugins_with_no_usable_name_do_not_collide() -> None:
    nameless_a = make_record(name=None, dir_name="a", path="plugins/core/a")
    nameless_b = make_record(name=None, dir_name="b", path="plugins/core/b")
    assert _run((nameless_a, nameless_b)) == []
    assert _run((nameless_a, _core("a"))) == []


# --- retired names ------------------------------------------------------------------------------


def test_a_retired_name_is_an_error_that_says_when_and_what_replaced_it() -> None:
    found = _run((_core("demo"),), retired=_retired("demo", replaced_by="newer"))
    assert len(found) == 1
    assert found[0].message == (
        "plugin name demo was retired on 2026-01-15 and a retired name is never reused"
    )
    assert found[0].fix == "Use newer, which replaced it."
    assert found[0].path == "plugins/core/demo"


def test_a_retired_name_without_a_replacement_asks_for_a_new_name() -> None:
    found = _run((_core("demo"),), retired=_retired("demo"))
    assert found[0].fix == "Choose a name that was never used."


def test_a_retired_name_is_matched_ignoring_case() -> None:
    upper = make_record(name="Demo", dir_name="Demo", path="plugins/core/Demo")
    found = _run((upper,), retired=_retired("demo"))
    assert len(found) == 1
    assert "was retired on 2026-01-15" in found[0].message


def test_a_name_that_is_not_retired_passes() -> None:
    assert _run((_core("demo"),), retired=_retired("gone")) == []


def test_a_name_retired_at_the_base_cannot_be_freed_by_deleting_the_entry() -> None:
    found = _run((_core("demo"),), retired=RetiredLoad((), None), base_retired=_retired("demo"))
    assert len(found) == 1
    assert "was retired on 2026-01-15" in found[0].message


def test_a_retired_list_that_could_not_be_read_adds_no_name() -> None:
    broken = RetiredLoad((), "retired.yaml is not valid")
    assert _run((_core("demo"),), retired=broken, base_retired=broken) == []


def test_a_retired_name_of_a_plugin_that_is_not_selected_is_not_reported() -> None:
    assert _run((_core("demo"),), selected=(), retired=_retired("demo")) == []


# --- skill names --------------------------------------------------------------------------------


def test_two_skills_of_one_name_are_one_error_that_lists_the_folders() -> None:
    skills = _skills("a", "b")
    twin = make_skill(name="a", path="plugins/core/demo/skills/zeta")
    plugin = _core(skills=(*skills, twin))
    found = _run((plugin,))
    assert len(found) == 1
    assert found[0].path == "plugins/core/demo/skills/a"
    assert found[0].plugin == "demo"
    assert found[0].message == (
        "skill name a is used by 2 skill folders of this plugin (a, zeta); "
        "names are compared ignoring case"
    )


def test_skill_names_are_compared_ignoring_case() -> None:
    plugin = _core(
        skills=(
            make_skill(name="Review", path="plugins/core/demo/skills/Review"),
            make_skill(name="review", path="plugins/core/demo/skills/review"),
        )
    )
    found = _run((plugin,))
    assert len(found) == 1
    assert "used by 2 skill folders" in found[0].message


def test_three_skills_of_one_name_are_still_one_error() -> None:
    plugin = _core(
        skills=tuple(
            make_skill(name="a", path=f"plugins/core/demo/skills/{folder}")
            for folder in ("a", "b", "c")
        )
    )
    found = _run((plugin,))
    assert len(found) == 1
    assert "used by 3 skill folders" in found[0].message


def test_unique_skill_names_pass_and_two_plugins_may_share_a_skill_name() -> None:
    first = _core("demo", skills=_skills("a", "b"))
    second = _core("other", skills=_skills("a", "b", plugin="plugins/core/other"))
    assert _run((first, second)) == []


def test_skills_of_a_plugin_with_no_name_are_still_judged() -> None:
    twin = make_skill(name="a", path="plugins/core/demo/skills/b")
    plugin = make_record(name=None, dir_name="demo", skills=(*_skills("a"), twin))
    found = _run((plugin,))
    assert len(found) == 1
    assert found[0].plugin == "demo"


def test_every_kind_of_problem_of_one_plugin_is_reported() -> None:
    twin = make_skill(name="a", path="plugins/core/demo/skills/b")
    plugin = _core(skills=(*_skills("a"), twin))
    found = _run((plugin, _domain()), selected=(plugin,), retired=_retired("demo"))
    assert len(found) == 3
    assert sorted(item.message.split(" ")[0] for item in found) == ["plugin", "plugin", "skill"]
