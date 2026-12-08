"""How the source calls a regex is read from its syntax tree, call by call (IC-16, lead decision).

Contract text (plan, IC-16) and the lead's reading of it:

    "IC-16 ... ratio tests (4x input under 8x time) for every regex constant of both lanes on
    b_inputs(20000) and b_inputs(100000) ..."

    The lead reads "every regex constant" as: each constant is timed the way the source calls it.
    A regex that is quadratic when it is scanned for from every start (`finditer`, or a `search`
    that fails) is linear when it is asked once, anchored at one fixed position (`match`), and that
    is how production calls six of the constants. The way of calling is therefore derived from the
    source by an AST scan: the method (match, fullmatch, search, finditer, findall, sub, split), and
    whether the call passes a start offset. A constant that is only aliased, passed on, iterated or
    read is `indirect` and is timed the conservative way, with `finditer`.

These tests time nothing. They hold the reading of one call site (what is a use, what is not, what
cannot be resolved) with small sources written here, so a change of the scan shows at once. The
real source is held to a table by test_ratio_tripwire.
"""

import ast
import re
from functools import cache
from types import ModuleType

import pytest

from tests.contracts.usage_b import (
    CALL_METHODS,
    INDIRECT,
    OFFSET_MARK,
    merge_usage,
    split_key,
    usage_changes,
    usage_in_tree,
)

PATTERN_A = re.compile("alpha")
PATTERN_B = re.compile("beta")
FOREIGN = re.compile("foreign")


def derive(source: str, **namespace: object) -> dict[str, tuple[str, ...]]:
    """The ways `source` calls the patterns of `namespace`, by the name each is held under."""
    labels = {id(value): name for name, value in namespace.items() if isinstance(value, re.Pattern)}
    return dict(usage_in_tree(ast.parse(source), namespace, labels))


# --- one call, one key ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("call", "key"),
    [
        ("A.match(t)", "match"),
        ("A.fullmatch(t)", "fullmatch"),
        ("A.search(t)", "search"),
        ("A.finditer(t)", "finditer"),
        ("A.findall(t)", "findall"),
        ("A.sub('', t)", "sub"),
        ("A.split(t)", "split"),
    ],
)
def test_each_of_the_seven_methods_gives_its_own_key(call: str, key: str) -> None:
    assert derive(f"def f(t):\n    return {call}\n", A=PATTERN_A) == {"A": (key,)}


def test_the_seven_methods_are_the_ones_of_the_lead() -> None:
    assert CALL_METHODS == ("match", "fullmatch", "search", "finditer", "findall", "sub", "split")


@pytest.mark.parametrize(
    ("call", "key"),
    [
        ("A.match(t, 3)", "match@offset"),
        ("A.fullmatch(t, 3)", "fullmatch@offset"),
        ("A.search(t, 3, 9)", "search@offset"),
        ("A.finditer(t, 2)", "finditer@offset"),
        ("A.findall(t, 2)", "findall@offset"),
        ("A.match(t, pos=3)", "match@offset"),
        ("A.search(t, endpos=9)", "search@offset"),
    ],
)
def test_a_start_offset_in_the_call_is_part_of_the_key(call: str, key: str) -> None:
    assert derive(f"def f(t):\n    return {call}\n", A=PATTERN_A) == {"A": (key,)}


@pytest.mark.parametrize("call", ["A.sub('', t, 2)", "A.sub('', t, count=2)", "A.split(t, 1)"])
def test_a_count_or_a_split_limit_is_not_a_start_offset(call: str) -> None:
    keys = derive(f"def f(t):\n    return {call}\n", A=PATTERN_A)["A"]
    assert all(OFFSET_MARK not in key for key in keys)


def test_a_constant_called_in_several_ways_has_each_key_once_in_order() -> None:
    source = (
        "def f(t):\n"
        "    return A.search(t), A.match(t, 1), A.search(t), A.match(t, 4), A.finditer(t)\n"
    )
    assert derive(source, A=PATTERN_A) == {"A": ("finditer", "match@offset", "search")}


def test_a_call_in_a_nested_function_a_lambda_a_comprehension_and_a_class_is_found() -> None:
    source = (
        "def outer(items):\n"
        "    def inner(t):\n"
        "        return A.fullmatch(t)\n"
        "    return [B.search(i) for i in items], lambda t: A.split(t)\n"
        "class Holder:\n"
        "    def method(self, t):\n"
        "        return B.findall(t)\n"
    )
    assert derive(source, A=PATTERN_A, B=PATTERN_B) == {
        "A": ("fullmatch", "split"),
        "B": ("findall", "search"),
    }


def test_the_arguments_of_a_call_are_searched_too() -> None:
    source = "def f(t):\n    return A.match(B.search(t).group(), 1)\n"
    assert derive(source, A=PATTERN_A, B=PATTERN_B) == {
        "A": ("match@offset",),
        "B": ("search",),
    }


def test_the_keyword_arguments_of_a_call_are_searched_too() -> None:
    source = "def f(t):\n    return A.match(t, pos=B.search(t).end())\n"
    assert derive(source, A=PATTERN_A, B=PATTERN_B) == {
        "A": ("match@offset",),
        "B": ("search",),
    }


# --- what a name can stand for --------------------------------------------------------------------


def module_holding(**attributes: object) -> ModuleType:
    """A module that has `attributes`, as another module of the lanes has its patterns."""
    module = ModuleType("other")
    module.__dict__.update(attributes)
    return module


def test_a_pattern_of_another_module_is_found_through_the_module_name() -> None:
    labels = {id(PATTERN_A): "A"}
    found = usage_in_tree(
        ast.parse("def f(t):\n    return other.A.match(t)\n"),
        {"other": module_holding(A=PATTERN_A)},
        labels,
    )
    assert dict(found) == {"A": ("match",)}


def test_an_attribute_of_something_that_is_not_a_module_is_not_followed() -> None:
    class Holder:
        A = PATTERN_A

    labels = {id(PATTERN_A): "A"}
    found = usage_in_tree(
        ast.parse("def f(t):\n    return holder.A.match(t)\n"), {"holder": Holder()}, labels
    )
    assert dict(found) == {}


def test_a_function_that_builds_the_pattern_once_is_followed_when_it_takes_no_argument() -> None:
    @cache
    def factory() -> re.Pattern[str]:
        return PATTERN_A

    source = "def f(t):\n    return factory().fullmatch(t)\n"
    labels = {id(PATTERN_A): "A"}
    found = usage_in_tree(ast.parse(source), {"factory": factory}, labels)
    assert dict(found) == {"A": ("fullmatch",)}


def test_a_cached_function_called_with_constants_is_followed_and_indexed() -> None:
    @cache
    def compiled(name: str) -> tuple[re.Pattern[str], ...]:
        return (PATTERN_A, PATTERN_B)

    source = "def f(t):\n    return compiled('x')[1].search(t), compiled('x')[0].finditer(t)\n"
    labels = {id(PATTERN_A): "A", id(PATTERN_B): "B"}
    found = usage_in_tree(ast.parse(source), {"compiled": compiled}, labels)
    assert dict(found) == {"A": ("finditer",), "B": ("search",)}


def test_a_function_that_is_not_cached_is_never_called_by_the_scan() -> None:
    calls: list[str] = []

    def plain() -> re.Pattern[str]:
        calls.append("called")
        return PATTERN_A

    labels = {id(PATTERN_A): "A"}
    found = usage_in_tree(
        ast.parse("def f(t):\n    return plain().match(t)\n"), {"plain": plain}, labels
    )
    assert calls == []
    assert dict(found) == {}


def test_a_cached_function_called_with_a_name_or_a_keyword_is_not_followed() -> None:
    @cache
    def compiled(name: str, extra: str = "") -> tuple[re.Pattern[str], ...]:
        return (PATTERN_A,)

    labels = {id(PATTERN_A): "A"}
    namespace = {"compiled": compiled}
    for call in ("compiled(name)[0]", "compiled('x', extra='y')[0]", "compiled('x', name)[0]"):
        source = f"def f(t, name):\n    return {call}.match(t)\n"
        assert dict(usage_in_tree(ast.parse(source), namespace, labels)) == {}, call


def test_a_cached_function_called_with_several_constants_is_followed() -> None:
    @cache
    def compiled(name: str, extra: str) -> tuple[re.Pattern[str], ...]:
        return (PATTERN_A,)

    labels = {id(PATTERN_A): "A"}
    source = "def f(t):\n    return compiled('x', 'y')[0].match(t)\n"
    found = usage_in_tree(ast.parse(source), {"compiled": compiled}, labels)
    assert dict(found) == {"A": ("match",)}


def test_a_pattern_that_is_not_among_the_labels_is_ignored() -> None:
    labels = {id(PATTERN_A): "A"}
    found = usage_in_tree(
        ast.parse("def f(t):\n    return F.match(t), A.match(t)\n"),
        {"F": FOREIGN, "A": PATTERN_A},
        labels,
    )
    assert dict(found) == {"A": ("match",)}


def test_a_name_the_namespace_does_not_hold_is_ignored() -> None:
    assert derive("def f(t):\n    return NOWHERE.match(t)\n", A=PATTERN_A) == {}


# --- subscripts -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("index", "expected"),
    [
        (0, {"A": ("match",)}),
        (1, {"B": ("match",)}),
        (-1, {"B": ("match",)}),
        (-2, {"A": ("match",)}),
    ],
)
def test_a_constant_index_into_a_tuple_picks_one_pattern(
    index: int, expected: dict[str, tuple[str, ...]]
) -> None:
    labels = {id(PATTERN_A): "A", id(PATTERN_B): "B"}
    source = f"def f(t):\n    return TABLE[{index}].match(t)\n"
    found = usage_in_tree(ast.parse(source), {"TABLE": (PATTERN_A, PATTERN_B)}, labels)
    assert dict(found) == expected


@pytest.mark.parametrize("index", [2, -3])
def test_an_index_outside_the_tuple_is_not_resolved_and_the_table_is_then_read_whole(
    index: int,
) -> None:
    labels = {id(PATTERN_A): "A", id(PATTERN_B): "B"}
    source = f"def f(t):\n    return TABLE[{index}].match(t)\n"
    found = usage_in_tree(ast.parse(source), {"TABLE": (PATTERN_A, PATTERN_B)}, labels)
    assert dict(found) == {"A": (INDIRECT,), "B": (INDIRECT,)}


def test_a_constant_key_into_a_mapping_picks_one_pattern() -> None:
    labels = {id(PATTERN_A): "A", id(PATTERN_B): "B"}
    table = {"first": PATTERN_A, "second": PATTERN_B}
    found = usage_in_tree(
        ast.parse("def f(t):\n    return TABLE['second'].fullmatch(t)\n"), {"TABLE": table}, labels
    )
    assert dict(found) == {"B": ("fullmatch",)}
    missing = usage_in_tree(
        ast.parse("def f(t):\n    return TABLE['third'].fullmatch(t)\n"), {"TABLE": table}, labels
    )
    assert dict(missing) == {"A": (INDIRECT,), "B": (INDIRECT,)}


def test_a_name_as_the_index_reads_the_table_whole() -> None:
    labels = {id(PATTERN_A): "A", id(PATTERN_B): "B"}
    found = usage_in_tree(
        ast.parse("def f(t, i):\n    return TABLE[i].match(t)\n"),
        {"TABLE": (PATTERN_A, PATTERN_B)},
        labels,
    )
    assert dict(found) == {"A": (INDIRECT,), "B": (INDIRECT,)}


# --- every other way of mentioning a pattern is indirect ------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        "def f(t):\n    p = A\n    return p.match(t)\n",
        "def f(t):\n    return helper(A)\n",
        "def f(t):\n    return helper(pattern=A)\n",
        "def f(t):\n    return A.pattern\n",
        "def f(t):\n    return A.subn('', t)\n",
        "def f(t):\n    return A.scanner(t)\n",
        "def f(t):\n    return [A.match] \n",
        "def f(t):\n    return map(A.match, t)\n",
        "def f(t):\n    return (A, 1)\n",
    ],
)
def test_a_pattern_that_is_aliased_passed_or_read_is_indirect(source: str) -> None:
    assert derive(source, A=PATTERN_A) == {"A": (INDIRECT,)}


def test_a_container_that_is_iterated_makes_each_pattern_in_it_indirect() -> None:
    source = "def f(t):\n    return [p.match(t) for p in TABLE]\n"
    labels = {id(PATTERN_A): "A", id(PATTERN_B): "B"}
    found = usage_in_tree(ast.parse(source), {"TABLE": [PATTERN_A, (PATTERN_B,)]}, labels)
    assert dict(found) == {"A": (INDIRECT,), "B": (INDIRECT,)}


def test_the_patterns_in_a_set_and_in_the_values_of_a_mapping_are_found_in_a_container() -> None:
    labels = {id(PATTERN_A): "A", id(PATTERN_B): "B"}
    source = "def f(t):\n    return list(TABLE)\n"
    found = usage_in_tree(
        ast.parse(source), {"TABLE": {"k": frozenset({PATTERN_A}), "j": {PATTERN_B}}}, labels
    )
    assert dict(found) == {"A": (INDIRECT,), "B": (INDIRECT,)}


def test_a_direct_call_and_another_way_of_use_give_both_keys() -> None:
    source = "def f(t):\n    return A.match(t), helper(A)\n"
    assert derive(source, A=PATTERN_A) == {"A": (INDIRECT, "match")}


def test_a_call_that_is_a_use_of_the_name_is_not_also_indirect() -> None:
    assert derive("def f(t):\n    return A.match(t)\n", A=PATTERN_A) == {"A": ("match",)}


# --- what is not a use ----------------------------------------------------------------------------


def test_the_definition_of_a_pattern_is_not_a_use() -> None:
    assert derive("A = re.compile('alpha')\nB: Final = re.compile('beta')\n", A=PATTERN_A) == {}


def test_a_module_level_name_for_a_pattern_is_not_a_use_and_its_calls_count_for_the_pattern() -> (
    None
):
    source = "ALIAS = A\nTYPED: Final = A\ndef f(t):\n    return ALIAS.match(t), TYPED.search(t)\n"
    assert derive(source, A=PATTERN_A, ALIAS=PATTERN_A, TYPED=PATTERN_A) == {
        "TYPED": ("match", "search")
    }


def test_a_module_level_name_for_a_pattern_in_another_module_is_not_a_use() -> None:
    labels = {id(PATTERN_A): "A"}
    namespace = {"other": module_holding(A=PATTERN_A), "ALIAS": PATTERN_A}
    found = usage_in_tree(ast.parse("ALIAS = other.A\n"), namespace, labels)
    assert dict(found) == {}


def test_a_module_level_name_made_by_a_cached_call_or_an_index_is_not_a_use() -> None:
    @cache
    def factory() -> re.Pattern[str]:
        return PATTERN_A

    labels = {id(PATTERN_A): "A"}
    source = "BUILT = factory()\nPICKED = TABLE[0]\nSEEN: Final = TABLE[-1]\n"
    namespace = {"factory": factory, "TABLE": (PATTERN_A, PATTERN_A)}
    assert dict(usage_in_tree(ast.parse(source), namespace, labels)) == {}


def test_an_annotation_without_a_value_at_module_level_is_not_a_use() -> None:
    assert derive("A: Pattern\n", A=PATTERN_A) == {}


def test_a_name_for_a_pattern_made_inside_a_function_is_a_use() -> None:
    source = "def f(t):\n    local = A\n    return local\n"
    assert derive(source, A=PATTERN_A) == {"A": (INDIRECT,)}


def test_a_new_table_of_patterns_at_module_level_is_indirect() -> None:
    assert derive("TABLE = (A, B)\n", A=PATTERN_A, B=PATTERN_B) == {
        "A": (INDIRECT,),
        "B": (INDIRECT,),
    }
    assert derive("TABLE = [A]\n", A=PATTERN_A) == {"A": (INDIRECT,)}


def test_a_name_that_is_assigned_inside_a_function_is_not_a_use() -> None:
    assert derive("def f(t):\n    A = 1\n    for B in t:\n        pass\n", A=PATTERN_A) == {}


def test_a_name_that_is_deleted_is_not_a_use() -> None:
    assert derive("def f():\n    del A\n", A=PATTERN_A) == {}


def test_a_text_as_the_index_of_a_tuple_or_a_list_is_not_resolved_and_not_a_crash() -> None:
    labels = {id(PATTERN_A): "A", id(PATTERN_B): "B"}
    for table in ((PATTERN_A, PATTERN_B), [PATTERN_A, PATTERN_B]):
        found = usage_in_tree(
            ast.parse("def f(t):\n    return TABLE['x'].match(t)\n"), {"TABLE": table}, labels
        )
        assert dict(found) == {"A": (INDIRECT,), "B": (INDIRECT,)}


def test_a_name_in_an_import_is_not_a_use() -> None:
    assert derive("from m import A\nimport A as B\n", A=PATTERN_A, B=PATTERN_B) == {}


# --- putting the modules together -----------------------------------------------------------------


def test_the_ways_of_all_modules_are_joined_sorted_and_without_repeats() -> None:
    joined = merge_usage(
        [{"a": ("match",)}, {"a": ("search", "match"), "b": ("sub",)}], ["a", "b", "c"]
    )
    assert dict(joined) == {"a": ("match", "search"), "b": ("sub",), "c": (INDIRECT,)}


def test_a_pattern_no_module_mentions_is_indirect() -> None:
    assert dict(merge_usage([], ["only"])) == {"only": (INDIRECT,)}


def test_the_labels_decide_which_patterns_are_in_the_result() -> None:
    assert dict(merge_usage([{"stray": ("match",)}], ["a"])) == {"a": (INDIRECT,)}


# --- keys -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("match", ("match", False)),
        ("match@offset", ("match", True)),
        ("finditer@offset", ("finditer", True)),
        (INDIRECT, (INDIRECT, False)),
    ],
)
def test_a_key_splits_into_the_method_and_the_offset(key: str, expected: tuple[str, bool]) -> None:
    assert split_key(key) == expected


def test_the_mark_of_an_offset_is_what_the_keys_above_use() -> None:
    assert OFFSET_MARK == "@offset"
    assert INDIRECT == "indirect"


# --- the tripwire compares a table with what the source says --------------------------------------


def test_a_table_that_matches_the_source_has_no_changes() -> None:
    table = {"a": ("match",), "b": (INDIRECT,)}
    assert usage_changes(table, dict(table)) == {}


def test_a_constant_that_gains_a_way_of_being_called_is_a_change_with_both_sides() -> None:
    changes = usage_changes({"a": ("match",)}, {"a": ("match", "search")})
    assert changes == {"a": (("match",), ("match", "search"))}


def test_a_method_that_is_swapped_for_another_is_a_change() -> None:
    changes = usage_changes({"a": ("match",), "b": ("sub",)}, {"a": ("search",), "b": ("sub",)})
    assert changes == {"a": (("match",), ("search",))}


def test_a_start_offset_that_is_added_or_dropped_is_a_change() -> None:
    assert usage_changes({"a": ("match",)}, {"a": ("match@offset",)}) == {
        "a": (("match",), ("match@offset",))
    }
    assert usage_changes({"a": ("match@offset",)}, {"a": ("match",)}) == {
        "a": (("match@offset",), ("match",))
    }


def test_a_constant_the_table_does_not_know_and_one_the_source_lost_are_changes() -> None:
    changes = usage_changes({"gone": ("match",)}, {"new": ("search",)})
    assert changes == {"gone": (("match",), ()), "new": ((), ("search",))}
