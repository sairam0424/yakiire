"""How the source of the two lanes calls each regex it holds, read from its syntax tree (IC-16).

The plan's IC-16 says "every regex constant"; the lead reads it as: each constant is timed the way
the source calls it. A regex that is quadratic when it is scanned for from every start (`finditer`,
or a `search` that fails) is linear when it is asked once, anchored at one fixed position
(`match`), and that is how the source calls six of them. So the way of calling is derived from the
source, not assumed.

A call is named by a key: the method (`match`, `fullmatch`, `search`, `finditer`, `findall`, `sub`,
`split`), followed by `@offset` when the call passes a start offset (`pos` or `endpos`). Any other
mention of a pattern, in a function, is `indirect`: it is aliased, passed on, read for its source,
or taken out of a table that is iterated, and the way it is then called cannot be followed. A
module-level name for a pattern that already exists (`HTML_IGNORE_TAIL = IGNORE_TAIL_RE`) is no
mention: its calls are found by the pattern itself, since names are resolved to the objects they
hold in the module.

`usage_in_tree` reads one module: its tree, the namespace its names resolve in (`vars(module)`),
and the label of each pattern by `id`. A name resolves through the namespace; an attribute only of a
module; a subscript only with a constant index of a tuple, a list or a mapping that holds the
index; a call only of a function that is cached (so the scan builds nothing by calling it) with
constant arguments. Anything else is unresolved and its parts are read on their own.
"""

import ast
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from types import ModuleType
from typing import Final

CALL_METHODS: Final = ("match", "fullmatch", "search", "finditer", "findall", "sub", "split")
OFFSET_METHODS: Final = frozenset({"match", "fullmatch", "search", "finditer", "findall"})
OFFSET_KEYWORDS: Final = frozenset({"pos", "endpos"})
OFFSET_ARGUMENTS: Final = 2  # `match(text, pos)`: the text and a start offset
OFFSET_MARK: Final = "@offset"
INDIRECT: Final = "indirect"

type Usage = Mapping[str, tuple[str, ...]]

_MISSING: Final = object()


@dataclass(frozen=True, slots=True, eq=False)
class _Scope:
    """What names resolve to in one module and the label of each pattern, by `id`."""

    namespace: Mapping[str, object]
    labels: Mapping[int, str]


def split_key(key: str) -> tuple[str, bool]:
    """The method of a key and whether the call passes a start offset."""
    method, mark, _ = key.partition(OFFSET_MARK)
    return method, bool(mark)


def _key(call: ast.Call, method: str) -> str:
    passes_offset = method in OFFSET_METHODS and (
        len(call.args) >= OFFSET_ARGUMENTS
        or any(keyword.arg in OFFSET_KEYWORDS for keyword in call.keywords)
    )
    return f"{method}{OFFSET_MARK}" if passes_offset else method


# --- what an expression stands for ----------------------------------------------------------------


def _resolve(node: ast.expr, namespace: Mapping[str, object]) -> object:
    """The object an expression of names, attributes, subscripts and calls stands for, or none."""
    if isinstance(node, ast.Name):
        return namespace.get(node.id, _MISSING)
    if isinstance(node, ast.Attribute):
        base = _resolve(node.value, namespace)
        return getattr(base, node.attr, _MISSING) if isinstance(base, ModuleType) else _MISSING
    if isinstance(node, ast.Subscript):
        return _indexed(_resolve(node.value, namespace), node.slice)
    if isinstance(node, ast.Call):
        return _built(node, namespace)
    return _MISSING


def _constant_of(node: ast.expr) -> object:
    """The value of a constant written in the source (a minus sign included), or `_MISSING`."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        operand = node.operand
        if isinstance(operand, ast.Constant) and isinstance(operand.value, int):
            return -operand.value
    return _MISSING


def _indexed(base: object, index: ast.expr) -> object:
    value = _constant_of(index)
    if isinstance(base, tuple | list) and isinstance(value, int):
        return base[value] if -len(base) <= value < len(base) else _MISSING
    if isinstance(base, Mapping) and value is not _MISSING:
        return base.get(value, _MISSING)
    return _MISSING


def _built(call: ast.Call, namespace: Mapping[str, object]) -> object:
    """What a call of a cached function with constant arguments returns, or `_MISSING`."""
    function = _resolve(call.func, namespace)
    if not callable(function) or not hasattr(function, "cache_info"):
        return _MISSING
    constants = [argument for argument in call.args if isinstance(argument, ast.Constant)]
    if call.keywords or len(constants) != len(call.args):
        return _MISSING
    return function(*(argument.value for argument in constants))


def _patterns_of(value: object) -> Iterator[re.Pattern[str]]:
    """The patterns `value` is, or holds in tuples, lists, sets and mappings at any depth."""
    if isinstance(value, re.Pattern):
        yield value
    elif isinstance(value, tuple | list | set | frozenset):
        for item in value:
            yield from _patterns_of(item)
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _patterns_of(item)


def _labels_of(value: object, scope: _Scope) -> Iterator[str]:
    for pattern in _patterns_of(value):
        if id(pattern) in scope.labels:
            yield scope.labels[id(pattern)]


# --- the uses in a tree ---------------------------------------------------------------------------


def _direct_call(node: ast.AST, scope: _Scope) -> tuple[str, str] | None:
    """(label, key) when `node` calls a method of a pattern of the lanes by name, else None."""
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return None
    if node.func.attr not in CALL_METHODS:
        return None
    receiver = _resolve(node.func.value, scope.namespace)
    if not isinstance(receiver, re.Pattern) or id(receiver) not in scope.labels:
        return None
    return scope.labels[id(receiver)], _key(node, node.func.attr)


def _is_target(node: ast.AST) -> bool:
    """Whether the node is written to (an assigned name), which is not a use."""
    return isinstance(getattr(node, "ctx", None), ast.Store | ast.Del)


def _uses(node: ast.AST, scope: _Scope) -> Iterator[tuple[str, str]]:
    """The (label, key) of each way `node` and what is below it use a pattern of the lanes."""
    called = _direct_call(node, scope)
    if called is not None and isinstance(node, ast.Call):
        yield called
        for part in (*node.args, *(keyword.value for keyword in node.keywords)):
            yield from _uses(part, scope)
        return
    if _is_target(node):
        return
    if isinstance(node, ast.expr):
        mentioned = list(_labels_of(_resolve(node, scope.namespace), scope))
        if mentioned:
            yield from ((label, INDIRECT) for label in mentioned)
            return
    for child in ast.iter_child_nodes(node):
        yield from _uses(child, scope)


def _names_a_pattern(statement: ast.stmt, scope: _Scope) -> bool:
    """Whether a module-level statement only gives a new name to a pattern that exists."""
    if not isinstance(statement, ast.Assign | ast.AnnAssign) or statement.value is None:
        return False
    return isinstance(_resolve(statement.value, scope.namespace), re.Pattern)


def _statements(tree: ast.AST, scope: _Scope) -> Iterator[ast.AST]:
    """The nodes to read: the tree, but for the module-level statements that only name a pattern."""
    if not isinstance(tree, ast.Module):
        yield tree
        return
    for statement in tree.body:
        if not _names_a_pattern(statement, scope):
            yield statement


def usage_in_tree(
    tree: ast.AST, namespace: Mapping[str, object], labels: Mapping[int, str]
) -> Usage:
    """The ways `tree` calls or mentions the patterns of `labels`, by label (keys sorted, once)."""
    scope = _Scope(namespace, labels)
    found: dict[str, set[str]] = {}
    for part in _statements(tree, scope):
        for label, key in _uses(part, scope):
            found.setdefault(label, set()).add(key)
    return {label: tuple(sorted(keys)) for label, keys in found.items()}


def merge_usage(parts: Iterable[Usage], labels: Sequence[str]) -> Usage:
    """The ways of all modules joined, for each of `labels`; a pattern no module mentions is
    `indirect`, since the way it is called cannot be known."""
    joined: dict[str, set[str]] = {label: set() for label in labels}
    for part in parts:
        for label, keys in part.items():
            if label in joined:
                joined[label].update(keys)
    return {label: tuple(sorted(keys)) if keys else (INDIRECT,) for label, keys in joined.items()}


def usage_changes(
    pinned: Usage, found: Usage
) -> dict[str, tuple[tuple[str, ...], tuple[str, ...]]]:
    """The labels whose ways differ between a table and the source, as (table, source); a label on
    one side only has an empty tuple on the other."""
    return {
        label: (pinned.get(label, ()), found.get(label, ()))
        for label in sorted(set(pinned) | set(found))
        if pinned.get(label, ()) != found.get(label, ())
    }
