"""D-4 omission guard: nothing in src may read a declared tier without the cap.

`Catalog.always_on()` and `merge_layers(docs, catalog)` act on the tier the marketplace declares
about itself. Today `merge_layers` has no caller in src, and `always_on()` has one: the auto-join
inside `layers.py`. `merge_layers_capped` is the entry point that applies the local cap first, so
the only reviewed sites are that auto-join and the one call inside `merge_layers_capped`. A new
caller anywhere else in `src/yakiire` (a call, a bare reference such as `map(merge_layers, ...)`
or an import of the name) fails here and has to be reviewed on purpose.

The items (`plugin_item`, `skill_item`, `gate.candidate_of`) are not frozen: the gated apply path
has to build them, and it must build them from the capped catalog that `merge_layers_capped`
returns, which is what makes their tier an effective tier.
"""

import ast
from pathlib import Path
from typing import Final

from tests.support.paths import REPO_ROOT

SRC_PACKAGE: Final = REPO_ROOT / "src" / "yakiire"
UNCAPPED_READERS: Final = frozenset({"always_on", "merge_layers"})
MODULE_LEVEL: Final = "<module>"
LAYERS: Final = "install/layers.py"

type Site = tuple[str, str, str]

# (file under src/yakiire, enclosing function, name): exactly the two reviewed sites
REVIEWED_SITES: Final[frozenset[Site]] = frozenset(
    {
        (LAYERS, "_with_always_on", "always_on"),
        (LAYERS, "merge_layers_capped", "merge_layers"),
    }
)


class _Finder(ast.NodeVisitor):
    """Collects every use of an uncapped reader, with the function it sits in."""

    def __init__(self, rel: str) -> None:
        self.rel = rel
        self.scope: list[str] = []
        self.sites: set[Site] = set()

    def _note(self, name: str) -> None:
        if name in UNCAPPED_READERS:
            self.sites.add((self.rel, self.scope[-1] if self.scope else MODULE_LEVEL, name))

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self._note(node.id)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.ctx, ast.Load):
            self._note(node.attr)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            self._note(alias.name)


def sites_in(source: str, rel: str) -> frozenset[Site]:
    finder = _Finder(rel)
    finder.visit(ast.parse(source))
    return frozenset(finder.sites)


def sites_under(package: Path) -> frozenset[Site]:
    found: set[Site] = set()
    for path in sorted(package.rglob("*.py")):
        rel = path.relative_to(package).as_posix()
        found |= sites_in(path.read_text(encoding="utf-8"), rel)
    return frozenset(found)


def test_only_the_two_reviewed_sites_use_the_uncapped_readers() -> None:
    found = sites_under(SRC_PACKAGE)

    assert sorted(found - REVIEWED_SITES) == [], "a new caller of an uncapped tier reader"
    assert sorted(REVIEWED_SITES - found) == [], "a reviewed site is gone: update this list"


def test_a_call_in_another_module_is_found() -> None:
    source = (
        "from yakiire.install.layers import merge_layers\n"
        "\n"
        "def apply(docs, catalog):\n"
        "    return merge_layers(docs, catalog)\n"
    )

    found = sites_in(source, "install/apply.py")

    assert found == {
        ("install/apply.py", MODULE_LEVEL, "merge_layers"),
        ("install/apply.py", "apply", "merge_layers"),
    }
    assert not found <= REVIEWED_SITES


def test_an_always_on_call_through_an_attribute_is_found() -> None:
    source = "def names(catalog):\n    return [p.name for p in catalog.always_on()]\n"

    assert sites_in(source, "install/planner.py") == {("install/planner.py", "names", "always_on")}


def test_a_bare_reference_that_is_not_a_call_is_found() -> None:
    source = (
        "import yakiire.install.layers as layers\n"
        "\n"
        "def lazy(docs):\n"
        "    return list(map(layers.merge_layers, docs))\n"
    )

    assert sites_in(source, "install/lazy.py") == {("install/lazy.py", "lazy", "merge_layers")}


def test_a_second_call_inside_layers_py_but_outside_the_reviewed_functions_is_found() -> None:
    source = "def helper(docs, catalog):\n    return merge_layers(docs, catalog)\n"

    found = sites_in(source, LAYERS)

    assert found == {(LAYERS, "helper", "merge_layers")}
    assert not found <= REVIEWED_SITES


def test_a_nested_function_is_named_by_its_own_name() -> None:
    source = (
        "def outer(catalog):\n"
        "    def inner():\n"
        "        return catalog.always_on()\n"
        "    return inner\n"
    )

    assert sites_in(source, "install/x.py") == {("install/x.py", "inner", "always_on")}


def test_a_definition_a_string_and_a_comment_are_not_uses() -> None:
    source = (
        "def merge_layers(docs, catalog):\n"
        '    """Calls merge_layers and always_on() in prose only."""\n'
        '    note = "merge_layers(docs); catalog.always_on()"  # merge_layers\n'
        "    return note\n"
        "\n"
        "class Box:\n"
        "    def always_on(self):\n"
        "        return ()\n"
    )

    assert sites_in(source, "install/defs.py") == frozenset()


def test_the_items_are_not_frozen_because_the_gated_apply_path_must_build_them() -> None:
    source = (
        "def candidates(catalog, plugin, skill):\n"
        "    item = catalog.plugin_item(plugin)\n"
        "    return candidate_of(item), candidate_of(catalog.skill_item(skill))\n"
    )

    assert sites_in(source, "install/apply.py") == frozenset()
