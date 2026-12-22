"""D-4 omission guard: nothing in src may read a declared tier without the cap.

A marketplace names its own tier in `metadata.tier`, and these names act on that word as it
stands: `Catalog.always_on()` (and the `CatalogPlugin.is_always_on` it filters by), `merge_layers`
(which auto-joins the always-on plugins), `Catalog.plugin_item`, `Catalog.skill_item` (the tier of
an item is the plugin's declared tier) and `gate.candidate_of` (the tier the install gate judges).
`merge_layers_capped` is the entry point that lowers the catalog to the local cap first, and the
catalog it returns is the one every item has to be built from.

Today the only reviewed sites are three: the auto-join inside `layers.py`, the single
`merge_layers` call inside `merge_layers_capped`, and the `is_always_on` filter inside
`Catalog.always_on`. `plugin_item`, `skill_item` and `candidate_of` have no caller in src at all
yet. A new use anywhere else in `src/yakiire` (a call, a bare reference such as
`map(merge_layers, ...)`, an import of the name, or `getattr(catalog, "always_on")`) fails here:
the gated apply path that builds the items must be added to the list on purpose, with review, and
it has to build them from the capped catalog.

The scan is by name, so it does not see a raw read of `plugin.tier`; that field is read in too
many places to freeze and stays a matter for review.

One package is left out of the scan: `market/`. The marketplace library has a tier setting of its
own that is also called `always_on` (a field of its configuration, read in a dozen places), which
is not the install catalog. The exclusion holds only while that package cannot reach the install
catalog, so a second test pins that nothing under `market/` imports `yakiire.install`.
"""

import ast
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.support.paths import REPO_ROOT

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SRC_PACKAGE: Final = REPO_ROOT / "src" / "yakiire"
UNCAPPED_READERS: Final = frozenset(
    {
        "always_on",
        "is_always_on",
        "merge_layers",
        "plugin_item",
        "skill_item",
        "candidate_of",
    }
)
# packages whose own `always_on` is another thing; each is pinned never to import yakiire.install
OTHER_TIER_WORD_PACKAGES: Final = ("market/",)
MODULE_LEVEL: Final = "<module>"
LAYERS: Final = "install/layers.py"
CATALOG_MODEL: Final = "install/catalog_model.py"
GATE_PLAN: Final = "install/gate_plan.py"

type Site = tuple[str, str, str]

# (file under src/yakiire, enclosing function, name): exactly the reviewed sites
REVIEWED_SITES: Final[frozenset[Site]] = frozenset(
    {
        (LAYERS, "_with_always_on", "always_on"),
        (LAYERS, "merge_layers_capped", "merge_layers"),
        (CATALOG_MODEL, "always_on", "is_always_on"),
        # the gated apply path (wave 8, tranche T5): one gate candidate per skill, from the capped
        # catalog
        (GATE_PLAN, "_skill_candidate", "candidate_of"),
        (GATE_PLAN, "_skill_candidate", "skill_item"),
        # the experiment feed (wave 10, tranche T5): one gate candidate per skill, built from the
        # capped catalog that run_feed is given
        ("install/sync/feed.py", "_feed_candidate", "candidate_of"),
        ("install/sync/feed.py", "_feed_candidate", "skill_item"),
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

    def visit_Call(self, node: ast.Call) -> None:
        # getattr(catalog, "always_on"): the name is a string, not an attribute node
        if isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) >= 2:
            attribute = node.args[1]
            if isinstance(attribute, ast.Constant) and isinstance(attribute.value, str):
                self._note(attribute.value)
        self.generic_visit(node)


def sites_in(source: str, rel: str) -> frozenset[Site]:
    finder = _Finder(rel)
    finder.visit(ast.parse(source))
    return frozenset(finder.sites)


def sites_under(package: Path) -> frozenset[Site]:
    found: set[Site] = set()
    for path in sorted(package.rglob("*.py")):
        rel = path.relative_to(package).as_posix()
        if rel.startswith(OTHER_TIER_WORD_PACKAGES):
            continue
        found |= sites_in(path.read_text(encoding="utf-8"), rel)
    return frozenset(found)


def test_only_the_reviewed_sites_use_the_uncapped_readers() -> None:
    found = sites_under(SRC_PACKAGE)

    assert sorted(found - REVIEWED_SITES) == [], "a new caller of an uncapped tier reader"
    assert sorted(REVIEWED_SITES - found) == [], "a reviewed site is gone: update this list"


def imports_install(source: str) -> bool:
    """Whether the module imports `yakiire.install` (or a module of it), by any form."""
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import) and any(
            alias.name == "yakiire.install" or alias.name.startswith("yakiire.install.")
            for alias in node.names
        ):
            return True
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level == 0 and (
                module == "yakiire.install" or module.startswith("yakiire.install.")
            ):
                return True
            if (
                node.level == 0
                and module == "yakiire"
                and any(a.name == "install" for a in node.names)
            ):
                return True
            if node.level > 0:
                return True  # a relative import cannot be told from one into install: refuse it
    return False


@pytest.mark.parametrize("prefix", OTHER_TIER_WORD_PACKAGES)
def test_a_package_left_out_of_the_scan_never_imports_the_install_package(prefix: str) -> None:
    paths = sorted((SRC_PACKAGE / prefix.rstrip("/")).rglob("*.py"))
    assert len(paths) > 20  # the package is really there
    importers = [
        path.relative_to(SRC_PACKAGE).as_posix()
        for path in paths
        if imports_install(path.read_text(encoding="utf-8"))
    ]
    assert importers == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import yakiire.install", True),
        ("import yakiire.install.layers as layers", True),
        ("from yakiire.install import layers", True),
        ("from yakiire.install.catalog_model import Catalog", True),
        ("from yakiire import install", True),
        ("from . import sibling", True),
        ("from yakiire.market import config", False),
        ("import yakiire.installer_notes", False),
        ("from yakiire.core import errors", False),
    ],
)
def test_the_reader_of_imports_finds_every_form_of_an_import_of_the_install_package(
    source: str, expected: bool
) -> None:
    assert imports_install(source) is expected


def test_the_five_named_readers_and_the_always_on_filter_are_all_frozen() -> None:
    required = {
        "always_on",
        "is_always_on",
        "merge_layers",
        "plugin_item",
        "skill_item",
        "candidate_of",
    }

    assert required <= UNCAPPED_READERS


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
        "def candidate_of(item):\n"
        "    return item\n"
        "\n"
        "class Box:\n"
        "    def always_on(self):\n"
        "        return ()\n"
        "\n"
        "    def plugin_item(self, plugin):\n"
        "        return plugin\n"
        "\n"
        "    def skill_item(self, skill):\n"
        "        return skill\n"
        "\n"
        "    @property\n"
        "    def is_always_on(self):\n"
        "        return False\n"
    )

    assert sites_in(source, "install/defs.py") == frozenset()


def test_the_item_builders_and_the_gate_candidate_are_frozen_too() -> None:
    # the gated apply path will build these from the capped catalog; until it is reviewed into
    # REVIEWED_SITES, a caller that builds them from the raw catalog has to fail here
    source = (
        "def candidates(catalog, plugin, skill):\n"
        "    item = catalog.plugin_item(plugin)\n"
        "    return candidate_of(item), candidate_of(catalog.skill_item(skill))\n"
    )

    found = sites_in(source, "install/apply.py")

    assert found == {
        ("install/apply.py", "candidates", "plugin_item"),
        ("install/apply.py", "candidates", "skill_item"),
        ("install/apply.py", "candidates", "candidate_of"),
    }
    assert not found <= REVIEWED_SITES


def test_an_import_of_the_gate_candidate_builder_is_found() -> None:
    source = "from yakiire.install.gate import candidate_of\n"

    assert sites_in(source, "install/apply.py") == {
        ("install/apply.py", MODULE_LEVEL, "candidate_of")
    }


def test_the_always_on_filter_property_is_found_outside_its_reviewed_function() -> None:
    source = "def eager(catalog):\n    return [p for p in catalog.plugins if p.is_always_on]\n"

    found = sites_in(source, "install/eager.py")

    assert found == {("install/eager.py", "eager", "is_always_on")}
    assert not found <= REVIEWED_SITES


def test_a_getattr_by_string_is_found() -> None:
    source = (
        "def sneaky(catalog):\n"
        '    reader = getattr(catalog, "always_on")\n'
        '    return reader(), getattr(catalog, "name")\n'
    )

    assert sites_in(source, "install/sneaky.py") == {("install/sneaky.py", "sneaky", "always_on")}


def test_a_caller_added_to_a_package_tree_is_found_by_the_tree_scan(tmp_path: Path) -> None:
    package = tmp_path / "yakiire"
    (package / "install").mkdir(parents=True)
    (package / "install" / "tiers.py").write_text(
        "def probe(catalog, plugin):\n    return catalog.plugin_item(plugin)\n", encoding="utf-8"
    )
    (package / "install" / "apply.py").write_text(
        "from yakiire.install.gate import candidate_of\n\n"
        "def build(item):\n    return candidate_of(item)\n",
        encoding="utf-8",
    )

    found = sites_under(package)

    assert sorted(found - REVIEWED_SITES) == [
        ("install/apply.py", "<module>", "candidate_of"),
        ("install/apply.py", "build", "candidate_of"),
        ("install/tiers.py", "probe", "plugin_item"),
    ]
