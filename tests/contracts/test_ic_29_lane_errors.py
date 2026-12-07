"""IC-29 every lane error derives from YakiireError.

Contract text (plan, section D of the L3 behaviours):

    "IC-29 Every lane error derives from YakiireError."

Reading. The exception classes of the packages `yakiire.core.lint`, `yakiire.core.skillfmt` and
`yakiire.security` (every module of them, found by walking the packages) and the ones of the three
shared modules the lanes raise from (`core.mcpsurfaces`, `core.safeio`, `core.folderhash`) are all
`yakiire.core.errors.YakiireError`, so that `main()` can turn each into `error: ...` and the exit
code of the class (decision of the plan: the spec's `YakiireLintError(Exception)` is changed).

Three classes are not errors but signals inside one package: a rule says it does not apply
(`NotApplicable`) or cannot give a verdict (`RuleSkipped`), and the adapter around `claude` says
that the program gave no answer (`_Unavailable`). They are plain `Exception`s on purpose, they are
raised and caught within their own package and never reach a command. The list of them below is
exact: a signal that is not on it fails the contract, an entry that is no class any more fails it
too, and each one must be named in an `except` clause of its own package, which is what makes it a
signal and not an error that escapes.

A class defined inside a function or another class would not show up as an attribute of its
module, so the source of every lane module is read as well: an exception-looking class that the
walk of the modules did not find fails the contract.
"""

import ast
import importlib
import inspect
import pkgutil
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Final

from tests.contracts.helpers_b import parse_source
from yakiire.core.errors import YakiireError
from yakiire.core.exitcodes import ExitCode

LANE_PACKAGES: Final = ("yakiire.core.lint", "yakiire.core.skillfmt", "yakiire.security")
SHARED_MODULES: Final = (
    "yakiire.core.mcpsurfaces",
    "yakiire.core.safeio",
    "yakiire.core.folderhash",
)
CONTROL_FLOW_SIGNALS: Final = frozenset(
    {
        "yakiire.core.lint.claude_validate._Unavailable",
        "yakiire.core.lint.models.NotApplicable",
        "yakiire.core.lint.models.RuleSkipped",
    }
)
ANCHORS: Final = frozenset(
    {
        "yakiire.core.skillfmt.errors.YakiireLintError",
        "yakiire.core.skillfmt.errors.UsageError",
        "yakiire.core.skillfmt.errors.SkillIOError",
        "yakiire.security.errors.SecurityError",
        "yakiire.security.errors.ScanInputError",
        "yakiire.security.errors.ScanInternalError",
        "yakiire.core.mcpsurfaces.McpScanLimit",
        "yakiire.core.safeio.UnsafeFile",
        "yakiire.core.folderhash.HashRefused",
    }
)
EXIT_CODES_OF_AN_ERROR: Final = frozenset(int(code) for code in ExitCode if code is not ExitCode.OK)
_EXCEPTION_BASE_SUFFIXES: Final = ("Error", "Exception")


def lane_modules() -> list[ModuleType]:
    """Every module of the lane packages (imported) and the shared modules."""
    modules: list[ModuleType] = []
    for name in LANE_PACKAGES:
        package = importlib.import_module(name)
        modules.append(package)
        for info in pkgutil.walk_packages(package.__path__, f"{name}."):
            modules.append(importlib.import_module(info.name))
    modules.extend(importlib.import_module(name) for name in SHARED_MODULES)
    return modules


def exception_classes() -> dict[str, type[BaseException]]:
    """The exception classes the modules define, by their dotted name."""
    found: dict[str, type[BaseException]] = {}
    for module in lane_modules():
        for _, value in inspect.getmembers(module, inspect.isclass):
            if issubclass(value, BaseException) and value.__module__ == module.__name__:
                found[f"{value.__module__}.{value.__qualname__}"] = value
    return found


def lane_source_files() -> Iterator[Path]:
    for module in lane_modules():
        if module.__file__ is not None:
            yield Path(module.__file__)


def base_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def exception_looking_classes(tree: ast.Module, known: set[str]) -> set[str]:
    """The names of the classes of `tree`, wherever they sit, that derive from an exception: a
    base whose name ends in Error or Exception, or one that is a class already found."""
    classes = [node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)]
    found: set[str] = set()
    changed = True
    while changed:
        changed = False
        for node in classes:
            if node.name in found:
                continue
            bases = {base_name(base) for base in node.bases}
            if any(name.endswith(_EXCEPTION_BASE_SUFFIXES) for name in bases) or bases & (
                found | known
            ):
                found.add(node.name)
                changed = True
    return found


def handled_names(tree: ast.Module) -> set[str]:
    """The class names that an `except` clause of `tree` names."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler) or node.type is None:
            continue
        caught = node.type.elts if isinstance(node.type, ast.Tuple) else [node.type]
        names.update(base_name(item) for item in caught)
    return names


def test_the_walk_found_the_lanes() -> None:
    assert set(exception_classes()) >= ANCHORS


def test_every_class_that_is_not_a_yakiire_error_is_a_listed_signal_and_nothing_else() -> None:
    plain = {name for name, cls in exception_classes().items() if not issubclass(cls, YakiireError)}
    assert plain == CONTROL_FLOW_SIGNALS


def test_each_signal_is_caught_inside_the_package_that_raises_it() -> None:
    classes = exception_classes()
    for dotted in sorted(CONTROL_FLOW_SIGNALS):
        cls = classes[dotted]
        package = next(name for name in LANE_PACKAGES if dotted.startswith(f"{name}."))
        caught: set[str] = set()
        for module in lane_modules():
            if module.__name__.startswith(package) and module.__file__ is not None:
                caught |= handled_names(parse_source(Path(module.__file__)))
        assert cls.__name__ in caught, (
            f"{dotted} is raised but no except clause of {package} names it"
        )


def test_every_lane_error_has_the_exit_code_of_a_failed_command() -> None:
    wrong = {
        name: cls.exit_code
        for name, cls in exception_classes().items()
        if issubclass(cls, YakiireError) and cls.exit_code not in EXIT_CODES_OF_AN_ERROR
    }
    assert wrong == {}


def test_a_lane_error_is_a_plain_error_class_that_main_can_catch() -> None:
    """Derived from `Exception` through `YakiireError`, never straight from `BaseException`."""
    for name, cls in exception_classes().items():
        assert issubclass(cls, Exception), name


def test_no_exception_class_hides_where_the_walk_of_the_modules_cannot_see_it() -> None:
    found = {dotted.rsplit(".", 1)[1] for dotted in exception_classes()}
    unseen: list[str] = []
    for path in lane_source_files():
        unseen.extend(
            f"{path.name}: {name}"
            for name in exception_looking_classes(parse_source(path), found)
            if name not in found
        )
    assert unseen == []
