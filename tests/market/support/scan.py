"""AST scanners behind the static guards of the market package (contracts C2 and C4).

Every scanner reads a syntax tree, so a comment or a string that mentions a name counts for
nothing, and nothing is imported or run. What a tree cannot show is named here so that nobody
believes it is covered: a module name built at run time (`__import__(name)` is only noted as
`DYNAMIC_IMPORT`), `exec` or `eval` of text, `getattr(os, "sys" + "tem")`, and a starter reached
through `ctypes`. The package has no such call and a reviewer reads any new one; the dynamic
audit of IC-30 is the check that watches instead of reads.

Names are dotted names after the aliases of the file are followed: `import os as o` then
`o.system` is `os.system`; `from os import popen as p` then `p` is `os.popen`; `m = os` then
`m.system` is `os.system`; `m = importlib.import_module("os")` likewise. An alias is followed
anywhere in the file whatever the scope, and a name bound twice is judged by everything it was
bound to: the scan is strict on purpose.

`from M import a` is the dotted name `M.a` (the attribute may be a module or not, the prefix rule
of the callers does not care), and `M` alone only for `from M import *`. A relative import is
resolved against the folder of the file below `root` (default `SRC`); a file outside the root
keeps the leading dots, which no allow-list accepts.
"""

import ast
from collections.abc import Iterable
from pathlib import Path
from typing import Final

from tests.support.paths import SRC

type Bindings = dict[str, set[str]]

MARKET_DIR: Final = SRC / "yakiire" / "market"
DYNAMIC_IMPORT: Final = "<dynamic>"
DYNAMIC_IMPORT_FUNCS: Final = frozenset({"__import__", "import_module"})
PROC_RUN: Final = "yakiire.core.proc.run"
WHOLE_MODULE_STARTERS: Final = frozenset(
    {"subprocess", "multiprocessing", "pty", "_posixsubprocess"}
)
OS_MODULES: Final = frozenset({"os", "posix"})
OS_STARTER_NAMES: Final = frozenset({"system", "popen", "fork", "forkpty", "startfile"})
OS_STARTER_PREFIXES: Final = ("exec", "spawn", "posix_spawn")
ASYNCIO_PREFIX: Final = "create_subprocess_"
LOOP_STARTER_ATTRS: Final = frozenset({"subprocess_exec", "subprocess_shell"})
STAR_RISKY: Final = OS_MODULES | {"asyncio"}
ALIAS_PASSES: Final = 4


def _parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def python_files(folder: Path) -> list[Path]:
    """Every `*.py` below the folder, however deep, sorted."""
    return sorted(folder.rglob("*.py"))


def market_sources() -> list[Path]:
    """Every source file of `src/yakiire/market`, subfolders included, sorted."""
    return python_files(MARKET_DIR)


def package_of(path: Path, root: Path = SRC) -> tuple[str, ...] | None:
    """The package parts of a file below `root` (empty at the top), None outside the root."""
    try:
        relative = path.resolve().relative_to(root.resolve())
    except ValueError:
        return None
    return relative.parts[:-1]


def resolve_from(package: tuple[str, ...], level: int, module: str | None) -> str | None:
    """The absolute dotted name of `from <level dots><module> import ...`, None when it has none."""
    if level == 0:
        return module
    if level > len(package):
        return None
    parts = list(package[: len(package) - (level - 1)])
    if module:
        parts.extend(module.split("."))
    return ".".join(parts)


def _base_of(node: ast.ImportFrom, package: tuple[str, ...] | None) -> str:
    resolved = node.module
    if node.level:
        resolved = resolve_from(package, node.level, node.module) if package is not None else None
    if resolved is not None:
        return resolved
    return "." * node.level + (node.module or "")


def _join(base: str, name: str) -> str:
    return f"{base}{name}" if base.endswith(".") or not base else f"{base}.{name}"


def _is_dynamic_import(call: ast.Call) -> bool:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id in DYNAMIC_IMPORT_FUNCS
    return isinstance(func, ast.Attribute) and func.attr in DYNAMIC_IMPORT_FUNCS


def _dynamic_literal(call: ast.Call) -> str | None:
    """The literal module name of `__import__("x")` or `import_module("x")`, else None."""
    if not _is_dynamic_import(call):
        return None
    first = call.args[0] if call.args else None
    if first is None:
        first = next((item.value for item in call.keywords if item.arg == "name"), None)
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return first.value
    return None


def _import_facts(tree: ast.AST, package: tuple[str, ...] | None) -> tuple[set[str], Bindings]:
    """The dotted names the file imports, and the local names those imports bind."""
    modules: set[str] = set()
    bindings: Bindings = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name)
                bound = alias.asname or alias.name.partition(".")[0]
                bindings.setdefault(bound, set()).add(alias.name if alias.asname else bound)
        elif isinstance(node, ast.ImportFrom):
            base = _base_of(node, package)
            for alias in node.names:
                if alias.name == "*":
                    modules.add(base)
                    continue
                full = _join(base, alias.name)
                modules.add(full)
                bindings.setdefault(alias.asname or alias.name, set()).add(full)
        elif isinstance(node, ast.Call) and _is_dynamic_import(node):
            modules.add(_dynamic_literal(node) or DYNAMIC_IMPORT)
    return modules, bindings


def _canonicals(node: ast.expr, bindings: Bindings) -> set[str]:
    """Every dotted name an expression of Names and Attributes can stand for."""
    attrs: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        attrs.append(current.attr)
        current = current.value
    attrs.reverse()
    if isinstance(current, ast.Name):
        bases = bindings.get(current.id, set())
    elif isinstance(current, ast.Call):
        literal = _dynamic_literal(current)
        bases = {literal} if literal else set()
    else:
        return set()
    return {".".join([base, *attrs]) for base in bases}


def _pair_up(target: ast.expr, value: ast.expr) -> list[tuple[ast.expr, ast.expr]]:
    if (
        isinstance(target, ast.Tuple | ast.List)
        and isinstance(value, ast.Tuple | ast.List)
        and len(target.elts) == len(value.elts)
    ):
        return [
            pair
            for each_target, each_value in zip(target.elts, value.elts, strict=True)
            for pair in _pair_up(each_target, each_value)
        ]
    return [(target, value)]


def _assignments(node: ast.AST) -> list[tuple[ast.expr, ast.expr]]:
    """The (target, value) pairs of one assignment statement or walrus, else nothing."""
    if isinstance(node, ast.Assign):
        return [pair for target in node.targets for pair in _pair_up(target, node.value)]
    if isinstance(node, ast.AnnAssign) and node.value is not None:
        return [(node.target, node.value)]
    if isinstance(node, ast.NamedExpr):
        return [(node.target, node.value)]
    return []


def _extend_bindings(tree: ast.AST, seed: Bindings) -> Bindings:
    """The import bindings plus the names assigned from a name that is already bound."""
    bindings = {name: set(values) for name, values in seed.items()}
    for _pass in range(ALIAS_PASSES):
        grew = False
        for node in ast.walk(tree):
            for target, value in _assignments(node):
                if not isinstance(target, ast.Name):
                    continue
                found = _canonicals(value, bindings) - bindings.get(target.id, set())
                if found:
                    bindings.setdefault(target.id, set()).update(found)
                    grew = True
        if not grew:
            break
    return bindings


def imported_modules(path: Path, root: Path = SRC) -> frozenset[str]:
    """Every dotted name the file imports, wherever the statement stands in it.

    Import and ImportFrom statements at any depth (a function, a class, a `try`, an
    `if TYPE_CHECKING:` block), plus `__import__("x")` and `importlib.import_module("x")` with a
    literal. A call of those two with a computed name adds `DYNAMIC_IMPORT`.
    """
    return frozenset(_import_facts(_parse(path), package_of(path, root))[0])


def _starter_label(dotted: str) -> str | None:
    parts = dotted.split(".")
    top = parts[0]
    second = parts[1] if len(parts) > 1 else ""
    if top in WHOLE_MODULE_STARTERS:
        return top
    if top == "asyncio" and second == "subprocess":
        return "asyncio.subprocess"
    if top == "asyncio" and second.startswith(ASYNCIO_PREFIX):
        return f"asyncio.{second}"
    if top in OS_MODULES and (second in OS_STARTER_NAMES or second.startswith(OS_STARTER_PREFIXES)):
        return f"{top}.{second}"
    return None


def _labels(names: Iterable[str]) -> set[str]:
    return {label for name in names if (label := _starter_label(name)) is not None}


def _is_loop_starter(attr: str) -> bool:
    return attr in LOOP_STARTER_ATTRS or attr.startswith(ASYNCIO_PREFIX)


def process_starts(path: Path, root: Path = SRC) -> list[str]:
    """Sorted labels of every way the file can start a process, [] when it has none.

    The modules `subprocess`, `multiprocessing`, `pty` (any import of them), `os.system`,
    `os.popen`, `os.fork*`, `os.exec*`, `os.spawn*`, `os.posix_spawn*`, `os.startfile`, the
    `asyncio.create_subprocess_*` functions, `asyncio.subprocess` and the loop methods
    `subprocess_exec` and `subprocess_shell`, however the file names them. A star import of `os`
    or `asyncio` is a label of its own, since it hides the name.
    """
    tree = _parse(path)
    package = package_of(path, root)
    modules, seed = _import_facts(tree, package)
    bindings = _extend_bindings(tree, seed)
    labels = _labels(modules)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names):
            base = _base_of(node, package)
            if base in STAR_RISKY:
                labels.add(f"{base}.*")
        if isinstance(node, ast.Name | ast.Attribute):
            found = _labels(_canonicals(node, bindings))
            if not found and isinstance(node, ast.Attribute) and _is_loop_starter(node.attr):
                found = {f"*.{node.attr}"}
            labels |= found
    return sorted(labels)


def proc_run_calls(path: Path, root: Path = SRC) -> int:
    """How many times the file reads `yakiire.core.proc.run`, whatever name it holds it under.

    A direct call is one. `fn = proc.run` then `fn(...)` is two, which is the point: an indirect
    call is never a quiet one. Only reads count; the imports themselves do not.
    """
    tree = _parse(path)
    _modules, seed = _import_facts(tree, package_of(path, root))
    bindings = _extend_bindings(tree, seed)
    return sum(
        1
        for node in ast.walk(tree)
        if isinstance(node, ast.Name | ast.Attribute)
        and isinstance(node.ctx, ast.Load)
        and PROC_RUN in _canonicals(node, bindings)
    )


def _target_name(target: ast.expr) -> str:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return ast.unparse(target)


def regex_assignments(path: Path) -> list[str]:
    """The target names of every assignment whose value is a call of `re.compile`, in order.

    Module, class and function level, annotated or not, tuple targets paired with tuple values.
    A target that is not a name (`TABLE["k"] = re.compile(...)`) is reported as its source text,
    which no naming rule accepts. A compile that is not the value of an assignment is not one.
    """
    tree = _parse(path)
    _modules, seed = _import_facts(tree, package_of(path))
    bindings = _extend_bindings(tree, seed)
    found: list[tuple[int, int, str]] = []
    for node in ast.walk(tree):
        for target, value in _assignments(node):
            if isinstance(value, ast.Call) and "re.compile" in _canonicals(value.func, bindings):
                found.append((target.lineno, target.col_offset, _target_name(target)))
    return [name for _line, _column, name in sorted(found)]


def identifiers(path: Path) -> set[str]:
    """Every Name id, every attribute name and every import alias of the file.

    The notion of `test_ratio_tripwire.names_in` (the tail of a dotted `import` name included),
    plus the `as` name of an alias. Comments and strings are not identifiers.
    """
    names: set[str] = set()
    for node in ast.walk(_parse(path)):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.alias):
            names.add(node.name.rpartition(".")[2])
            if node.asname:
                names.add(node.asname)
    return names
