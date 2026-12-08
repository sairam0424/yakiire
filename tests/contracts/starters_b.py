"""The scan of a module for the places that start a process (contract IC-30, static part).

A module starts a process through the standard library in a handful of ways, and the scan files
each of them:

* it imports one of the modules made for it or built on it: `subprocess`, `pty`, `multiprocessing`
  and `_posixsubprocess`; `posix` and `nt` (the modules `os` is built on, so `posix.system` is
  `os.system`) and `_winapi`; `ctypes` and `_ctypes` (a function loaded from the C library, such
  as `system`); `webbrowser` (it starts the browser); `venv` (it runs `ensurepip`) and `pipes` (a
  shell pipeline); and `concurrent.futures.process`;
* it calls one of the starters of `os` (`system`, `popen`, `startfile`, `fork`, `exec*`, `spawn*`,
  `posix_spawn*`);
* it takes `concurrent.futures.ProcessPoolExecutor` (`ThreadPoolExecutor` of the same package
  starts no process and is left alone);
* it calls one of the starters of the event loop (`create_subprocess_exec` and
  `create_subprocess_shell` of `asyncio`, `subprocess_exec` and `subprocess_shell` of a loop).

Which name the code gives the module or the function does not matter, so the scan first reads what
each local name was bound to (`import os as x`, `from os import system as run`, `x = os`) and then
looks at every name and every chain of attributes by what it stands for. It also files the ways to
reach a starter without naming it: a star import of `os`, `asyncio` or `concurrent.futures`, a
module named by a string (`__import__`, `import_module`, `getattr(os, "system")`), a bare string
that equals the name of a module of the first list (so `sys.modules["posix"]` is seen, and so is
`os.name == "posix"`, which the package does not write and a reviewer would have to allow), and
`eval` or `exec`.

What a static scan does not see. It follows names (an import, and a copy of a name by a plain
assignment) and strings that are the name of a module, and it runs nothing, so it cannot follow a
value. Every blind spot that is known is named here, so that nobody believes the scan sees it. The
dynamic part of the contract (test_ic_30_dynamic_audit.py) runs the command line under a hook for
the audit events that start a process (PEP 578), which does not care how the code reached the
starter, and covers all of them; it runs the forms marked (*) and shows that this scan misses
them:

* a starter reached through an object that is looked up by a literal that the scan does not file:
  `sys.modules["os"].system(...)` (*), `os.__dict__["system"]` (*), `vars(os)["system"]` (*),
  `globals()["os"]`, `operator.methodcaller("system", ...)(os)` (*), `operator.attrgetter`,
  `builtins.getattr(os, "system")` (*) (the scan files a bare call of `getattr` only, not
  `functools.partial(getattr, os, "system")` or `type(os).__getattribute__`), and the walk over
  `object.__subclasses__()` that finds `subprocess.Popen` without naming the module (*);
* a module named by a string that is computed or held in a variable: `import_module("o" + "s")`
  (*), a `ctypes` named in two halves (*), `import_module(name)`;
* a module rebound by anything but an `import` or a plain `name = name`: unpacking (`a, b = os, 1`
  (*), `[a] = [os]`), the variable of a `for` loop (*) or of a comprehension, a parameter
  (`def f(m): m.system(...)`, called as `f(os)`) (*), a default value, a lambda, `:=`, an augmented
  assignment, a store into an attribute (`holder.m = os`), an item (`table["m"] = os`,
  `[os][0]`, `{"k": os}["k"]`) or `setattr`, a class attribute, the value that a function returns
  (`get().system(...)`), and a value that is chosen or wrapped (`os if flag else os`, `os or None`,
  `cast(object, os)`); the scan follows `import`, `from ... import`, `x = os`, `x: T = os`,
  `a = b = os` and `(os)`;
* a name that is computed at run time (`getattr(os, name)`); code that is read from a file or built
  as text (`eval` and `exec` are filed as a use, the text they run is not read); and a process that
  library code starts from inside without a module of the lists above being named (the CGI handler
  of `http.server`, the forking servers of `socketserver`, the pagers of `pydoc`, the probes of
  `platform`, a third-party package, a C extension). The package imports none of them, and a
  reviewer reads every new import of the standard library. The hook sees what the interpreter
  itself starts (`os`, `subprocess`, `pty`, `ctypes`); a C extension that calls the C library
  directly raises no audit event, and is seen by neither part.

The scan reads text and never imports or runs any of it.
"""

import ast
from collections.abc import Mapping, Sequence
from typing import Final

# modules whose import is a use, and whose name as a bare string is one too
PROCESS_MODULES: Final = frozenset(
    {
        "subprocess",
        "pty",
        "multiprocessing",
        "_posixsubprocess",
        "posix",
        "nt",
        "_winapi",
        "ctypes",
        "_ctypes",
        "webbrowser",
        "venv",
        "pipes",
    }
)
# the module of a package that holds threads too (`concurrent.futures`): the module is the use
PROCESS_SUBMODULES: Final = frozenset({"concurrent.futures.process"})
# packages that hold a starter among other things: named by a string they are a use
STARTER_PACKAGES: Final = frozenset({"os", "asyncio", "concurrent.futures"})
SUBPROCESS_STARTERS: Final = frozenset(
    {"Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
)
OS_STARTERS: Final = frozenset({"system", "popen", "startfile", "fork", "forkpty"})
OS_STARTER_PREFIXES: Final = ("exec", "spawn", "posix_spawn")
PROCESS_POOL_NAMES: Final = frozenset(
    {"concurrent.futures.ProcessPoolExecutor", "concurrent.futures.process.ProcessPoolExecutor"}
)
LOOP_STARTERS: Final = frozenset(
    {"create_subprocess_exec", "create_subprocess_shell", "subprocess_exec", "subprocess_shell"}
)
IMPORT_BY_NAME: Final = frozenset({"import_module", "__import__"})
IMPORT_NAME_KEYWORD: Final = "name"  # the parameter of both that takes the module
RUN_TEXT: Final = frozenset({"eval", "exec", "__import__"})
STAR_IMPORT_SOURCES: Final = frozenset(
    {"os", "asyncio", "asyncio.subprocess", "concurrent.futures"}
)
# a copy of a copy of a module (`b = os`, `c = b`, ...) is followed this far
MAX_COPY_PASSES: Final = 8

MODULE_LEVEL: Final = "<module>"
SNIPPET_FILE: Final = "snippet.py"

type Use = tuple[str, str, str]  # file, enclosing function, what
type Origins = Mapping[str, Sequence[str]]  # local name -> the dotted names it was bound to


# --- what a name stands for -------------------------------------------------------------------


def chain_of(node: ast.expr) -> tuple[str, tuple[str, ...]] | None:
    """`a.b.c` as `("a", ("b", "c"))`; None for anything that is not a name and attributes."""
    attributes: list[str] = []
    while isinstance(node, ast.Attribute):
        attributes.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return node.id, tuple(reversed(attributes))


def resolve(node: ast.expr, bound: Origins) -> tuple[str, ...]:
    """The dotted names `node` can stand for: `x.system` is `os.system` where `x` was imported as
    `os`. A name nothing was bound to stands for itself."""
    chain = chain_of(node)
    if chain is None:
        return ()
    root, attributes = chain
    return tuple(".".join((origin, *attributes)) for origin in bound.get(root, (root,)))


def is_below(dotted: str, package: str) -> bool:
    """True when `dotted` is the package or a module inside it (`os.path` is below `os`)."""
    return dotted == package or dotted.startswith(f"{package}.")


def is_process_module(dotted: str) -> bool:
    """True when importing the module `dotted` is a use: it is one of the modules that start
    processes, or inside one."""
    if dotted.split(".")[0] in PROCESS_MODULES:
        return True
    return any(is_below(dotted, module) for module in PROCESS_SUBMODULES)


def starter_name(dotted: str) -> str | None:
    """What a starter is called (`os.system`, `subprocess.run`, `create_subprocess_exec`), or None
    when the dotted name is not one."""
    head, *rest = dotted.split(".")
    if head == "subprocess" and rest and rest[0] in SUBPROCESS_STARTERS:
        return f"subprocess.{rest[0]}"
    if (
        head == "os"
        and rest
        and (rest[0] in OS_STARTERS or rest[0].startswith(OS_STARTER_PREFIXES))
    ):
        return f"os.{rest[0]}"
    if dotted in PROCESS_POOL_NAMES:
        return "concurrent.futures.ProcessPoolExecutor"
    last = rest[-1] if rest else head
    return last if last in LOOP_STARTERS else None


def _bound_by(alias: ast.alias) -> tuple[str, str]:
    """(local name, dotted name): `import a.b as c` gives (`c`, `a.b`), `import a.b` (`a`, `a`)."""
    if alias.asname:
        return alias.asname, alias.name
    top = alias.name.split(".")[0]
    return top, top


def _import_bindings(node: ast.AST) -> list[tuple[str, str]]:
    """(local name, dotted name) of what an import statement binds."""
    if isinstance(node, ast.Import):
        return [_bound_by(alias) for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        return [(alias.asname or alias.name, f"{node.module}.{alias.name}") for alias in node.names]
    return []


def _copies_of(node: ast.AST) -> list[tuple[str, ast.expr]]:
    """(variable, value) of `variable = value`, `a = b = value` and `variable: T = value`."""
    if isinstance(node, ast.Assign):
        return [(t.id, node.value) for t in node.targets if isinstance(t, ast.Name)]
    if isinstance(node, ast.AnnAssign) and node.value and isinstance(node.target, ast.Name):
        return [(node.target.id, node.value)]
    return []


def _bind(found: dict[str, list[str]], name: str, origin: str) -> bool:
    origins = found.setdefault(name, [])
    if origin in origins:
        return False
    origins.append(origin)
    return True


def bindings(tree: ast.Module) -> Origins:
    """What every local name of the module was bound to, in any scope: by an import, or by a copy
    of a name that was (`_m = os`). A name bound twice keeps both, so nothing is hidden by a
    second binding."""
    found: dict[str, list[str]] = {}
    for node in ast.walk(tree):
        for name, origin in _import_bindings(node):
            _bind(found, name, origin)
    copies = [pair for node in ast.walk(tree) for pair in _copies_of(node)]
    for _ in range(MAX_COPY_PASSES):
        grew = False
        for variable, value in copies:
            for origin in resolve(value, found):
                grew = _bind(found, variable, origin) or grew
        if not grew:
            break
    return {name: tuple(origins) for name, origins in found.items()}


def _module_argument(node: ast.Call) -> ast.expr | None:
    """The module a call of `import_module` or `__import__` names: the first argument, or the one
    given as `name=`."""
    if node.args:
        return node.args[0]
    return next((kw.value for kw in node.keywords if kw.arg == IMPORT_NAME_KEYWORD), None)


# --- the places that start a process ----------------------------------------------------------


class Starters(ast.NodeVisitor):
    """Every place a module starts a process, or could be made to (see the module)."""

    def __init__(self, file: str, bound: Origins) -> None:
        self.file = file
        self.bound = bound
        self.stack: list[str] = []
        self.uses: list[Use] = []
        self.calls: list[Use] = []

    def _where(self) -> str:
        return self.stack[-1] if self.stack else MODULE_LEVEL

    def _record(self, what: str) -> None:
        self.uses.append((self.file, self._where(), what))

    def _enter(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> None:
        self.stack.append(node.name)
        self.generic_visit(node)
        self.stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._enter(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._enter(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._enter(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if is_process_module(alias.name):
                suffix = f" as {alias.asname}" if alias.asname else ""
                self._record(f"import {alias.name}{suffix}")

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level != 0 or not node.module:
            return
        if is_process_module(node.module):
            self._record(f"from {node.module} import {', '.join(a.name for a in node.names)}")
            return
        for alias in node.names:
            star = alias.name == "*" and node.module in STAR_IMPORT_SOURCES
            member = f"{node.module}.{alias.name}"
            if star or starter_name(member) is not None or is_process_module(member):
                self._record(f"from {node.module} import {alias.name}")

    def _starters_of(self, node: ast.expr) -> list[str]:
        found = (starter_name(dotted) for dotted in resolve(node, self.bound))
        return [name for name in found if name is not None]

    def visit_Attribute(self, node: ast.Attribute) -> None:
        for name in self._starters_of(node):
            self._record(name)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if not isinstance(node.ctx, ast.Load):
            return
        for name in self._starters_of(node):
            self._record(name)
        if node.id in RUN_TEXT:
            self._record(f"a use of {node.id}")

    def visit_Call(self, node: ast.Call) -> None:
        for name in self._starters_of(node.func):
            if name.startswith("subprocess."):
                self.calls.append((self.file, self._where(), name))
        self._note_import_by_name(node)
        self._note_getattr(node)
        self.generic_visit(node)

    def _note_import_by_name(self, node: ast.Call) -> None:
        chain = chain_of(node.func)
        if chain is None:
            return
        root, attributes = chain
        if (attributes[-1] if attributes else root) not in IMPORT_BY_NAME:
            return
        argument = _module_argument(node)
        if not isinstance(argument, ast.Constant):
            return
        module = argument.value
        if not isinstance(module, str):
            return
        if is_process_module(module) or any(is_below(module, pkg) for pkg in STARTER_PACKAGES):
            self._record(f"the module {module!r} imported by name")

    def _note_getattr(self, node: ast.Call) -> None:
        """`getattr(os, "system")` names a starter by a string."""
        if not (isinstance(node.func, ast.Name) and node.func.id == "getattr"):
            return
        if len(node.args) < 2 or not isinstance(node.args[1], ast.Constant):
            return
        attribute = node.args[1].value
        if not isinstance(attribute, str):
            return
        for dotted in resolve(node.args[0], self.bound):
            name = starter_name(f"{dotted}.{attribute}")
            if name is not None:
                self._record(name)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and node.value in PROCESS_MODULES:
            self._record(f"the string {node.value!r}")


def collect(file: str, tree: ast.Module) -> Starters:
    """The places of `tree` (the module `file`) that start a process."""
    collector = Starters(file, bindings(tree))
    collector.visit(tree)
    return collector


def uses_in_source(source: str) -> list[Use]:
    """The uses found in a piece of source text, as if it were the module `snippet.py`."""
    return collect(SNIPPET_FILE, ast.parse(source)).uses
