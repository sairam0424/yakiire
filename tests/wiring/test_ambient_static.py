"""Source rules of `yakiire.wiring`: one module reads the process, engine imports stay inside
functions and no exec function is named."""

from __future__ import annotations

import ast
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import yakiire.wiring

PACKAGE: Final = Path(yakiire.wiring.__file__).parent
READER: Final = "ambient.py"
PROCESS_MODULES: Final = frozenset({"os", "sys", "tempfile", "getpass", "pwd", "pathlib.os"})
PROCESS_NAMES: Final = frozenset({"default_roots", "home_dir", "input"})
PATH_READERS: Final = frozenset({"home", "cwd"})
EXPANDERS: Final = frozenset({"expanduser", "expandvars"})
EXEC_NAME: Final = re.compile(r"\bexec[lv]p?e?\b")
# The installer modules that load no engine module; anything else is imported inside a function.
LIGHT_IMPORTS: Final = frozenset(
    {
        "yakiire.install.cli_deps",
        "yakiire.install.errors",
        "yakiire.install.roots",
        "yakiire.wiring.context",
    }
)


def _sources() -> list[Path]:
    return sorted(PACKAGE.rglob("*.py"))


def _imported(node: ast.AST) -> tuple[str, ...]:
    if isinstance(node, ast.Import):
        return tuple(alias.name for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        return (node.module or ".",)
    return ()


def _name_of(node: ast.expr) -> str | None:
    """The last part of a name or of a dotted name."""
    if isinstance(node, ast.Name):
        return node.id
    return node.attr if isinstance(node, ast.Attribute) else None


def _process_reads(source: str) -> Iterator[str]:
    """Each place of `source` that would read the process by itself."""
    for node in ast.walk(ast.parse(source)):
        for module in _imported(node):
            if module.split(".")[0] in PROCESS_MODULES:
                yield f"import {module}"
        if isinstance(node, ast.ImportFrom):
            yield from (alias.name for alias in node.names if alias.name in PROCESS_NAMES)
        if isinstance(node, ast.Name) and node.id in PROCESS_NAMES:
            yield node.id
        if isinstance(node, ast.Attribute):
            on_path = _name_of(node.value) == "Path" and node.attr in PATH_READERS
            if node.attr in PROCESS_NAMES or node.attr in EXPANDERS or on_path:
                yield node.attr
        if isinstance(node, ast.Call) and _name_of(node.func) == "pick_env":
            # without `source=`, pick_env reads the real environment
            named = {keyword.arg for keyword in node.keywords}
            yield from () if "source" in named else ("pick_env without a source",)


def _top_level_imports(body: list[ast.stmt]) -> Iterator[str]:
    """The imports that run when the module is imported (a `TYPE_CHECKING` block does not)."""
    for node in body:
        if isinstance(node, ast.If) and ast.unparse(node.test) == "TYPE_CHECKING":
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        yield from _imported(node)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.stmt):
                yield from _top_level_imports([child])


def test_the_package_is_seen() -> None:
    names = {path.name for path in _sources()}

    assert {"__init__.py", "ambient.py", "context.py", "apply_context.py"} <= names


def test_only_the_reader_reads_the_process() -> None:
    found = {
        path.name: reads
        for path in _sources()
        if path.name != READER and (reads := list(_process_reads(path.read_text("utf-8"))))
    }

    assert found == {}
    assert list(_process_reads((PACKAGE / READER).read_text("utf-8")))


def test_the_scan_sees_each_way_of_reading_the_process() -> None:
    sample = (
        "import os\n"
        "from yakiire.install.roots import default_roots\n"
        "a = Path.home()\n"
        "b = Path.cwd()\n"
        "c = Path('~').expanduser()\n"
        "d = pick_env(['PATH'])\n"
        "e = process.default_roots()\n"
        "f = process.home_dir()\n"
        "g = builtins.input()\n"
        "h = proc.pick_env(['PATH'])\n"
        "i = pathlib.Path.home()\n"
        "j = proc.pick_env(['PATH'], source=given)\n"
    )

    assert sorted(_process_reads(sample)) == [
        "cwd",
        "default_roots",
        "default_roots",
        "expanduser",
        "home",
        "home",
        "home_dir",
        "import os",
        "input",
        "pick_env without a source",
        "pick_env without a source",
    ]


def test_no_module_names_an_exec_function() -> None:
    assert [path.name for path in _sources() if EXEC_NAME.search(path.read_text("utf-8"))] == []


def test_engine_modules_are_imported_inside_functions_only() -> None:
    heavy = {
        path.name: found
        for path in _sources()
        if (
            found := [
                module
                for module in _top_level_imports(ast.parse(path.read_text("utf-8")).body)
                if module.startswith("yakiire") and module not in LIGHT_IMPORTS
            ]
        )
    }

    assert heavy == {}


def test_importing_the_package_loads_no_engine_module() -> None:
    script = (
        "import sys\n"
        "import yakiire.wiring.ambient, yakiire.wiring.context, yakiire.wiring.apply_context\n"
        "wanted = ('sqlite3', 'yakiire.install.apply', 'yakiire.install.layers',"
        " 'yakiire.install.runner', 'yakiire.core.proc')\n"
        "print([name for name in wanted if name in sys.modules])\n"
    )

    done = subprocess.run(
        [sys.executable, "-I", "-c", script], capture_output=True, text=True, env={}, check=True
    )

    assert done.stdout.strip() == "[]"
