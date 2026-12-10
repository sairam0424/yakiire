"""Reading the source of the package for the static contracts (IC-12, IC-14, IC-15).

Not a test module. A contract here is a list of what a part of the package must not hold: a call, an
import, a name. This module finds them by reading the syntax tree (`ast.parse`: nothing of the
source is run or imported) and names where each one is, so a contract can set a ban against a
visible allow-list.
"""

import ast
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.support.paths import SRC

SOURCE_SUFFIX: Final = ".py"


@dataclass(frozen=True, slots=True)
class Call:
    """One call in a tree: its line, the text of what is called (`os.replace`, `Path(p).open`)
    and, when it is simple, the bare name (`eval`), the method name (`replace`) and the dotted
    name it is called on (`os`). `args` is the text of the arguments as written, the positional
    ones and then the keyword ones, joined by a comma (`a, key=b`)."""

    line: int
    text: str
    bare: str
    attr: str
    base: str
    args: str


def python_files(*parts: Path) -> tuple[Path, ...]:
    """The Python files named by `parts`: a file stands for itself, a folder for every `.py` file
    below it. In path order, each file once."""
    found: set[Path] = set()
    for part in parts:
        if part.is_dir():
            found.update(part.rglob("*" + SOURCE_SUFFIX))
        else:
            found.add(part)
    return tuple(sorted(found))


def relative_name(path: Path) -> str:
    """The path of a source file below the source folder, with forward slashes."""
    return path.relative_to(SRC).as_posix()


def parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def imports_in(tree: ast.AST) -> tuple[tuple[int, str], ...]:
    """Each name a tree imports, with its line: `import a.b` is `a.b`; `from a import b` is `a`
    and `a.b` (b may be a module), so a ban on `a.b` finds it. A relative import names nothing."""
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((node.lineno, alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.append((node.lineno, node.module))
            found.extend((node.lineno, f"{node.module}.{alias.name}") for alias in node.names)
    return tuple(sorted(found))


def matching_import(name: str, banned: Iterable[str]) -> str | None:
    """The entry of `banned` that `name` is, or lies below (`urllib.request.urlopen` is below
    `urllib.request`); None if there is none. `sockets` is not below `socket`."""
    for entry in banned:
        if name == entry or name.startswith(entry + "."):
            return entry
    return None


def calls_in(tree: ast.AST) -> tuple[Call, ...]:
    """Every call in a tree, nested ones included, in line order."""
    found: list[Call] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        bare = func.id if isinstance(func, ast.Name) else ""
        attr = func.attr if isinstance(func, ast.Attribute) else ""
        base = _dotted(func.value) if isinstance(func, ast.Attribute) else ""
        arguments = [ast.unparse(argument) for argument in (*node.args, *node.keywords)]
        found.append(Call(node.lineno, ast.unparse(func), bare, attr, base, ", ".join(arguments)))
    return tuple(sorted(found, key=lambda call: (call.line, call.text)))


def _dotted(node: ast.expr) -> str:
    """`a.b.c` for a chain of names, empty for anything else (a call, a subscript)."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        inner = _dotted(node.value)
        return f"{inner}.{node.attr}" if inner else ""
    return ""
