"""The sources of the scanner may not name what would make it more than a reader (S12 7, IC-15).

An AST ban over every module of `src/yakiire/security` (the rules, the report, the command line
and the stubs): no import of a module that reaches a network, runs a program, imports by name,
unpacks an archive or makes a temporary file; no bare call of `eval`, `exec`, `compile`,
`__import__` or `open`; no call that changes the file system, starts a process or opens a file
(`os.remove`, `os.system`, `os.open`, `Path.write_text`, `Path.read_text`, `Path.open` ...). The
package lists a folder with `os.scandir` and `lstat` and reads a file through `core.safeio` only;
`ast.parse` reads Python without running it, and `urllib.parse.urlsplit` is a string function.

The lists are visible below. The checker is tried first on snippets it must flag and on snippets
it must leave alone, so a ban that stopped seeing a name would fail here and not pass quietly.
"""

import ast
from pathlib import Path
from typing import Final

import pytest

from tests.support.paths import SRC

SECURITY_SOURCE: Final = SRC / "yakiire" / "security"

FORBIDDEN_MODULES: Final = frozenset(
    {
        "socket",
        "http",
        "urllib.request",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "subprocess",
        "importlib",
        "runpy",
        "pickle",
        "marshal",
        "shelve",
        "tempfile",
        "shutil",
        "zipfile",
        "tarfile",
        "gzip",
        "bz2",
        "lzma",
        "zlib",
    }
)
FORBIDDEN_BARE_CALLS: Final = frozenset({"eval", "exec", "compile", "__import__", "open"})
FORBIDDEN_OS_CALLS: Final = frozenset(
    {
        "system",
        "popen",
        "fork",
        "forkpty",
        "kill",
        "killpg",
        "startfile",
        "open",
        "write",
        "remove",
        "unlink",
        "rename",
        "replace",
        "mkdir",
        "makedirs",
        "rmdir",
        "removedirs",
        "chmod",
        "chown",
        "symlink",
        "link",
        "truncate",
        "ftruncate",
        "utime",
        "mkfifo",
        "mknod",
    }
)
FORBIDDEN_OS_PREFIXES: Final = ("exec", "spawn")
FORBIDDEN_DOTTED_CALLS: Final = frozenset({"io.open", "io.FileIO", "builtins.open"})
FORBIDDEN_METHODS: Final = frozenset(
    {
        "write_text",
        "write_bytes",
        "read_text",
        "read_bytes",
        "open",
        "mkdir",
        "touch",
        "unlink",
        "rmdir",
        "rename",
        "chmod",
        "symlink_to",
        "hardlink_to",
        "truncate",
    }
)
NAMES_A_GETATTR_MAY_NOT_REACH: Final = (
    FORBIDDEN_BARE_CALLS | FORBIDDEN_OS_CALLS | FORBIDDEN_METHODS | frozenset(FORBIDDEN_MODULES)
)


def banned_module(name: str) -> bool:
    """`name` is a forbidden module or lies below one (`http.client`, `urllib.request.x`)."""
    return any(name == banned or name.startswith(f"{banned}.") for banned in FORBIDDEN_MODULES)


def dotted(node: ast.expr) -> str | None:
    """`a.b.c` for a chain of names and attributes, else None."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        head = dotted(node.value)
        return None if head is None else f"{head}.{node.attr}"
    return None


def imports_of(tree: ast.AST) -> tuple[list[tuple[int, str]], dict[str, str]]:
    """The (line, module) of each import, and what each name an import binds stands for."""
    found: list[tuple[int, str]] = []
    bound: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((node.lineno, alias.name))
                bound[alias.asname or alias.name.partition(".")[0]] = (
                    alias.name if alias.asname else alias.name.partition(".")[0]
                )
        elif isinstance(node, ast.ImportFrom) and node.module is not None and node.level == 0:
            for alias in node.names:
                found.append((node.lineno, f"{node.module}.{alias.name}"))
                bound[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return found, bound


def call_problem(node: ast.Call, bound: dict[str, str]) -> str | None:
    """What is wrong with this call, or None."""
    name = dotted(node.func)
    if name is not None:
        head, _, rest = name.partition(".")
        full = f"{bound.get(head, head)}.{rest}" if rest else bound.get(head, head)
        problem = _named_call_problem(full)
        if problem is not None:
            return problem
    if isinstance(node.func, ast.Attribute) and node.func.attr in FORBIDDEN_METHODS:
        return f"a call of .{node.func.attr}()"
    return _getattr_problem(node, name)


def _named_call_problem(full: str) -> str | None:
    if full in FORBIDDEN_BARE_CALLS:
        return f"a call of {full}()"
    if full in FORBIDDEN_DOTTED_CALLS:
        return f"a call of {full}()"
    module, _, tail = full.rpartition(".")
    if module == "os" and (tail in FORBIDDEN_OS_CALLS or tail.startswith(FORBIDDEN_OS_PREFIXES)):
        return f"a call of os.{tail}()"
    return None


def _getattr_problem(node: ast.Call, name: str | None) -> str | None:
    if name != "getattr" or len(node.args) < 2:
        return None
    named = node.args[1]
    if isinstance(named, ast.Constant) and named.value in NAMES_A_GETATTR_MAY_NOT_REACH:
        return f"getattr of {named.value!r}"
    return None


def violations(source: str) -> list[str]:
    """Each use in `source` of something the scanner may not use, as 'line: what'."""
    tree = ast.parse(source)
    imported, bound = imports_of(tree)
    problems = [
        f"{line}: an import of {module}" for line, module in imported if banned_module(module)
    ]
    problems.extend(
        f"{node.lineno}: {problem}"
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        for problem in [call_problem(node, bound)]
        if problem is not None
    )
    return sorted(problems, key=lambda each: int(each.partition(":")[0]))


# --- the checker ----------------------------------------------------------------------------------

MUST_FLAG: Final = {
    **{f"import {module}": module for module in sorted(FORBIDDEN_MODULES)},
    "import http.client": "http.client",
    "from http import client": "http.client",
    "from urllib import request": "urllib.request",
    "from urllib.request import urlopen": "urllib.request",
    "import subprocess as sp": "subprocess",
    "from subprocess import run": "subprocess",
    "from importlib import import_module": "importlib",
    "from os import remove\nremove('f')": "os.remove",
    "def f():\n    import socket": "socket",
    "eval('1')": "eval()",
    "exec('1')": "exec()",
    "compile('1', 'f', 'eval')": "compile()",
    "__import__('os')": "__import__()",
    "open('f')": "open()",
    "import os\nos.system('x')": "os.system()",
    "import os\nos.popen('x')": "os.popen()",
    "import os as o\no.remove('f')": "os.remove()",
    "from os import remove as r\nr('f')": "os.remove()",
    "import os\nos.execv('a', [])": "os.execv()",
    "import os\nos.spawnl(0, 'a')": "os.spawnl()",
    "import os\nos.open('f', 0)": "os.open()",
    "import os\nos.write(1, b'')": "os.write()",
    "import os\nos.mkdir('d')": "os.mkdir()",
    "import os\nos.makedirs('d')": "os.makedirs()",
    "import os\nos.rename('a', 'b')": "os.rename()",
    "import os\nos.replace('a', 'b')": "os.replace()",
    "import os\nos.chmod('a', 0)": "os.chmod()",
    "import os\nos.symlink('a', 'b')": "os.symlink()",
    "import os\nos.utime('a')": "os.utime()",
    "import io\nio.open('f')": "io.open()",
    "import builtins\nbuiltins.open('f')": "builtins.open()",
    "path.write_text('x')": ".write_text()",
    "path.write_bytes(b'x')": ".write_bytes()",
    "path.read_text()": ".read_text()",
    "path.read_bytes()": ".read_bytes()",
    "path.open()": ".open()",
    "path.mkdir()": ".mkdir()",
    "path.touch()": ".touch()",
    "path.unlink()": ".unlink()",
    "path.rmdir()": ".rmdir()",
    "path.rename(other)": ".rename()",
    "path.chmod(0)": ".chmod()",
    "path.symlink_to(other)": ".symlink_to()",
    "path.hardlink_to(other)": ".hardlink_to()",
    "path.truncate()": ".truncate()",
    "import os\ngetattr(os, 'system')(c)": "getattr of 'system'",
    "getattr(module, 'eval')": "getattr of 'eval'",
    "getattr(thing, 'write_text')": "getattr of 'write_text'",
}
MUST_LEAVE: Final = (
    "from urllib.parse import urlsplit\nurlsplit('x')",
    "import urllib.parse\nurllib.parse.urlsplit('x')",
    "import re\nre.compile('x')",
    "import os\nos.scandir('.')",
    "import os\nos.path.realpath('.')",
    "import os\nos.fsencode('x')",
    "import os\nos.stat('f')",
    "import os\nos.environ.get('A')",
    "from os import scandir\nscandir('.')",
    "text.replace('a', 'b')",
    "import ast\nast.parse('x')",
    "import json\njson.loads('{}')",
    "import hashlib\nhashlib.sha256()",
    "import base64\nbase64.b64decode('')",
    "from pathlib import Path\nPath.cwd()",
    "x.compile()",
    "def compile_rules():\n    pass",
    "name = 'eval'\nother = 'open'",
    "getattr(module, name)",
    "getattr(module, 'name')",
    "'socket' in names",
    "import os\nos.fspath(p)",
)


@pytest.mark.parametrize(("source", "what"), list(MUST_FLAG.items()), ids=list(MUST_FLAG))
def test_the_checker_flags_each_name_it_is_told_to_ban(source: str, what: str) -> None:
    found = violations(source)
    assert found != [], source
    assert any(what in each for each in found), found


@pytest.mark.parametrize("source", MUST_LEAVE)
def test_the_checker_leaves_alone_what_the_scanner_may_use(source: str) -> None:
    assert violations(source) == []


def test_every_module_of_the_plans_list_is_a_case_of_the_checker() -> None:
    assert set(MUST_FLAG.values()) >= FORBIDDEN_MODULES


# --- the sources ----------------------------------------------------------------------------------


def source_files() -> list[Path]:
    return sorted(SECURITY_SOURCE.rglob("*.py"))


def test_the_check_reads_every_module_of_the_scanner() -> None:
    names = {path.relative_to(SECURITY_SOURCE).as_posix() for path in source_files()}
    assert len(names) >= 30
    assert {
        "scanner.py",
        "tree.py",
        "classify.py",
        "cli.py",
        "textinput.py",
        "rules/pyast.py",
        "rules/secret.py",
        "rules/layout.py",
    } <= names


def test_no_module_of_the_scanner_uses_a_name_the_scanner_may_not() -> None:
    found = {
        path.relative_to(SECURITY_SOURCE).as_posix(): violations(path.read_text(encoding="utf-8"))
        for path in source_files()
    }
    assert {name: problems for name, problems in found.items() if problems} == {}
