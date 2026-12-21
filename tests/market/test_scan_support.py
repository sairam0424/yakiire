"""Positive and negative controls for the scanners of `tests.market.support.scan`.

Each guard of this folder is only as good as the scanner under it, so every way a name can reach
the code is planted here as a file and the scanner must find it, and every look-alike (a comment,
a string, a name that is only spelled the same) must leave it empty.

Mutation check: ignoring `ImportFrom`, walking only the top level, or dropping `os.popen` from
the starter table turns the controls named after each of them red.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, scan

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")


def _plant(folder: Path, source: str, name: str = "planted.py") -> Path:
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return path


# --- imported_modules ------------------------------------------------------------------------

IMPORT_CASES: Final = {
    "plain": ("import a.b\nimport c as d\n", {"a.b", "c"}),
    "from-import names the dotted attribute": (
        "from urllib import request\nfrom socket import socket as s\n",
        {"urllib.request", "socket.socket"},
    ),
    "star import names the module": ("from socket import *\n", {"socket"}),
    "function-local": (
        "def f() -> None:\n    import socket\n    from http import client\n",
        {"socket", "http.client"},
    ),
    "type checking block": (
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import ssl\n",
        {"typing.TYPE_CHECKING", "ssl"},
    ),
    "try and except": (
        "try:\n    import requests\nexcept ImportError:\n    import httpx\n",
        {"requests", "httpx"},
    ),
    "class body": ("class A:\n    import ftplib\n", {"ftplib"}),
    "dunder import with a literal": ("__import__('http.client')\n", {"http.client"}),
    "importlib attribute with a literal": (
        "import importlib\nimportlib.import_module('ssl')\n",
        {"importlib", "ssl"},
    ),
    "import_module with a name keyword": (
        "from importlib import import_module\nimport_module(name='ftplib')\n",
        {"importlib.import_module", "ftplib"},
    ),
    "computed name": (
        "import importlib\nimportlib.import_module(name)\n",
        {"importlib", scan.DYNAMIC_IMPORT},
    ),
}


@pytest.mark.parametrize(("source", "expected"), IMPORT_CASES.values(), ids=IMPORT_CASES.keys())
def test_every_way_to_import_is_found(tmp_path: Path, source: str, expected: set[str]) -> None:
    assert scan.imported_modules(_plant(tmp_path, source)) == frozenset(expected)


def test_a_function_local_import_is_found_beside_a_module_level_one(tmp_path: Path) -> None:
    source = "import json\n\n\ndef f() -> None:\n    import socket\n"
    assert scan.imported_modules(_plant(tmp_path, source)) == {"json", "socket"}


def test_a_from_import_is_found_not_only_a_plain_one(tmp_path: Path) -> None:
    assert scan.imported_modules(_plant(tmp_path, "from ssl import wrap_socket\n")) == {
        "ssl.wrap_socket"
    }


TEXT_ONLY: Final = (
    '"""import socket"""\n'
    "# import subprocess\n"
    "# from os import system\n"
    'TEXT = "from os import system"\n'
    "OTHER = \"__import__('socket')\"\n"
    'FORMATTED = f"import {TEXT}"\n'
)


def test_comments_and_strings_import_nothing(tmp_path: Path) -> None:
    assert scan.imported_modules(_plant(tmp_path, TEXT_ONLY)) == frozenset()


def test_a_file_that_does_not_parse_fails_loudly(tmp_path: Path) -> None:
    with pytest.raises(SyntaxError):
        scan.imported_modules(_plant(tmp_path, "import (\n"))


RESOLVE_CASES: Final = {
    "same package": (("yakiire", "market"), 1, "models", "yakiire.market.models"),
    "the package itself": (("yakiire", "market"), 1, None, "yakiire.market"),
    "one level up": (("yakiire", "market"), 2, None, "yakiire"),
    "one level up with a module": (("yakiire", "market"), 2, "core", "yakiire.core"),
    "beyond the top": (("yakiire", "market"), 3, "x", None),
    "no package at all": ((), 1, "x", None),
    "absolute": (("yakiire",), 0, "os", "os"),
    "absolute without a name": (("yakiire",), 0, None, None),
}


@pytest.mark.parametrize(
    ("package", "level", "module", "expected"), RESOLVE_CASES.values(), ids=RESOLVE_CASES.keys()
)
def test_a_relative_import_resolves_against_its_package(
    package: tuple[str, ...], level: int, module: str | None, expected: str | None
) -> None:
    assert scan.resolve_from(package, level, module) == expected


def test_the_package_of_a_file_is_its_folder_below_the_root(tmp_path: Path) -> None:
    assert scan.package_of(tmp_path / "a" / "b" / "m.py", tmp_path) == ("a", "b")
    assert scan.package_of(tmp_path / "__init__.py", tmp_path) == ()
    assert scan.package_of(tmp_path / "a" / "__init__.py", tmp_path) == ("a",)


def test_a_file_outside_the_root_has_no_package(tmp_path: Path) -> None:
    inside = tmp_path / "root"
    inside.mkdir()
    assert scan.package_of(tmp_path / "elsewhere.py", inside) is None


def test_relative_imports_are_resolved_below_the_root(tmp_path: Path) -> None:
    source = "from . import sibling\nfrom .. import market\nfrom ..other import thing\n"
    path = _plant(tmp_path, source, "pkg/sub/mod.py")
    assert scan.imported_modules(path, tmp_path) == {
        "pkg.sub.sibling",
        "pkg.market",
        "pkg.other.thing",
    }


def test_a_relative_import_outside_the_root_keeps_its_dots(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    path = _plant(tmp_path, "from . import x\nfrom .m import y\n")
    assert scan.imported_modules(path, root) == {".x", ".m.y"}


# --- process_starts --------------------------------------------------------------------------

STARTER_CASES: Final = {
    "subprocess module": ("import subprocess\n", "subprocess"),
    "subprocess under another name": ("import subprocess as sp\nsp.run(['x'])\n", "subprocess"),
    "subprocess name imported": ("from subprocess import Popen as P\nP(['x'])\n", "subprocess"),
    "subprocess inside a function": ("def f() -> None:\n    import subprocess\n", "subprocess"),
    "os.system": ("import os\nos.system('x')\n", "os.system"),
    "os.popen": ("import os\nos.popen('x')\n", "os.popen"),
    "os.execvp under another name": ("import os as o\no.execvp('x', ['x'])\n", "os.execvp"),
    "os.spawnl imported by name": ("from os import spawnl as s\ns(0, 'x')\n", "os.spawnl"),
    "os.posix_spawn": ("import os\nos.posix_spawn('x', [], {})\n", "os.posix_spawn"),
    "os.fork": ("import os\npid = os.fork()\n", "os.fork"),
    "os copied to a variable": ("import os\nrunner = os\nrunner.system('x')\n", "os.system"),
    "os copied to a typed variable": (
        "import os\nrunner: object = os\nrunner.popen('x')\n",
        "os.popen",
    ),
    "os star import": ("from os import *\n", "os.*"),
    "posix.system": ("import posix\nposix.system('x')\n", "posix.system"),
    "asyncio.create_subprocess_exec": (
        "import asyncio\nasyncio.create_subprocess_exec('x')\n",
        "asyncio.create_subprocess_exec",
    ),
    "asyncio starter under another name": (
        "from asyncio import create_subprocess_shell as go\n",
        "asyncio.create_subprocess_shell",
    ),
    "loop method": (
        "async def f(loop) -> None:\n    await loop.subprocess_exec(None, 'x')\n",
        "*.subprocess_exec",
    ),
    "multiprocessing module": ("import multiprocessing\n", "multiprocessing"),
    "multiprocessing name imported": ("from multiprocessing import Pool\n", "multiprocessing"),
    "pty module": ("import pty\n", "pty"),
    "importlib literal": (
        "import importlib\nimportlib.import_module('subprocess')\n",
        "subprocess",
    ),
    "dunder import literal": ("__import__('pty')\n", "pty"),
    "module held in a variable by importlib": (
        "import importlib\nm = importlib.import_module('os')\nm.system('x')\n",
        "os.system",
    ),
}


@pytest.mark.parametrize(("source", "label"), STARTER_CASES.values(), ids=STARTER_CASES.keys())
def test_every_way_to_start_a_process_is_found(tmp_path: Path, source: str, label: str) -> None:
    assert scan.process_starts(_plant(tmp_path, source)) == [label]


NOT_STARTERS: Final = {
    "os without a starter": ("import os\nos.path.join('a')\nos.getcwd()\nos.environ.get('x')\n"),
    "asyncio without a starter": "import asyncio\nasyncio.sleep(1)\n",
    "os names that are not starters": "from os import path, getcwd\n",
    "comments and strings": (
        "# subprocess.run(['x'])\n'''os.system'''\nTEXT = 'os.popen'\nMORE = 'import pty'\n"
    ),
    "bare names without the import": "def system() -> int:\n    return 1\n\nsystem()\npopen = 2\n",
    "an unrelated run method": (
        "class Runner:\n    def run(self) -> None: ...\n\nRunner().run()\n"
    ),
    "the one allowed route": "from yakiire.core import proc\nproc.run(['x'])\n",
    "a string splitter": "import shlex\nshlex.split('a b')\n",
}


@pytest.mark.parametrize("source", NOT_STARTERS.values(), ids=NOT_STARTERS.keys())
def test_a_look_alike_starts_no_process(tmp_path: Path, source: str) -> None:
    assert scan.process_starts(_plant(tmp_path, source)) == []


def test_the_labels_of_a_file_are_sorted_and_unique(tmp_path: Path) -> None:
    source = "import subprocess\nimport os\nos.system('x')\nos.popen('x')\nsubprocess.run(['x'])\n"
    assert scan.process_starts(_plant(tmp_path, source)) == ["os.popen", "os.system", "subprocess"]


# --- proc_run_calls --------------------------------------------------------------------------

PROC_IMPORT: Final = "from yakiire.core import proc\n"
PROC_CASES: Final = {
    "module imported from core": (PROC_IMPORT + "proc.run(['git'])\n", 1),
    "two calls": (PROC_IMPORT + "proc.run(['git'])\nproc.run(['git'])\n", 2),
    "name imported under another name": (
        "from yakiire.core.proc import run as r\nr(['git'])\n",
        1,
    ),
    "module under another name": ("import yakiire.core.proc as p\np.run(['git'])\n", 1),
    "full dotted path": ("import yakiire.core.proc\nyakiire.core.proc.run(['git'])\n", 1),
    "held in a variable is two reads": (PROC_IMPORT + "fn = proc.run\nfn(['git'])\n", 2),
    "module held by importlib": (
        "import importlib\nm = importlib.import_module('yakiire.core.proc')\nm.run(['git'])\n",
        1,
    ),
    "other members of proc": (PROC_IMPORT + "proc.pick_env(['PATH'])\nproc.ProcRefused\n", 0),
    "an own function called run": ("def run() -> None: ...\n\nrun()\n", 0),
    "subprocess.run": ("import subprocess\nsubprocess.run(['x'])\n", 0),
    "comment and string": (PROC_IMPORT + "# proc.run(['git'])\nTEXT = 'proc.run'\n", 0),
    "run of another core module": ("from yakiire.core import errors\nerrors.run()\n", 0),
    "an unrelated run method": ("class A:\n    def run(self) -> None: ...\n\nA().run()\n", 0),
}


@pytest.mark.parametrize(("source", "count"), PROC_CASES.values(), ids=PROC_CASES.keys())
def test_proc_run_is_counted_however_it_is_reached(tmp_path: Path, source: str, count: int) -> None:
    assert scan.proc_run_calls(_plant(tmp_path, source)) == count


def test_a_relative_import_of_proc_is_counted(tmp_path: Path) -> None:
    source = "from ..core import proc\nproc.run(['git'])\n"
    path = _plant(tmp_path, source, "yakiire/market/gitexec.py")
    assert scan.proc_run_calls(path, tmp_path) == 1


# --- regex_assignments -----------------------------------------------------------------------

REGEX_CASES: Final = {
    "module level": ("import re\nMK_A = re.compile('a')\n", ["MK_A"]),
    "annotated": (
        "import re\nfrom typing import Final\nNAME_RE: Final = re.compile('a')\n",
        ["NAME_RE"],
    ),
    "module under another name": ("import re as r\nX = r.compile('a')\n", ["X"]),
    "name imported under another name": ("from re import compile as c\nY = c('a')\n", ["Y"]),
    "function and class level": (
        "import re\n\n\ndef f() -> None:\n    _local = re.compile('a')\n\n\n"
        "class C:\n    PAT = re.compile('b')\n",
        ["_local", "PAT"],
    ),
    "attribute target": (
        "import re\n\n\nclass C:\n    def __init__(self) -> None:\n"
        "        self.pattern = re.compile('a')\n",
        ["pattern"],
    ),
    "tuple target": ("import re\nA, B = re.compile('a'), re.compile('b')\n", ["A", "B"]),
    "subscript target is its own text": (
        "import re\nTABLE: dict[str, object] = {}\nTABLE['k'] = re.compile('a')\n",
        ["TABLE['k']"],
    ),
    "source order": (
        "import re\nSECOND = re.compile('a')\nFIRST = re.compile('b')\n",
        ["SECOND", "FIRST"],
    ),
    "a compile that is not an assignment": ("import re\nre.compile('a').match('b')\n", []),
    "other re functions": ("import re\nM = re.match('a', 'b')\nS = re.escape('x')\n", []),
    "the builtin compile": ("Z = compile('a', '<s>', 'eval')\n", []),
    "comment and string": (
        "# MK_A = re.compile('a')\nTEXT = \"X = re.compile('a')\"\n",
        [],
    ),
}


@pytest.mark.parametrize(("source", "expected"), REGEX_CASES.values(), ids=REGEX_CASES.keys())
def test_the_targets_of_a_regex_compile_are_listed_in_order(
    tmp_path: Path, source: str, expected: list[str]
) -> None:
    assert scan.regex_assignments(_plant(tmp_path, source)) == expected


# --- identifiers -----------------------------------------------------------------------------


def test_identifiers_are_names_attributes_and_import_aliases_only(tmp_path: Path) -> None:
    source = (
        "X = a.b\n"
        "from m import n as k\n"
        "import p.q as r\n"
        "import s.t\n"
        "# NAME_RE\n"
        "TEXT = 'TIME_RE'\n"
        "'''VAGUE_RE'''\n"
    )
    found = scan.identifiers(_plant(tmp_path, source))
    assert {"X", "a", "b", "n", "k", "q", "r", "t", "TEXT"} <= found
    assert not {"m", "NAME_RE", "TIME_RE", "VAGUE_RE"} & found


def test_a_name_equal_to_a_constant_is_an_identifier_in_every_position(tmp_path: Path) -> None:
    sources = (
        "x = NAME_RE\n",
        "x = lib.NAME_RE\n",
        "from lib import NAME_RE\n",
        "import lib as NAME_RE\n",
        "import lib.NAME_RE\n",
        "NAME_RE = 1\n",
    )
    for number, source in enumerate(sources):
        path = _plant(tmp_path, source, f"planted_{number}.py")
        assert "NAME_RE" in scan.identifiers(path), source


# --- the file lists --------------------------------------------------------------------------


def test_python_files_walks_subfolders_and_takes_only_sources(tmp_path: Path) -> None:
    for name in ("a.py", "sub/b.py", "sub/deeper/c.py", "notes.txt", "sub/d.pyc"):
        _plant(tmp_path, "x = 1\n", name)
    _plant(tmp_path, "x = 1\n", "__pycache__/e.cpython-313.pyc")
    found = [path.relative_to(tmp_path).as_posix() for path in scan.python_files(tmp_path)]
    assert found == ["a.py", "sub/b.py", "sub/deeper/c.py"]


def test_market_sources_are_the_sorted_sources_of_the_market_package() -> None:
    sources = scan.market_sources()
    assert scan.MARKET_DIR.parts[-3:] == ("src", "yakiire", "market")
    assert scan.MARKET_DIR / "__init__.py" in sources
    assert sources == sorted(sources)
    assert all(scan.MARKET_DIR in path.parents for path in sources)
    assert sources == scan.python_files(scan.MARKET_DIR)
