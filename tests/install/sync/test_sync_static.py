"""CT-02: the sync package has no network, no process start of its own, no write that skips the
jail, no tar extraction and no environment read, and only two modules may import core.proc.

The scan is an AST walk over every module of src/yakiire/install/sync, so a module added by a
later unit is covered at once. The same scanner function runs over planted bad modules, so a
rule that stopped firing would fail here instead of passing unseen.
"""

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.support.paths import SRC

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SYNC_ROOT: Final = SRC / "yakiire" / "install" / "sync"
PROC_MODULE: Final = "yakiire.core.proc"
PROC_IMPORTERS: Final = frozenset({"gitrun.py", "spawn.py"})
NETWORK_MODULES: Final = frozenset(
    {
        "socket",
        "socketserver",
        "ssl",
        "http",
        "urllib3",
        "httpx",
        "requests",
        "aiohttp",
        "websockets",
        "ftplib",
        "smtplib",
    }
)
NETWORK_DOTTED: Final = ("urllib.request", "urllib.response", "urllib.robotparser")
PROCESS_MODULES: Final = frozenset({"subprocess", "multiprocessing", "pty"})
OS_PROCESS_ATTRS: Final = frozenset({"system", "popen", "fork", "forkpty", "posix_spawn"})
OS_PROCESS_PREFIXES: Final = ("spawn", "exec", "posix_spawn")
OS_WRITE_ATTRS: Final = frozenset(
    {
        "replace",
        "rename",
        "renames",
        "symlink",
        "link",
        "unlink",
        "remove",
        "removedirs",
        "mkdir",
        "makedirs",
        "rmdir",
    }
)
OS_ENV_ATTRS: Final = frozenset({"environ", "environb", "getenv", "getenvb"})
PATH_WRITE_ATTRS: Final = frozenset(
    {
        "write_text",
        "write_bytes",
        "unlink",
        "mkdir",
        "rmdir",
        "rename",
        "symlink_to",
        "hardlink_to",
        "touch",
    }
)
TAR_ATTRS: Final = frozenset({"extract", "extractall"})
ASYNC_PROCESS_ATTRS: Final = frozenset(
    {
        "create_subprocess_exec",
        "create_subprocess_shell",
        "subprocess_exec",
        "subprocess_shell",
        "ProcessPoolExecutor",
    }
)
DYNAMIC_NAMES: Final = frozenset({"__import__", "import_module"})
# FsJail has a public `unlink` verb: a receiver named like a jail may call it
JAIL_RECEIVERS: Final = frozenset({"jail", "_jail"})
JAIL_PATH_VERBS: Final = frozenset({"unlink"})
READ_ONLY_OS_FLAGS: Final = frozenset(
    {"O_RDONLY", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_DIRECTORY"}
)
WRITE_MODE_CHARS: Final = "wax+"
HOME_VARIABLE: Final = "HOME"
PATTERN_SUFFIX: Final = "_PATTERN"
TEST_OPEN_MODE_PATTERN: Final = re.compile(r"[rwxabt+]{1,4}(?::[a-z0-9*]+)?")


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    module: str
    line: int


def _aliases(tree: ast.Module, module: str) -> frozenset[str]:
    """`module` and every name it is imported as, so `import os as _os` cannot hide a call."""
    names = {module}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Import):
            continue
        for alias in node.names:
            if alias.name == module and alias.asname is not None:
                names.add(alias.asname)
    return frozenset(names)


def _module_rule(dotted: str, module: str) -> str | None:
    top = dotted.split(".")[0]
    if top in NETWORK_MODULES or dotted.startswith(NETWORK_DOTTED):
        return "network"
    if top in PROCESS_MODULES or dotted.startswith("asyncio.subprocess"):
        return "process"
    if top == "shutil":
        return "shutil"
    if top == "tempfile":
        return "jail-bypass"
    is_proc = dotted == PROC_MODULE or dotted.startswith(PROC_MODULE + ".")
    return "proc-import" if is_proc and module not in PROC_IMPORTERS else None


def _os_attr_rule(attr: str) -> str | None:
    if attr in OS_PROCESS_ATTRS or attr.startswith(OS_PROCESS_PREFIXES):
        return "process"
    if attr in OS_WRITE_ATTRS:
        return "jail-bypass"
    return "environ" if attr in OS_ENV_ATTRS else None


def _is_home_key(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value == HOME_VARIABLE


def _is_jail_receiver(node: ast.expr) -> bool:
    """`jail` or `_jail`, bare or as an attribute (`self.jail`, `self._jail`)."""
    if isinstance(node, ast.Name):
        return node.id in JAIL_RECEIVERS
    return isinstance(node, ast.Attribute) and node.attr in JAIL_RECEIVERS


def _writes_by_mode(value: ast.expr, *, strict: bool) -> bool:
    """True when `value` is a mode with a write character; strict also refuses a mode that is
    not a constant (the scan cannot prove it is a read)."""
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        is_mode = TEST_OPEN_MODE_PATTERN.fullmatch(value.value) is not None
        return is_mode and any(char in value.value for char in WRITE_MODE_CHARS)
    return strict


def _is_write_open(node: ast.Call) -> bool:
    """`open(path, 'w')`, `Path(..).open('w')`, `tarfile.open(path, 'w')` and a dynamic mode."""
    func = node.func
    keyword_modes = [k.value for k in node.keywords if k.arg == "mode"]
    if isinstance(func, ast.Name) and func.id == "open":
        modes = node.args[1:2] + keyword_modes
        return any(_writes_by_mode(mode, strict=True) for mode in modes)
    if isinstance(func, ast.Attribute) and func.attr == "open":
        modes = node.args[:2] + keyword_modes
        return any(_writes_by_mode(mode, strict=False) for mode in modes)
    return False


class _Scanner(ast.NodeVisitor):
    def __init__(self, tree: ast.Module, module: str) -> None:
        self.findings: list[Finding] = []
        self._module = module
        self._os = _aliases(tree, "os")
        self._re = _aliases(tree, "re")
        self._compile_names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "re":
                self._compile_names.update(
                    alias.asname or alias.name for alias in node.names if alias.name == "compile"
                )

    def _add(self, rule: str, node: ast.AST) -> None:
        self.findings.append(Finding(rule, self._module, getattr(node, "lineno", 0)))

    def visit_Import(self, node: ast.Import) -> None:
        rules = {_module_rule(alias.name, self._module) for alias in node.names}
        for rule in sorted(rule for rule in rules if rule is not None):
            self._add(rule, node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        if any(alias.name == "*" for alias in node.names):
            self._add("star-import", node)
        if node.level > 0:
            names_proc = "proc" in module.split(".") or any(a.name == "proc" for a in node.names)
            if names_proc and self._module not in PROC_IMPORTERS:
                self._add("proc-import", node)
            return
        rules = {_module_rule(module, self._module)}
        for alias in node.names:
            rules.add(_module_rule(f"{module}.{alias.name}", self._module))
            if module == "os":
                rules.add(_os_attr_rule(alias.name))
                rules.add("jail-bypass" if alias.name == "open" else None)
            if module == "asyncio" and alias.name in ASYNC_PROCESS_ATTRS:
                rules.add("process")
        for rule in sorted(rule for rule in rules if rule is not None):
            self._add(rule, node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        base = node.value
        if isinstance(base, ast.Name) and base.id in self._os:
            rule = _os_attr_rule(node.attr)
            if rule is not None:
                self._add(rule, node)
        is_jail_verb = node.attr in JAIL_PATH_VERBS and _is_jail_receiver(base)
        if node.attr in PATH_WRITE_ATTRS and not is_jail_verb:
            self._add("jail-bypass", node)
        if node.attr in TAR_ATTRS:
            self._add("tar-extract", node)
        if node.attr in ASYNC_PROCESS_ATTRS:
            self._add("process", node)
        if node.attr in DYNAMIC_NAMES:
            self._add("dynamic-import", node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Name) and func.id in DYNAMIC_NAMES:
            self._add("dynamic-import", node)
        if isinstance(func, ast.Name) and func.id in ASYNC_PROCESS_ATTRS:
            self._add("process", node)
        if self._is_one_argument_replace(node):
            self._add("jail-bypass", node)
        if self._is_os_open(func):
            if not self._opens_read_only(node):
                self._add("jail-bypass", node)
        elif _is_write_open(node):
            self._add("open-write", node)
        is_get = isinstance(func, ast.Attribute) and func.attr == "get"
        if is_get and node.args and _is_home_key(node.args[0]):
            self._add("home-key", node)
        self.generic_visit(node)

    @staticmethod
    def _is_one_argument_replace(node: ast.Call) -> bool:
        """`x.replace(target)`: str.replace takes two arguments and FsJail.replace takes two, so a
        one-argument call is Path.replace, a move that skips the jail."""
        func = node.func
        if not isinstance(func, ast.Attribute) or func.attr != "replace" or node.keywords:
            return False
        return len(node.args) == 1 and not isinstance(node.args[0], ast.Starred)

    def _is_os_name(self, node: ast.expr) -> bool:
        return isinstance(node, ast.Name) and node.id in self._os

    def _is_os_open(self, func: ast.expr) -> bool:
        return (
            isinstance(func, ast.Attribute) and func.attr == "open" and self._is_os_name(func.value)
        )

    def _is_read_only_flag(self, node: ast.expr) -> bool:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self._is_read_only_flag(node.left) and self._is_read_only_flag(node.right)
        return (
            isinstance(node, ast.Attribute)
            and node.attr in READ_ONLY_OS_FLAGS
            and self._is_os_name(node.value)
        )

    def _opens_read_only(self, node: ast.Call) -> bool:
        """`os.open(path, flags)` whose flags are only O_RDONLY and its safe companions."""
        flags = node.args[1:2] + [k.value for k in node.keywords if k.arg == "flags"]
        return len(flags) == 1 and self._is_read_only_flag(flags[0])

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if _is_home_key(node.slice):
            self._add("home-key", node)
        self.generic_visit(node)

    def _is_compile(self, value: ast.expr) -> bool:
        if not isinstance(value, ast.Call):
            return False
        func = value.func
        if isinstance(func, ast.Name):
            return func.id in self._compile_names
        return (
            isinstance(func, ast.Attribute)
            and func.attr == "compile"
            and isinstance(func.value, ast.Name)
            and func.value.id in self._re
        )

    def check_pattern_names(self, tree: ast.Module) -> None:
        """Every module-level `re.compile` constant is named `..._PATTERN`."""
        for stmt in tree.body:
            targets: list[ast.expr]
            if isinstance(stmt, ast.Assign):
                targets, value = list(stmt.targets), stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                targets, value = [stmt.target], stmt.value
            else:
                continue
            if not self._is_compile(value):
                continue
            for target in targets:
                if isinstance(target, ast.Name) and not target.id.endswith(PATTERN_SUFFIX):
                    self._add("pattern-name", stmt)


def scan_source(source: str, module: str) -> list[Finding]:
    """The findings of one module's source; `module` is its file name (it decides core.proc)."""
    tree = ast.parse(source)
    scanner = _Scanner(tree, module)
    scanner.visit(tree)
    scanner.check_pattern_names(tree)
    return scanner.findings


def scan_tree(root: Path) -> list[Finding]:
    """The findings of every module below `root`, named by their path under it."""
    findings: list[Finding] = []
    for path in sorted(root.rglob("*.py")):
        name = path.relative_to(root).as_posix()
        findings.extend(scan_source(path.read_text(encoding="utf-8"), name))
    return findings


def rules_of(source: str, module: str = "planted.py") -> set[str]:
    return {finding.rule for finding in scan_source(source, module)}


PLANTED: Final = {
    "http-client": ("import http.client\n", "network"),
    "from-http": ("from http import client\n", "network"),
    "urllib-request": ("import urllib.request\n", "network"),
    "from-urllib-request": ("from urllib import request\n", "network"),
    "from-urllib-request-name": ("from urllib.request import urlopen\n", "network"),
    "socket": ("import socket\n", "network"),
    "ssl": ("import ssl\n", "network"),
    "requests": ("import requests\n", "network"),
    "httpx": ("import httpx\n", "network"),
    "aiohttp": ("import aiohttp\n", "network"),
    "urllib3": ("import urllib3\n", "network"),
    "subprocess": ("import subprocess\n", "process"),
    "from-subprocess": ("from subprocess import run\n", "process"),
    "multiprocessing": ("import multiprocessing\n", "process"),
    "os-system": ("import os\nos.system('x')\n", "process"),
    "os-popen": ("import os\nos.popen('x')\n", "process"),
    "os-execv": ("import os\nos.execv('/bin/sh', ['sh'])\n", "process"),
    "os-spawnl": ("import os\nos.spawnl(0, 'x')\n", "process"),
    "os-alias-fork": ("import os as _os\n_os.fork()\n", "process"),
    "from-os-system": ("from os import system\n", "process"),
    "asyncio-subprocess": ("import asyncio\nasyncio.create_subprocess_exec('x')\n", "process"),
    "asyncio-subprocess-module": ("import asyncio.subprocess\n", "process"),
    "os-replace": ("import os\nos.replace('a', 'b')\n", "jail-bypass"),
    "os-rename": ("import os\nos.rename('a', 'b')\n", "jail-bypass"),
    "os-symlink": ("import os\nos.symlink('a', 'b')\n", "jail-bypass"),
    "os-unlink": ("import os\nos.unlink('a')\n", "jail-bypass"),
    "os-remove": ("import os\nos.remove('a')\n", "jail-bypass"),
    "os-mkdir": ("import os\nos.mkdir('a')\n", "jail-bypass"),
    "os-makedirs": ("import os\nos.makedirs('a')\n", "jail-bypass"),
    "os-alias-replace": ("import os as _os\n_os.replace('a', 'b')\n", "jail-bypass"),
    "from-os-replace": ("from os import replace\n", "jail-bypass"),
    "path-write-text": ("from pathlib import Path\nPath('x').write_text('y')\n", "jail-bypass"),
    "path-write-bytes": ("from pathlib import Path\nPath('x').write_bytes(b'y')\n", "jail-bypass"),
    "path-mkdir": ("from pathlib import Path\nPath('x').mkdir()\n", "jail-bypass"),
    "path-unlink": ("from pathlib import Path\nPath('x').unlink()\n", "jail-bypass"),
    "path-replace": ("from pathlib import Path\nPath('a').replace('b')\n", "jail-bypass"),
    "path-variable-replace": ("target = make()\ntarget.replace(other)\n", "jail-bypass"),
    "unlink-on-other-receiver": ("def f(path):\n    path.unlink()\n", "jail-bypass"),
    "tempfile-mkdtemp": ("import tempfile\ntempfile.mkdtemp()\n", "jail-bypass"),
    "from-tempfile": ("from tempfile import mkstemp\n", "jail-bypass"),
    "os-open-write-flags": (
        "import os\nos.open('data.bin', os.O_WRONLY | os.O_CREAT)\n",
        "jail-bypass",
    ),
    "os-open-dynamic-flags": ("import os\nos.open('data.bin', flags)\n", "jail-bypass"),
    "os-open-no-flags": ("import os\nos.open('data.bin')\n", "jail-bypass"),
    "os-open-mixed-flags": (
        "import os\nos.open('data.bin', os.O_RDONLY | os.O_TRUNC)\n",
        "jail-bypass",
    ),
    "os-alias-open-write": (
        "import os as _os\n_os.open('data.bin', _os.O_RDWR)\n",
        "jail-bypass",
    ),
    "from-os-open": ("from os import open\n", "jail-bypass"),
    "star-import-os": ("from os import *\nreplace('a', 'b')\n", "star-import"),
    "star-import-relative": ("from . import *\n", "star-import"),
    "from-asyncio-subprocess-helper": (
        "from asyncio import create_subprocess_exec\n",
        "process",
    ),
    "bare-asyncio-subprocess-call": ("create_subprocess_shell('x')\n", "process"),
    "from-asyncio-subprocess-alias": (
        "from asyncio import create_subprocess_exec as go\ngo('x')\n",
        "process",
    ),
    "shutil": ("import shutil\nshutil.rmtree('x')\n", "shutil"),
    "from-shutil": ("from shutil import copy\n", "shutil"),
    "open-write": ("open('x', 'w')\n", "open-write"),
    "open-append-binary": ("open('x', 'ab')\n", "open-write"),
    "open-update-keyword": ("open('x', mode='r+')\n", "open-write"),
    "open-dynamic-mode": ("mode = 'w'\nopen('x', mode)\n", "open-write"),
    "path-open-write": ("from pathlib import Path\nPath('x').open('w')\n", "open-write"),
    "tar-extractall": ("import tarfile\ntarfile.open('x').extractall('y')\n", "tar-extract"),
    "tar-extract": ("member = tar.extract('m')\n", "tar-extract"),
    "environ": ("import os\nos.environ\n", "environ"),
    "environ-get": ("import os\nos.environ.get('X')\n", "environ"),
    "getenv": ("import os\nos.getenv('X')\n", "environ"),
    "from-os-environ": ("from os import environ\n", "environ"),
    "home-subscript": ("env = {}\nenv['HOME']\n", "home-key"),
    "home-get": ("env = {}\nenv.get('HOME')\n", "home-key"),
    "proc-from-core": ("from yakiire.core import proc\n", "proc-import"),
    "proc-dotted": ("import yakiire.core.proc\n", "proc-import"),
    "proc-from-module": ("from yakiire.core.proc import run\n", "proc-import"),
    "proc-relative": ("from ..core import proc\n", "proc-import"),
    "dynamic-import": ("__import__('os')\n", "dynamic-import"),
    "import-module": ("import importlib\nimportlib.import_module('x')\n", "dynamic-import"),
    "pattern-name": ("import re\nHOST = re.compile('x')\n", "pattern-name"),
    "pattern-name-from": ("from re import compile\nRATIO = compile('x')\n", "pattern-name"),
    "pattern-name-annotated": (
        "import re\nfrom typing import Final\nHOST: Final = re.compile('x')\n",
        "pattern-name",
    ),
}

CLEAN: Final = {
    "urllib-parse": "from urllib.parse import urlsplit\nurlsplit('x')\n",
    "urllib-parse-from-package": "from urllib import parse\n",
    "jail-calls": (
        "def work(jail, a, b):\n"
        "    jail.replace(a, b)\n    jail.symlink(a, b)\n    jail.mkdirs(a)\n"
        "    jail.rmtree(a)\n    jail.write_file(a, b)\n"
    ),
    "str-replace": "text = 'a'.replace('b', 'c')\n",
    "str-variable-replace": "name = make()\nname.replace('-', '_')\nname.replace('a', 'b', 1)\n",
    "jail-unlink": (
        "def work(jail, self):\n    jail.unlink('a')\n    self.jail.unlink('a')\n"
        "    self._jail.unlink('b')\n"
    ),
    "os-open-read-only": (
        "import os\nos.open('x', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)\n"
        "os.open('feed.json', flags=os.O_RDONLY)\n"
    ),
    "from-asyncio-other": "from asyncio import sleep, gather\n",
    "dataclass-replace": "from dataclasses import replace\nchanged = replace(item, a=1)\n",
    "read-open": "open('x')\nopen('x', 'rb')\nopen('x', mode='r')\n",
    "tarfile-read": (
        "import tarfile\nmembers = tarfile.open(fileobj=stream, mode='r:').getmembers()\n"
    ),
    "pattern-ok": "import re\nSYNC_X_PATTERN = re.compile('x')\n",
    "other-env-names": "values = {}\nvalues['PATH']\nvalues.get('PATH')\n",
    "os-reads": "import os\nos.lstat('x')\nos.path.join('a', 'b')\nos.getpid()\n",
    "relative-sibling": "from . import urls\n",
}


def test_the_sync_tree_exists_and_is_scanned() -> None:
    names = {path.name for path in SYNC_ROOT.rglob("*.py")}
    assert {"__init__.py", "urls.py"} <= names


def test_nothing_in_the_sync_tree_breaks_a_rule() -> None:
    assert scan_tree(SYNC_ROOT) == []


@pytest.mark.parametrize("name", sorted(PLANTED))
def test_the_scan_finds_each_planted_pattern(name: str) -> None:
    source, rule = PLANTED[name]
    assert rule in rules_of(source)


@pytest.mark.parametrize("name", sorted(CLEAN))
def test_the_scan_leaves_clean_code_alone(name: str) -> None:
    assert scan_source(CLEAN[name], "planted.py") == []


@pytest.mark.parametrize("module", ["gitrun.py", "spawn.py"])
def test_the_git_runner_and_the_spawn_module_may_import_core_proc(module: str) -> None:
    source = "from yakiire.core import proc\nfrom yakiire.core.proc import run\n"
    assert scan_source(source, module) == []


@pytest.mark.parametrize("module", ["urls.py", "engine.py", "feed.py", "release.py", "cli.py"])
def test_every_other_module_may_not_import_core_proc(module: str) -> None:
    assert "proc-import" in rules_of("from yakiire.core import proc\n", module)


def test_a_finding_names_the_rule_the_module_and_the_line() -> None:
    findings = scan_source("import os\n\nos.replace('a', 'b')\n", "bad.py")
    assert findings == [Finding("jail-bypass", "bad.py", 3)]


def test_a_bad_module_planted_in_a_tree_is_found_by_the_tree_scan(tmp_path: Path) -> None:
    root = tmp_path / "sync"
    root.mkdir()
    (root / "urls.py").write_text("from urllib.parse import urlsplit\n", encoding="utf-8")
    assert scan_tree(root) == []
    (root / "bad.py").write_text("import http.client\n", encoding="utf-8")
    assert scan_tree(root) == [Finding("network", "bad.py", 1)]


def test_a_core_proc_import_is_allowed_by_file_name_in_the_tree_scan(tmp_path: Path) -> None:
    root = tmp_path / "sync"
    root.mkdir()
    (root / "gitrun.py").write_text("from yakiire.core import proc\n", encoding="utf-8")
    (root / "engine.py").write_text("from yakiire.core import proc\n", encoding="utf-8")
    assert scan_tree(root) == [Finding("proc-import", "engine.py", 1)]
