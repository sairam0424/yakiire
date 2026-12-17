"""AST scan of src/yakiire/install: the real home is read only by `roots.default_roots`, nothing
renames, nothing runs a shell, every process call gets an argv list; and the frozen seam modules
import nothing that starts a process, opens a database or a socket."""

import ast
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.env import ISOLATED_VARIABLES
from tests.support.paths import SRC

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

INSTALL_ROOT: Final = SRC / "yakiire" / "install"
FROZEN_MODULES: Final = ("__init__", "errors", "exitmap", "roots", "seam", "capabilities")
HOME_CALLS: Final = frozenset({"home", "expanduser", "getpwuid", "getpwnam"})
OS_MODULES: Final = frozenset({"os", "posix", "nt"})
HOME_MODULES: Final = frozenset({"os", "os.path", "posixpath", "ntpath", "pwd", "pathlib"})
HOME_VARIABLES: Final = frozenset(
    {"HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA"}
)
HOME_VARIABLE_PREFIXES: Final = (
    "XDG_",
    "CLAUDE",
    "CODEX",
    "OPENCODE",
    "GEMINI",
    "CURSOR",
    "YAKIIRE",
)
# the second readers of the real process state (LENS-6): only cli*.py and default_roots may call
AMBIENT_CALLS: Final = frozenset(
    {"getcwd", "getcwdb", "cwd", "expandvars", "getlogin", "getuser", "default_roots", "home_dir"}
)
AMBIENT_MODULES: Final = frozenset({"tempfile", "getpass"})
BANNED_ATTRS: Final = frozenset({"hardlink_to", "link_to"})
DYNAMIC_IMPORTS: Final = frozenset({"__import__", "import_module"})
DYNAMIC_TARGETS: Final = frozenset(
    {"os", "posix", "nt", "pathlib", "Path", "shutil", "posixpath", "ntpath"}
)
WRITE_MODE_CHARS: Final = "wax+"
HOME_VARIABLE_SUFFIXES: Final = ("_HOME", "_DIR")
ENV_READERS: Final = frozenset({"get", "getenv", "pop", "setdefault"})
ENVIRON_NAMES: Final = frozenset({"environ", "environb"})
GETENV_NAMES: Final = frozenset({"getenv", "getenvb"})
RENAMES: Final = frozenset({"rename", "renames"})
PROCESS_CALLS: Final = frozenset({"Popen", "run", "call", "check_call", "check_output"})
ARGV_STRING_NODES: Final = (ast.Constant, ast.JoinedStr, ast.BinOp)
FORBIDDEN_IMPORTS: Final = frozenset(
    {
        "subprocess",
        "sqlite3",
        "pty",
        "multiprocessing",
        "socket",
        "socketserver",
        "ssl",
        "http",
        "urllib",
        "urllib3",
        "ftplib",
        "smtplib",
        "poplib",
        "imaplib",
        "telnetlib",
        "requests",
        "httpx",
        "aiohttp",
        "websockets",
    }
)
FORBIDDEN_OS: Final = frozenset({"system", "fork", "forkpty", "posix_spawn", "popen"})


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    function: str
    line: int


def is_home_variable(name: str) -> bool:
    """A variable that can carry the real home or a config dir below it."""
    return (
        name in HOME_VARIABLES
        or name.startswith(HOME_VARIABLE_PREFIXES)
        or name.endswith(HOME_VARIABLE_SUFFIXES)
    )


def module_names(tree: ast.Module, modules: frozenset[str]) -> frozenset[str]:
    """The local names that mean one of `modules`: the module itself and every import alias,
    so `import os as _os` cannot hide `_os.environ` from a rule written for `os.environ`."""
    names = set(modules)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Import):
            continue
        for alias in node.names:
            if alias.asname is None and alias.name.split(".")[0] in modules:
                names.add(alias.name.split(".")[0])
            elif alias.asname is not None and alias.name in modules:
                names.add(alias.asname)
    return frozenset(names)


class _Scanner(ast.NodeVisitor):
    def __init__(self, tree: ast.Module) -> None:
        self.findings: list[Finding] = []
        self._stack: list[str] = []
        self._keyed: set[int] = set()
        self._home_calls: set[str] = set()
        self._environ_names: set[str] = set()
        self._getenv_names: set[str] = set()
        self._spawn_names: dict[str, str] = {}
        self._ambient_names: set[str] = set()
        self._banned_names: set[str] = set()
        self._os_names = module_names(tree, OS_MODULES)
        self._subprocess_names = module_names(tree, frozenset({"subprocess"}))
        self._ambient_modules = module_names(tree, AMBIENT_MODULES)
        self._shutil_names = module_names(tree, frozenset({"shutil"}))
        self._docstrings = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        }
        for node in ast.walk(tree):
            if not (isinstance(node, ast.ImportFrom) and node.level == 0 and node.module):
                continue
            for alias in node.names:
                local = alias.asname or alias.name
                if node.module in HOME_MODULES | OS_MODULES and alias.name in HOME_CALLS:
                    self._home_calls.add(local)
                if node.module in OS_MODULES and alias.name in ENVIRON_NAMES:
                    self._environ_names.add(local)
                if node.module in OS_MODULES and alias.name in GETENV_NAMES:
                    self._getenv_names.add(local)
                if node.module == "subprocess" and alias.name in PROCESS_CALLS:
                    self._spawn_names[local] = alias.name
                if node.module in AMBIENT_MODULES:
                    self._ambient_names.add(local)
                if (node.module, alias.name) in {("shutil", "move"), ("os", "link")}:
                    self._banned_names.add(local)

    def _add(self, rule: str, node: ast.AST) -> None:
        function = self._stack[-1] if self._stack else "<module>"
        self.findings.append(Finding(rule, function, getattr(node, "lineno", 0)))

    def _is_environ(self, node: ast.AST) -> bool:
        """`os.environ` (or `os.environb`), or a name bound by `from os import environ`."""
        if isinstance(node, ast.Attribute):
            return (
                node.attr in ENVIRON_NAMES
                and isinstance(node.value, ast.Name)
                and node.value.id in self._os_names
            )
        return isinstance(node, ast.Name) and node.id in self._environ_names

    def _env_key(self, key: ast.expr | None, node: ast.AST) -> None:
        """An environment read must name a constant variable that is not a home variable."""
        is_constant = isinstance(key, ast.Constant) and isinstance(key.value, str)
        if not is_constant or is_home_variable(str(getattr(key, "value", ""))):
            self._add("real-home", node)

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._stack.append(node.name)
        self.generic_visit(node)
        self._stack.pop()

    visit_FunctionDef = _function
    visit_AsyncFunctionDef = _function

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in RENAMES:
            self._add("rename", node)
        if self._is_environ(node) and id(node) not in self._keyed:
            self._add("real-home", node)  # the whole environment is read
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        whole = self._is_environ(node) and isinstance(node.ctx, ast.Load)
        if whole and id(node) not in self._keyed:
            self._add("real-home", node)  # the whole environment is read

    def visit_Subscript(self, node: ast.Subscript) -> None:
        key = node.slice
        if self._is_environ(node.value):
            self._keyed.add(id(node.value))
            self._env_key(key, node)
        elif isinstance(key, ast.Constant) and key.value in HOME_VARIABLES:
            self._add("real-home", node)
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        value = node.value
        is_tilde = isinstance(value, str) and (value == "~" or value.startswith(("~/", "~\\")))
        if is_tilde and id(node) not in self._docstrings:
            self._add("real-home", node)

    def _is_home_call(self, node: ast.Call, name: str) -> bool:
        func = node.func
        if isinstance(func, ast.Attribute):
            return name in HOME_CALLS
        if isinstance(func, ast.Name) and func.id in self._home_calls:
            return True
        second = node.args[1] if len(node.args) > 1 else None
        return name == "getattr" and isinstance(second, ast.Constant) and second.value in HOME_CALLS

    def _is_ambient(self, func: ast.expr, name: str) -> bool:
        """default_roots, home_dir, the cwd, expandvars, tempfile.* and getpass.* calls."""
        if name in AMBIENT_CALLS:
            return True
        if isinstance(func, ast.Name):
            return func.id in self._ambient_names
        return (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id in self._ambient_modules
        )

    def _is_banned(self, func: ast.expr, name: str) -> bool:
        """shutil.move, os.link and Path.hardlink_to: they copy across devices or add names."""
        if isinstance(func, ast.Name):
            return func.id in self._banned_names
        if not isinstance(func, ast.Attribute):
            return False
        if name in BANNED_ATTRS:
            return True
        base = func.value
        return isinstance(base, ast.Name) and (
            (name == "move" and base.id in self._shutil_names)
            or (name == "link" and base.id in self._os_names)
        )

    def _names_os_or_pathlib(self, expr: ast.expr | None) -> bool:
        if isinstance(expr, ast.Name):
            return expr.id in self._os_names or expr.id in DYNAMIC_TARGETS
        return (
            isinstance(expr, ast.Attribute)
            and isinstance(expr.value, ast.Name)
            and expr.value.id in self._os_names
        )

    def _is_dynamic(self, node: ast.Call, name: str, first: ast.expr | None) -> bool:
        """`__import__`, `import_module`, and `getattr` on os, pathlib or shutil (a hidden call)."""
        if name in DYNAMIC_IMPORTS:
            return True
        is_getattr = isinstance(node.func, ast.Name) and name == "getattr"
        return (
            is_getattr and not self._is_home_call(node, name) and self._names_os_or_pathlib(first)
        )

    @staticmethod
    def _is_raw_write(node: ast.Call) -> bool:
        """`open(path, 'w')`: a write that never went through the jail."""
        if not (isinstance(node.func, ast.Name) and node.func.id == "open"):
            return False
        mode = node.args[1] if len(node.args) > 1 else None
        mode = mode or next((k.value for k in node.keywords if k.arg == "mode"), None)
        return (
            isinstance(mode, ast.Constant)
            and isinstance(mode.value, str)
            and any(char in mode.value for char in WRITE_MODE_CHARS)
        )

    def _scan_env_read(self, node: ast.Call, name: str, first: ast.expr | None) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and self._is_environ(func.value):
            self._keyed.add(id(func.value))
            if name in ENV_READERS:
                self._env_key(first, node)
            else:
                self._add("real-home", node)  # copy, items, keys, values, update ...
            return
        is_getenv = (
            isinstance(func, ast.Attribute)
            and name in GETENV_NAMES
            and isinstance(func.value, ast.Name)
            and func.value.id in self._os_names
        ) or (isinstance(func, ast.Name) and func.id in self._getenv_names)
        if is_getenv:
            self._env_key(first, node)
        elif (
            name in ENV_READERS
            and isinstance(first, ast.Constant)
            and first.value in HOME_VARIABLES
        ):
            self._add("real-home", node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        first = node.args[0] if node.args else None
        before = len(self.findings)
        if self._is_home_call(node, name):
            self._add("real-home", node)
        if self._is_ambient(func, name):
            self._add("ambient", node)
        if self._is_banned(func, name):
            self._add("banned-call", node)
        if self._is_dynamic(node, name, first):
            self._add("dynamic-os", node)
        if self._is_raw_write(node):
            self._add("raw-write", node)
        self._scan_env_read(node, name, first)
        for keyword in node.keywords:
            if keyword.arg == "shell" and not (
                isinstance(keyword.value, ast.Constant) and keyword.value.value is False
            ):
                self._add("shell", node)
        if isinstance(func, ast.Name):
            name = self._spawn_names.get(func.id, name)  # `from subprocess import run as go`
        spawns = (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id in self._subprocess_names
        ) or name in {"Popen", "check_output", "check_call"}
        spawns = spawns or (isinstance(func, ast.Name) and func.id in self._spawn_names)
        if spawns and name in PROCESS_CALLS:
            argv = (
                first
                if first is not None
                else next((k.value for k in node.keywords if k.arg == "args"), None)
            )
            if argv is None or isinstance(argv, ARGV_STRING_NODES):
                self._add("argv-string", node)
            has_env = any(k.arg in ("env", None) for k in node.keywords)
            if len(self.findings) == before and not has_env:
                self._add("spawn-env", node)  # a child that inherits the process environment
        self.generic_visit(node)


def scan_source(source: str) -> list[Finding]:
    tree = ast.parse(source)
    scanner = _Scanner(tree)
    scanner.visit(tree)
    return scanner.findings


def outside_default_roots(source: str, filename: str) -> list[Finding]:
    """Findings that are not the real-process reads of `roots.py::default_roots` or `cli*.py`."""
    in_cli = filename.startswith("cli") and filename.endswith(".py")
    return [
        finding
        for finding in scan_source(source)
        if not (
            (
                finding.rule in {"real-home", "ambient"}
                and filename == "roots.py"
                and finding.function == "default_roots"
            )
            or (finding.rule == "ambient" and in_cli)
        )
    ]


def install_files() -> list[Path]:
    return sorted(INSTALL_ROOT.rglob("*.py"))


def imported_roots(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


def os_process_uses(tree: ast.Module) -> set[str]:
    found: set[str] = set()
    os_names = module_names(tree, OS_MODULES)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id in os_names and (
                node.attr.startswith(("exec", "spawn")) or node.attr in FORBIDDEN_OS
            ):
                found.add(f"os.{node.attr}")
        elif isinstance(node, ast.ImportFrom) and node.module in OS_MODULES:
            found.update(
                f"os.{a.name}"
                for a in node.names
                if a.name.startswith(("exec", "spawn")) or a.name in FORBIDDEN_OS
            )
    return found


# --- the real tree ----------------------------------------------------------------------------


def test_the_install_package_exists_and_is_scanned() -> None:
    names = {path.name for path in install_files()}
    assert {"roots.py", "seam.py", "errors.py", "exitmap.py", "capabilities.py"} <= names


def test_nothing_in_the_install_package_breaks_the_rules_but_default_roots() -> None:
    bad = {
        path.name: outside_default_roots(path.read_text(), path.name) for path in install_files()
    }
    assert {name: findings for name, findings in bad.items() if findings} == {}


def test_the_real_home_is_read_in_default_roots_and_nowhere_else() -> None:
    reads = {
        path.name: [f.function for f in scan_source(path.read_text()) if f.rule == "real-home"]
        for path in install_files()
    }
    # two reads, pinned exactly: `Path.home()` and the one read of the agent config variables
    # (their names are pinned in test_the_env_variables_default_roots_reads_are_pinned)
    assert {name: where for name, where in reads.items() if where} == {
        "roots.py": ["default_roots", "default_roots"]
    }


@pytest.mark.parametrize("module", FROZEN_MODULES)
def test_a_frozen_module_imports_no_process_database_or_network_module(module: str) -> None:
    tree = ast.parse((INSTALL_ROOT / f"{module}.py").read_text())
    assert imported_roots(tree) & FORBIDDEN_IMPORTS == set()
    assert os_process_uses(tree) == set()


@pytest.mark.parametrize("module", FROZEN_MODULES)
def test_a_frozen_module_imports_only_the_standard_library_and_the_package(module: str) -> None:
    tree = ast.parse((INSTALL_ROOT / f"{module}.py").read_text())
    allowed = set(sys.stdlib_module_names) | {"yakiire"}
    assert imported_roots(tree) - allowed == set()


# --- the scanner on small samples (so a blind scanner cannot pass) ---------------------------

SAMPLES: Final = {
    "path-home": ("from pathlib import Path\ndef f():\n    return Path.home()\n", "real-home"),
    "expanduser": ("import os\ndef f():\n    return os.path.expanduser('x')\n", "real-home"),
    "environ-subscript": ("import os\ndef f():\n    return os.environ['HOME']\n", "real-home"),
    "getenv": ("import os\ndef f():\n    return os.getenv('HOME')\n", "real-home"),
    "environ-get": ("import os\ndef f():\n    return os.environ.get('HOME', '')\n", "real-home"),
    "getpwuid": ("import pwd\ndef f():\n    return pwd.getpwuid(0)\n", "real-home"),
    "tilde-literal": ("def f():\n    return '~/.agents/skills'\n", "real-home"),
    "xdg-environ-get": (
        "import os\ndef f():\n    return os.environ.get('XDG_CONFIG_HOME')\n",
        "real-home",
    ),
    "xdg-getenv": ("import os\ndef f():\n    return os.getenv('XDG_DATA_HOME', '')\n", "real-home"),
    "xdg-subscript": (
        "import os\ndef f():\n    return os.environ['XDG_STATE_HOME']\n",
        "real-home",
    ),
    "config-dir": (
        "import os\ndef f():\n    return os.environ.get('CLAUDE_CONFIG_DIR')\n",
        "real-home",
    ),
    "agent-home": ("import os\ndef f():\n    return os.environ.get('CODEX_HOME')\n", "real-home"),
    "home-drive": ("import os\ndef f():\n    return os.environ.get('HOMEDRIVE')\n", "real-home"),
    "dynamic-name": ("import os\ndef f(name):\n    return os.environ.get(name)\n", "real-home"),
    "dynamic-subscript": ("import os\ndef f(name):\n    return os.environ[name]\n", "real-home"),
    "environ-copy": ("import os\ndef f():\n    return os.environ.copy()\n", "real-home"),
    "environ-items": (
        "import os\ndef f():\n    return list(os.environ.items())\n",
        "real-home",
    ),
    "environ-dict": ("import os\ndef f():\n    return dict(os.environ)\n", "real-home"),
    "environ-iteration": (
        "import os\ndef f():\n    return [name for name in os.environ]\n",
        "real-home",
    ),
    "from-environ-get": (
        "from os import environ\ndef f():\n    return environ.get('XDG_CACHE_HOME')\n",
        "real-home",
    ),
    "from-environ-whole": (
        "from os import environ\ndef f():\n    return dict(environ)\n",
        "real-home",
    ),
    "from-getenv": (
        "from os import getenv\ndef f():\n    return getenv('XDG_CONFIG_HOME')\n",
        "real-home",
    ),
    "from-expanduser": (
        "from os.path import expanduser\ndef f():\n    return expanduser('x')\n",
        "real-home",
    ),
    "aliased-expanduser": (
        "from os.path import expanduser as eu\ndef f():\n    return eu('x')\n",
        "real-home",
    ),
    "from-getpwuid": ("from pwd import getpwuid\ndef f():\n    return getpwuid(0)\n", "real-home"),
    "getattr-expanduser": (
        "import os\ndef f():\n    return getattr(os.path, 'expanduser')('x')\n",
        "real-home",
    ),
    "path-method": (
        "from pathlib import Path\ndef f(p):\n    return Path(p).expanduser()\n",
        "real-home",
    ),
    "os-rename": ("import os\ndef f(a, b):\n    os.rename(a, b)\n", "rename"),
    "path-rename": ("def f(p, q):\n    p.rename(q)\n", "rename"),
    "shell-true": ("import subprocess\ndef f():\n    subprocess.run(['x'], shell=True)\n", "shell"),
    "shell-variable": (
        "import subprocess\ndef f(s):\n    subprocess.run(['x'], shell=s)\n",
        "shell",
    ),
    "string-command": ("import subprocess\ndef f():\n    subprocess.run('ls -l')\n", "argv-string"),
    "fstring-command": (
        "import subprocess\ndef f(n):\n    subprocess.Popen(f'ls {n}')\n",
        "argv-string",
    ),
    # the same rules through a module alias: `import os as _os` must not hide anything
    "aliased-os-environ-get": (
        "import os as _os\ndef f():\n    return _os.environ.get('XDG_CONFIG_HOME')\n",
        "real-home",
    ),
    "aliased-os-dynamic-name": (
        "import os as _os\ndef f(name):\n    return _os.environ.get(name)\n",
        "real-home",
    ),
    "aliased-os-environ-subscript": (
        "import os as _os\ndef f():\n    return _os.environ['XDG_STATE_HOME']\n",
        "real-home",
    ),
    "aliased-os-environ-whole": (
        "import os as _os\ndef f():\n    return dict(_os.environ)\n",
        "real-home",
    ),
    "aliased-os-environ-copy": (
        "import os as _os\ndef f():\n    return _os.environ.copy()\n",
        "real-home",
    ),
    "aliased-os-getenv": (
        "import os as _os\ndef f():\n    return _os.getenv('CODEX_HOME')\n",
        "real-home",
    ),
    "aliased-os-path-expanduser": (
        "import os.path as osp\ndef f():\n    return osp.expanduser('x')\n",
        "real-home",
    ),
    "aliased-os-rename": ("import os as _os\ndef f(a, b):\n    _os.rename(a, b)\n", "rename"),
    "aliased-subprocess-string": (
        "import subprocess as sp\ndef f():\n    sp.run('ls -l')\n",
        "argv-string",
    ),
    "from-subprocess-alias-string": (
        "from subprocess import run as go\ndef f():\n    go('ls -l')\n",
        "argv-string",
    ),
    # LENS-6: the second readers of the real process state
    "expandvars": (
        "import os\ndef f():\n    return os.path.expandvars('$HOME/x')\n",
        "ambient",
    ),
    "getcwd": ("import os\ndef f():\n    return os.getcwd()\n", "ambient"),
    "path-cwd": ("from pathlib import Path\ndef f():\n    return Path.cwd()\n", "ambient"),
    "tempfile-mkdtemp": ("import tempfile\ndef f():\n    return tempfile.mkdtemp()\n", "ambient"),
    "from-tempfile": (
        "from tempfile import gettempdir\ndef f():\n    return gettempdir()\n",
        "ambient",
    ),
    "aliased-tempfile": (
        "import tempfile as tf\ndef f():\n    return tf.TemporaryDirectory()\n",
        "ambient",
    ),
    "getpass-user": ("import getpass\ndef f():\n    return getpass.getuser()\n", "ambient"),
    "default-roots-call": (
        "from yakiire.install.roots import default_roots\ndef f():\n    return default_roots()\n",
        "ambient",
    ),
    "home-dir-call": (
        "from yakiire.core.config import home_dir\ndef f():\n    return home_dir()\n",
        "ambient",
    ),
    "home-dir-attribute": (
        "from yakiire.core import config\ndef f():\n    return config.home_dir()\n",
        "ambient",
    ),
    "shutil-move": ("import shutil\ndef f(a, b):\n    shutil.move(a, b)\n", "banned-call"),
    "aliased-shutil-move": (
        "import shutil as sh\ndef f(a, b):\n    sh.move(a, b)\n",
        "banned-call",
    ),
    "from-shutil-move": (
        "from shutil import move\ndef f(a, b):\n    move(a, b)\n",
        "banned-call",
    ),
    "os-link": ("import os\ndef f(a, b):\n    os.link(a, b)\n", "banned-call"),
    "from-os-link": ("from os import link\ndef f(a, b):\n    link(a, b)\n", "banned-call"),
    "path-hardlink-to": ("def f(p, q):\n    p.hardlink_to(q)\n", "banned-call"),
    "os-renames": ("import os\ndef f(a, b):\n    os.renames(a, b)\n", "rename"),
    "getattr-os": (
        "import os\ndef f():\n    return getattr(os, 'environ').get('XDG_CONFIG_HOME')\n",
        "dynamic-os",
    ),
    "getattr-pathlib-module": (
        "import pathlib\ndef f():\n    return getattr(pathlib, 'Path')\n",
        "dynamic-os",
    ),
    "dunder-import-os": (
        "def f():\n    return __import__('os').environ.get('CODEX_HOME')\n",
        "dynamic-os",
    ),
    "import-module-pathlib": (
        "import importlib\ndef f():\n    return importlib.import_module('pathlib')\n",
        "dynamic-os",
    ),
    "from-import-module": (
        "from importlib import import_module\ndef f():\n    return import_module('os')\n",
        "dynamic-os",
    ),
    "opencode-config": (
        "import os\ndef f():\n    return os.environ.get('OPENCODE_CONFIG')\n",
        "real-home",
    ),
    "yakiire-flag": (
        "import os\ndef f():\n    return os.environ.get('YAKIIRE_ALLOW_LOCAL_MARKETPLACE')\n",
        "real-home",
    ),
    "open-for-write": ("def f(p):\n    return open(p, 'w')\n", "raw-write"),
    "open-for-append-keyword": ("def f(p):\n    return open(p, mode='ab')\n", "raw-write"),
    "spawn-without-env": (
        "import subprocess\ndef f(argv):\n    subprocess.run(argv)\n",
        "spawn-env",
    ),
    "popen-without-env": (
        "import subprocess\ndef f(argv):\n    subprocess.Popen(argv, cwd='/x')\n",
        "spawn-env",
    ),
}
CLEAN: Final = (
    "import os\nfrom os import environ\nfrom pathlib import Path\n"
    "def home(roots):\n    return roots.home\n"
    "def f(roots, argv, env):\n"
    "    '''doc with ~/x in it'''\n"
    "    os.replace('a', 'b')\n"
    "    home(roots)\n"
    "    env.get('PATH')\n"
    "    environ.get('LANG')\n"
    "    return Path('/x'), os.environ.get('PATH'), os.environ['TMPDIR'], argv\n"
    "def g(argv, env):\n"
    "    import subprocess\n"
    "    subprocess.run(['x', '--version'], shell=False, env=env)\n"
    "    subprocess.run(argv, env=env)\n"
)


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_the_scanner_finds_each_pattern(name: str) -> None:
    source, rule = SAMPLES[name]
    assert {finding.rule for finding in scan_source(source)} == {rule}


CLEAN_ALIASED: Final = (
    "import os as _os\nimport subprocess as sp\n"
    "def f(argv, env):\n"
    "    _os.replace('a', 'b')\n"
    "    sp.run(argv, env=env)\n"
    "    sp.run(['x', '--version'], shell=False, env=env)\n"
    "    return _os.environ.get('PATH'), _os.environ['TMPDIR'], _os.getenv('LANG')\n"
)


def test_the_scanner_leaves_clean_code_alone() -> None:
    assert scan_source(CLEAN) == []


def test_the_scanner_leaves_clean_code_behind_a_module_alias_alone() -> None:
    assert scan_source(CLEAN_ALIASED) == []


def test_the_real_home_is_allowed_only_in_default_roots_of_roots_py() -> None:
    source = "from pathlib import Path\ndef default_roots():\n    return Path.home()\n"
    assert outside_default_roots(source, "roots.py") == []
    assert outside_default_roots(source, "other.py") != []
    other = source.replace("default_roots", "other_function")
    assert outside_default_roots(other, "roots.py") != []


def test_the_import_and_os_scans_see_each_spelling() -> None:
    tree = ast.parse("import subprocess\nfrom os import execvpe\nimport os\nos.execv\nos.system\n")
    assert imported_roots(tree) >= {"subprocess", "os"}
    assert os_process_uses(tree) == {"os.execvpe", "os.execv", "os.system"}


def test_the_import_and_os_scans_see_a_module_alias() -> None:
    tree = ast.parse(
        "import subprocess as sp\nimport os as _os\nimport os.path\n"
        "_os.execv\n_os.system\n_os.spawnl\n_os.environ\n"
    )
    assert imported_roots(tree) >= {"subprocess", "os"}
    assert os_process_uses(tree) == {"os.execv", "os.system", "os.spawnl"}


# --- the rule as stated: no variable that carries the home, and no way round the name check ----


def test_every_variable_the_harness_isolates_counts_as_a_home_variable() -> None:
    for name in ISOLATED_VARIABLES:
        assert is_home_variable(name), name
        source = f"import os\ndef f():\n    return os.environ.get({name!r})\n"
        assert [finding.rule for finding in scan_source(source)] == ["real-home"], name


def test_variables_that_do_not_carry_the_home_are_not_home_variables() -> None:
    for name in ("PATH", "LANG", "TMPDIR", "SHELL", "PYTHONPATH", "GIT_TERMINAL_PROMPT"):
        assert not is_home_variable(name), name


PLANTS: Final = {
    "xdg-read-in-roots": (
        "roots.py",
        "\n\ndef planted():\n    return os.environ.get('XDG_CONFIG_HOME')\n",
    ),
    "environ-copy-in-roots": ("roots.py", "\n\ndef planted():\n    return os.environ.copy()\n"),
    "bare-expanduser-in-seam": (
        "seam.py",
        "\n\nfrom os.path import expanduser\n\n\ndef planted():\n    return expanduser('x')\n",
    ),
    "aliased-getenv-in-capabilities": (
        "capabilities.py",
        "\n\nfrom os import getenv as read\n\n\ndef planted():\n    return read('CODEX_HOME')\n",
    ),
    "path-home-in-exitmap": (
        "exitmap.py",
        "\n\nfrom pathlib import Path\n\n\ndef planted():\n    return Path.home()\n",
    ),
    "aliased-xdg-read-in-roots": (
        "roots.py",
        "\n\nimport os as _os\n\n\ndef planted():\n    return _os.environ.get('XDG_CONFIG_HOME')\n",
    ),
    "aliased-dynamic-read-in-seam": (
        "seam.py",
        "\n\nimport os as _os\n\n\ndef planted(name):\n    return _os.environ.get(name)\n",
    ),
    "aliased-getenv-in-errors": (
        "errors.py",
        "\n\nimport os as _os\n\n\ndef planted():\n    return _os.getenv('HOME')\n",
    ),
}

PROCESS_PLANTS: Final = {
    "aliased-system-in-exitmap": (
        "exitmap.py",
        "\n\nimport os as _os\n\n\ndef planted():\n    _os.system('true')\n",
        "os.system",
    ),
    "aliased-execvpe-in-exitmap": (
        "exitmap.py",
        "\n\nimport os as _os\n\n\ndef planted():\n    _os.execvpe('x', ['x'], {})\n",
        "os.execvpe",
    ),
    "aliased-spawn-in-seam": (
        "seam.py",
        "\n\nimport os as _os\n\n\ndef planted():\n    _os.spawnlp(0, 'x', 'x')\n",
        "os.spawnlp",
    ),
    "from-import-alias-in-capabilities": (
        "capabilities.py",
        "\n\nfrom os import execvpe as go\n\n\ndef planted():\n    go('x', ['x'], {})\n",
        "os.execvpe",
    ),
}


@pytest.mark.parametrize("name", sorted(PLANTS))
def test_a_read_planted_in_a_real_module_is_found(name: str) -> None:
    filename, extra = PLANTS[name]
    source = (INSTALL_ROOT / filename).read_text() + extra
    found = [(f.rule, f.function) for f in outside_default_roots(source, filename)]
    assert found == [("real-home", "planted")]


@pytest.mark.parametrize("name", sorted(PROCESS_PLANTS))
def test_a_process_call_planted_in_a_frozen_module_is_found(name: str) -> None:
    filename, extra, expected = PROCESS_PLANTS[name]
    source = (INSTALL_ROOT / filename).read_text() + extra
    assert os_process_uses(ast.parse(source)) == {expected}


def test_a_second_read_inside_default_roots_is_counted_and_so_refused() -> None:
    source = (INSTALL_ROOT / "roots.py").read_text()
    planted = source.replace(
        "    home = Path.home()\n",
        "    home = Path.home() / os.environ.get('XDG_CONFIG_HOME', '')\n",
    )
    assert planted != source
    reads = [f.function for f in scan_source(planted) if f.rule == "real-home"]
    assert reads == ["default_roots", "default_roots", "default_roots"]


# --- LENS-6: ambient readers are allowed only in cli*.py and in default_roots ---------------

LIBRARY_AMBIENT: Final = (
    "from yakiire.install.roots import default_roots\ndef f():\n    return default_roots()\n"
)


def test_default_roots_planted_in_a_library_module_is_a_finding() -> None:
    for filename in ("apply.py", "sync.py", "store.py", "roots.py"):
        assert outside_default_roots(LIBRARY_AMBIENT, filename) != []


def test_the_ambient_readers_are_allowed_in_a_cli_module_and_in_default_roots() -> None:
    assert outside_default_roots(LIBRARY_AMBIENT, "cli.py") == []
    assert outside_default_roots(LIBRARY_AMBIENT, "cli_install.py") == []
    inside = (
        "import tempfile\nfrom pathlib import Path\n"
        "def default_roots():\n    return Path.cwd(), tempfile.gettempdir()\n"
    )
    assert outside_default_roots(inside, "roots.py") == []
    assert outside_default_roots(inside, "other.py") != []


def test_a_cli_module_may_not_read_the_real_home_or_rename() -> None:
    source = "import os\ndef f(a, b):\n    os.rename(a, b)\n    return os.path.expanduser('x')\n"
    assert {f.rule for f in outside_default_roots(source, "cli.py")} == {"rename", "real-home"}


def test_a_banned_call_is_refused_in_every_install_module_even_default_roots() -> None:
    source = "import shutil\ndef default_roots():\n    shutil.move('a', 'b')\n"
    assert {f.rule for f in outside_default_roots(source, "roots.py")} == {"banned-call"}


def test_a_dynamic_import_is_refused_even_in_a_cli_module() -> None:
    source = "def f():\n    return __import__('os')\n"
    assert {f.rule for f in outside_default_roots(source, "cli.py")} == {"dynamic-os"}


def test_the_env_variables_default_roots_reads_are_pinned() -> None:
    from yakiire.install.roots import AGENT_DIR_VARIABLES

    assert AGENT_DIR_VARIABLES == (
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "GEMINI_CLI_HOME",
        "CURSOR_CONFIG_DIR",
        "XDG_CONFIG_HOME",
    )
