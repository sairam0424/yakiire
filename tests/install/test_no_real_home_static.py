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
from tests.support.paths import SRC

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

INSTALL_ROOT: Final = SRC / "yakiire" / "install"
FROZEN_MODULES: Final = ("__init__", "errors", "exitmap", "roots", "seam", "capabilities")
HOME_CALLS: Final = frozenset({"home", "expanduser", "getpwuid", "getpwnam"})
HOME_VARIABLES: Final = frozenset({"HOME", "USERPROFILE"})
ENV_READERS: Final = frozenset({"get", "getenv", "pop"})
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


class _Scanner(ast.NodeVisitor):
    def __init__(self, tree: ast.Module) -> None:
        self.findings: list[Finding] = []
        self._stack: list[str] = []
        self._docstrings = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        }

    def _add(self, rule: str, node: ast.AST) -> None:
        function = self._stack[-1] if self._stack else "<module>"
        self.findings.append(Finding(rule, function, getattr(node, "lineno", 0)))

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._stack.append(node.name)
        self.generic_visit(node)
        self._stack.pop()

    visit_FunctionDef = _function
    visit_AsyncFunctionDef = _function

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in RENAMES:
            self._add("rename", node)
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.slice, ast.Constant) and node.slice.value in HOME_VARIABLES:
            self._add("real-home", node)
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        value = node.value
        is_tilde = isinstance(value, str) and (value == "~" or value.startswith(("~/", "~\\")))
        if is_tilde and id(node) not in self._docstrings:
            self._add("real-home", node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in HOME_CALLS and isinstance(func, ast.Attribute):
            self._add("real-home", node)
        first = node.args[0] if node.args else None
        if (
            name in ENV_READERS
            and isinstance(first, ast.Constant)
            and first.value in HOME_VARIABLES
        ):
            self._add("real-home", node)
        for keyword in node.keywords:
            if keyword.arg == "shell" and not (
                isinstance(keyword.value, ast.Constant) and keyword.value.value is False
            ):
                self._add("shell", node)
        spawns = (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "subprocess"
        ) or name in {"Popen", "check_output", "check_call"}
        if spawns and name in PROCESS_CALLS:
            argv = (
                first
                if first is not None
                else next((k.value for k in node.keywords if k.arg == "args"), None)
            )
            if argv is None or isinstance(argv, ARGV_STRING_NODES):
                self._add("argv-string", node)
        self.generic_visit(node)


def scan_source(source: str) -> list[Finding]:
    tree = ast.parse(source)
    scanner = _Scanner(tree)
    scanner.visit(tree)
    return scanner.findings


def outside_default_roots(source: str, filename: str) -> list[Finding]:
    """Findings that are not the real-home reads of `roots.py::default_roots`."""
    return [
        finding
        for finding in scan_source(source)
        if not (
            finding.rule == "real-home"
            and filename == "roots.py"
            and finding.function == "default_roots"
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
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id == "os" and (
                node.attr.startswith(("exec", "spawn")) or node.attr in FORBIDDEN_OS
            ):
                found.add(f"os.{node.attr}")
        elif isinstance(node, ast.ImportFrom) and node.module == "os":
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
    assert {name: where for name, where in reads.items() if where} == {
        "roots.py": ["default_roots"]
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
}
CLEAN: Final = (
    "import os\nfrom pathlib import Path\n"
    "def f(roots, argv):\n"
    "    '''doc with ~/x in it'''\n"
    "    os.replace('a', 'b')\n"
    "    return Path('/x'), os.environ.get('PATH'), argv\n"
    "def g(argv):\n"
    "    import subprocess\n"
    "    subprocess.run(['x', '--version'], shell=False)\n"
    "    subprocess.run(argv)\n"
)


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_the_scanner_finds_each_pattern(name: str) -> None:
    source, rule = SAMPLES[name]
    assert {finding.rule for finding in scan_source(source)} == {rule}


def test_the_scanner_leaves_clean_code_alone() -> None:
    assert scan_source(CLEAN) == []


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
