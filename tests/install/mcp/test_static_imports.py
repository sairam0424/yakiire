"""Static bans of the S03 lane: no network, no process, no ambient state in the MCP commands.

The scanner covers `src/yakiire/install/mcp/**` and the three adapter modules of this lane
(`adapters/cursor.py`, `gemini.py`, `jsonmerge.py`). It takes the install root, so the tests run
it on a planted temp tree as well as on the real one. The rules mirror `test_no_real_home_static`
for the pieces that matter here and add the network and process roots of the lane contract.
"""

import ast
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
ADAPTER_MODULES: Final = ("cursor.py", "gemini.py", "jsonmerge.py")
BARRED_ROOTS: Final = frozenset(
    {
        "httpx",
        "mcp",
        "socket",
        "ssl",
        "http",
        "requests",
        "aiohttp",
        "websockets",
        "subprocess",
        "tempfile",
        "getpass",
    }
)
CLI_ONLY_ROOTS: Final = frozenset({"typer"})
CLI_ONLY_CALLS: Final = frozenset({"default_roots"})
HOME_CALLS: Final = frozenset({"home", "expanduser"})
CWD_CALLS: Final = frozenset({"getcwd", "getcwdb", "cwd"})
AMBIENT_CALLS: Final = frozenset({"default_roots", "home_dir", "expandvars", "getlogin", "getuser"})
ENVIRON_NAMES: Final = frozenset({"environ", "environb", "getenv", "getenvb"})
RENAME_NAMES: Final = frozenset({"rename", "renames"})
DYNAMIC_IMPORTS: Final = frozenset({"__import__", "import_module"})
WRITE_MODE_CHARS: Final = "wax+"


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    line: int


@dataclass(frozen=True, slots=True)
class TreeFinding:
    path: str
    rule: str
    line: int


def is_barred_module(name: str, *, is_cli: bool) -> bool:
    """A module whose import the lane never makes: network, process and temp-file roots,
    `urllib.request` (but not `urllib.parse`), and `typer` outside the one CLI module."""
    root = name.split(".")[0]
    if root in BARRED_ROOTS:
        return True
    if root in CLI_ONLY_ROOTS and not is_cli:
        return True
    return name == "urllib.request" or name.startswith("urllib.request.")


def os_aliases(tree: ast.Module) -> frozenset[str]:
    """Every local name that means the `os` module, so `import os as o` cannot hide `o.environ`."""
    names = {"os"}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Import):
            continue
        for alias in node.names:
            if alias.asname is None and alias.name.split(".")[0] == "os":
                names.add("os")
            elif alias.asname is not None and alias.name == "os":
                names.add(alias.asname)
    return frozenset(names)


def docstring_ids(tree: ast.Module) -> frozenset[int]:
    holders = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    return frozenset(
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, holders)
        and node.body
        and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
    )


def import_findings(node: ast.Import | ast.ImportFrom, *, is_cli: bool) -> list[Finding]:
    found: list[Finding] = []
    if isinstance(node, ast.Import):
        for alias in node.names:
            if is_barred_module(alias.name, is_cli=is_cli):
                found.append(Finding("import", node.lineno))
        return found
    if node.level != 0 or node.module is None:
        return found  # a relative import stays inside the package: `from . import socket`
    if is_barred_module(node.module, is_cli=is_cli):
        found.append(Finding("import", node.lineno))
    names = {alias.name for alias in node.names}
    if node.module == "urllib" and "request" in names:
        found.append(Finding("import", node.lineno))
    if node.module == "os" and names & ENVIRON_NAMES:
        found.append(Finding("environ", node.lineno))
    if node.module == "os" and names & RENAME_NAMES:
        found.append(Finding("rename", node.lineno))
    return found


def is_raw_write(node: ast.Call) -> bool:
    """A bare `open(path, 'w')`: a write that never went through the write path."""
    if not (isinstance(node.func, ast.Name) and node.func.id == "open"):
        return False
    mode = node.args[1] if len(node.args) > 1 else None
    mode = mode or next((k.value for k in node.keywords if k.arg == "mode"), None)
    return (
        isinstance(mode, ast.Constant)
        and isinstance(mode.value, str)
        and any(char in mode.value for char in WRITE_MODE_CHARS)
    )


def call_findings(node: ast.Call, *, is_cli: bool) -> list[Finding]:
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    found: list[Finding] = []
    if name in HOME_CALLS:
        found.append(Finding("home", node.lineno))
    if name in CWD_CALLS:
        found.append(Finding("cwd", node.lineno))
    if name in AMBIENT_CALLS and not (is_cli and name in CLI_ONLY_CALLS):
        found.append(Finding("ambient", node.lineno))
    if name in DYNAMIC_IMPORTS:
        found.append(Finding("dynamic-import", node.lineno))
    if is_raw_write(node):
        found.append(Finding("raw-write", node.lineno))
    return found


def scan_source(source: str, *, is_cli: bool = False) -> list[Finding]:
    """Every banned form of one module's source. `is_cli` is the `cli*.py` module of the lane,
    the only one that may import typer and call `default_roots`; it still never reads the
    environment."""
    tree = ast.parse(source)
    aliases = os_aliases(tree)
    docstrings = docstring_ids(tree)
    found: list[Finding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import | ast.ImportFrom):
            found.extend(import_findings(node, is_cli=is_cli))
        elif isinstance(node, ast.Call):
            found.extend(call_findings(node, is_cli=is_cli))
        elif isinstance(node, ast.Attribute):
            if node.attr in RENAME_NAMES:
                found.append(Finding("rename", node.lineno))
            if (
                node.attr in ENVIRON_NAMES
                and isinstance(node.value, ast.Name)
                and node.value.id in aliases
            ):
                found.append(Finding("environ", node.lineno))
        elif isinstance(node, ast.Constant) and id(node) not in docstrings:
            value = node.value
            if isinstance(value, str) and (value == "~" or value.startswith(("~/", "~\\"))):
                found.append(Finding("tilde", node.lineno))
    return sorted(found, key=lambda finding: (finding.line, finding.rule))


def lane_files(install_root: Path) -> list[Path]:
    """The files of the lane under an install root: everything below `mcp/`, plus the three
    adapter modules that exist."""
    mcp_dir = install_root / "mcp"
    files = sorted(mcp_dir.rglob("*.py")) if mcp_dir.is_dir() else []
    for name in ADAPTER_MODULES:
        candidate = install_root / "adapters" / name
        if candidate.is_file():
            files.append(candidate)
    return files


def scan_tree(install_root: Path) -> list[TreeFinding]:
    found: list[TreeFinding] = []
    for path in lane_files(install_root):
        is_cli = path.name.startswith("cli")
        source = path.read_text(encoding="utf-8")
        relative = path.relative_to(install_root).as_posix()
        found.extend(
            TreeFinding(relative, finding.rule, finding.line)
            for finding in scan_source(source, is_cli=is_cli)
        )
    return found


CLI_SOURCE: Final = (
    "import typer\nfrom yakiire.install.roots import default_roots\nroots = default_roots()\n"
)
BARRED_SOURCES: Final = (
    pytest.param("import socket", "import", id="import-socket"),
    pytest.param("from http import client", "import", id="from-http"),
    pytest.param("import http.client", "import", id="import-http-client"),
    pytest.param("import urllib.request as r", "import", id="urllib-request-as"),
    pytest.param("from urllib import request", "import", id="from-urllib-import-request"),
    pytest.param("from urllib.request import urlopen", "import", id="from-urllib-request"),
    pytest.param("import mcp.types", "import", id="third-party-mcp"),
    pytest.param("from mcp import ClientSession", "import", id="from-third-party-mcp"),
    pytest.param("import httpx", "import", id="httpx"),
    pytest.param("import ssl", "import", id="ssl"),
    pytest.param("import requests", "import", id="requests"),
    pytest.param("import aiohttp", "import", id="aiohttp"),
    pytest.param("import websockets", "import", id="websockets"),
    pytest.param("import subprocess", "import", id="subprocess"),
    pytest.param("import tempfile", "import", id="tempfile"),
    pytest.param("from tempfile import mkstemp", "import", id="from-tempfile"),
    pytest.param("import getpass", "import", id="getpass"),
    pytest.param("import typer", "import", id="typer-outside-the-cli-module"),
    pytest.param("import os\nx = os.environ['X']", "environ", id="os-environ"),
    pytest.param("import os\nx = os.getenv('X')", "environ", id="os-getenv"),
    pytest.param("import os as o\nx = o.environ", "environ", id="os-environ-through-alias"),
    pytest.param("from os import environ", "environ", id="from-os-import-environ"),
    pytest.param("from pathlib import Path\nx = Path.home()", "home", id="path-home"),
    pytest.param("import os\nx = os.path.expanduser('a')", "home", id="expanduser"),
    pytest.param("import os\nx = os.getcwd()", "cwd", id="getcwd"),
    pytest.param("from pathlib import Path\nx = Path.cwd()", "cwd", id="path-cwd"),
    pytest.param("import os\nos.rename('a', 'b')", "rename", id="os-rename"),
    pytest.param("from pathlib import Path\nPath('a').rename('b')", "rename", id="path-rename"),
    pytest.param("open('f', 'w')", "raw-write", id="open-w"),
    pytest.param("open('f', mode='ab')", "raw-write", id="open-ab-keyword"),
    pytest.param("p = '~/x'", "tilde", id="tilde-slash-constant"),
    pytest.param("p = '~'", "tilde", id="bare-tilde-constant"),
    pytest.param(
        "from yakiire.install.roots import default_roots\ndefault_roots()",
        "ambient",
        id="default-roots-outside-the-cli-module",
    ),
    pytest.param("x = __import__('socket')", "dynamic-import", id="dunder-import"),
)
ALLOWED_SOURCES: Final = (
    pytest.param("import urllib.parse", id="urllib-parse"),
    pytest.param("from urllib.parse import quote", id="from-urllib-parse"),
    pytest.param("from . import socket", id="relative-socket"),
    pytest.param("from .. import mcp", id="relative-mcp"),
    pytest.param("from yakiire.install.mcp import x", id="our-own-mcp-package"),
    pytest.param("import yakiire.install.mcp.gateway", id="our-own-mcp-module"),
    pytest.param("import asyncio\nasyncio.run(f())", id="asyncio"),
    pytest.param("import secrets\nx = secrets.token_hex(8)", id="secrets-token-hex"),
    pytest.param("import os\nos.replace('a', 'b')", id="os-replace"),
    pytest.param("import os\nfd = os.open('a', os.O_RDONLY)", id="os-open"),
    pytest.param("open('f')\nopen('f', 'rb')", id="open-for-reading"),
    pytest.param("x = roots.home\ny = roots.cwd", id="roots-attributes-are-not-calls"),
    pytest.param('def f():\n    """Writes below ~/x only in a docstring."""', id="docstring-tilde"),
    pytest.param("import os\nx = os.path.join('a', 'b')", id="os-path-join"),
)


@pytest.mark.parametrize(("source", "rule"), BARRED_SOURCES)
def test_the_scanner_flags_every_barred_form(source: str, rule: str) -> None:
    assert rule in {finding.rule for finding in scan_source(source)}


@pytest.mark.parametrize("source", ALLOWED_SOURCES)
def test_the_scanner_lets_every_allowed_form_through(source: str) -> None:
    assert scan_source(source) == []


def test_the_cli_module_alone_may_import_typer_and_call_default_roots() -> None:
    source = CLI_SOURCE
    assert scan_source(source, is_cli=True) == []
    assert {finding.rule for finding in scan_source(source)} == {"import", "ambient"}


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("import os\nx = os.environ['X']", id="os-environ"),
        pytest.param("import os\nx = os.getcwd()", id="getcwd"),
        pytest.param("from pathlib import Path\nx = Path.home()", id="path-home"),
        pytest.param("import socket", id="socket"),
        pytest.param("import tempfile", id="tempfile"),
    ],
)
def test_the_cli_module_is_still_barred_from_the_environment_and_the_network(
    source: str,
) -> None:
    assert scan_source(source, is_cli=True) != []


def test_a_finding_carries_the_line_of_the_offending_node() -> None:
    findings = scan_source("x = 1\nimport socket\ny = 2\nimport ssl\n")
    assert findings == [Finding("import", 2), Finding("import", 4)]


def test_the_lane_files_of_the_real_tree_are_never_empty() -> None:
    files = {path.relative_to(INSTALL_ROOT).as_posix() for path in lane_files(INSTALL_ROOT)}
    assert {"mcp/__init__.py", "mcp/gateway.py", "mcp/scope.py"} <= files


def test_the_real_lane_tree_has_no_barred_form() -> None:
    assert scan_tree(INSTALL_ROOT) == []


def plant(root: Path, files: dict[str, str]) -> Path:
    for relative, source in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
    return root


def test_a_planted_tree_proves_nested_files_and_the_adapter_names_are_visited(
    tmp_path: Path,
) -> None:
    root = plant(
        tmp_path / "install",
        {
            "mcp/__init__.py": '"""Docstring only."""\n',
            "mcp/deep/deeper/nested.py": "import socket\n",
            "adapters/cursor.py": "import ssl\n",
            "adapters/gemini.py": "import httpx\n",
            "adapters/jsonmerge.py": "import tempfile\n",
        },
    )
    visited = {path.relative_to(root).as_posix() for path in lane_files(root)}
    assert visited == {
        "mcp/__init__.py",
        "mcp/deep/deeper/nested.py",
        "adapters/cursor.py",
        "adapters/gemini.py",
        "adapters/jsonmerge.py",
    }
    assert {finding.path for finding in scan_tree(root)} == {
        "mcp/deep/deeper/nested.py",
        "adapters/cursor.py",
        "adapters/gemini.py",
        "adapters/jsonmerge.py",
    }


@pytest.mark.parametrize("name", ADAPTER_MODULES)
def test_each_adapter_module_is_scanned_on_its_own(tmp_path: Path, name: str) -> None:
    root = plant(tmp_path / "install", {f"adapters/{name}": "import socket\n"})
    assert [finding.path for finding in scan_tree(root)] == [f"adapters/{name}"]


def test_other_adapter_modules_are_not_part_of_the_lane(tmp_path: Path) -> None:
    root = plant(
        tmp_path / "install",
        {"adapters/claude.py": "import subprocess\n", "adapters/skills_dir.py": "import ssl\n"},
    )
    assert lane_files(root) == []
    assert scan_tree(root) == []


def test_a_tree_without_the_lane_directories_is_empty_not_an_error(tmp_path: Path) -> None:
    root = plant(tmp_path / "install", {"other.py": "import socket\n"})
    assert lane_files(root) == []


def test_a_cli_named_module_is_excused_only_for_typer_and_default_roots(tmp_path: Path) -> None:
    ambient = CLI_SOURCE
    root = plant(
        tmp_path / "install",
        {
            "mcp/cli_mcp.py": ambient + "import os\nx = os.environ['A']\n",
            "mcp/other.py": ambient,
        },
    )
    by_path = {(finding.path, finding.rule) for finding in scan_tree(root)}
    assert by_path == {
        ("mcp/cli_mcp.py", "environ"),
        ("mcp/other.py", "import"),
        ("mcp/other.py", "ambient"),
    }
