"""`yakiire` opens no connection of its own: the sentences of the documents, and the source.

The README says in its first paragraph that nothing leaves the machine and that yakiire "opens no
connection of its own"; SECURITY.md says that no source file imports a networking library, that
every command nevertheless imports `socket` as a side effect of importing `multiprocessing`, and
that the hook does not. `test_ic_15_never_execute.py` and `test_readonly_offline_sources.py` ban
the networking modules in the security package and in the base files of the plan; they do not look
at the rest of the package, and nothing tied the sentences to anything: the sentence in the README
could be dropped and the suite stayed green. Here every module of the package is parsed (never run)
and none may import a networking module, the two facts about `socket` are checked in a fresh
interpreter, and the sentences are looked for where a reader meets them. The one exception is
`telemetry/receiver.py`, which listens on this machine while a server the user starts runs: it
imports `http.server`, `socket` and `socketserver`, and no other networking module.
"""

import ast
import subprocess
import sys
from collections.abc import Iterable
from typing import Final

import pytest

from tests.contracts.helpers_b import parse_source, relative_source, source_files
from tests.contracts.test_docs_scoped import README, SECURITY, bullet
from tests.contracts.test_docs_support import read_doc, squash

NETWORK_MODULES: Final = frozenset(
    {
        "socket",
        "socketserver",
        "ssl",
        "http",
        "urllib.request",
        "urllib3",
        "ftplib",
        "smtplib",
        "poplib",
        "imaplib",
        "telnetlib",
        "xmlrpc",
        "requests",
        "httpx",
        "aiohttp",
        "websockets",
    }
)
RECEIVER: Final = "telemetry/receiver.py"
RECEIVER_IMPORTS: Final = frozenset({"http.server", "socket", "socketserver"})
MINIMUM_MODULES: Final = 40
README_PARAGRAPH: Final = "yakiire reads the session files"
README_SENTENCE: Final = "yakiire opens no connection of its own."
SECURITY_BULLET: Final = "- No yakiire source file imports a networking library"
SECURITY_SENTENCES: Final = (
    "No yakiire source file imports a networking library, except the module that listens on "
    "this machine while a server you start runs, and none opens a connection "
    "(`urllib.parse` is imported to split and decode URLs, and makes no connection).",
    "Every command does import the standard library's `socket` module as a side effect of "
    "importing `multiprocessing` (used for large histories); no socket is created unless you "
    "start a server, and the hook does not import it.",
)
LOADED_MODULES: Final = "import sys; import {module}; print('socket' in sys.modules)"


def imported_modules(tree: ast.AST) -> set[str]:
    """The dotted name of every module an import statement of `tree` names."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module is not None:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def networking(names: Iterable[str]) -> set[str]:
    """The names that are a networking module or sit below one."""
    return {
        name
        for name in names
        if any(name == banned or name.startswith(f"{banned}.") for banned in NETWORK_MODULES)
    }


def _loads_socket(module: str) -> bool:
    ran = subprocess.run(
        [sys.executable, "-I", "-c", LOADED_MODULES.format(module=module)],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return ran.stdout.strip() == "True"


def test_no_module_of_the_package_imports_a_networking_module() -> None:
    files = list(source_files())
    assert len(files) >= MINIMUM_MODULES
    found = {
        relative_source(path): networking(imported_modules(parse_source(path))) for path in files
    }
    assert found.pop(RECEIVER) == RECEIVER_IMPORTS
    assert {path: names for path, names in found.items() if names} == {}


def test_the_readme_says_in_its_first_paragraph_that_yakiire_opens_no_connection() -> None:
    assert README_SENTENCE in squash(bullet(read_doc(README), README_PARAGRAPH))


def test_security_says_what_the_source_imports_and_what_socket_is_there_for() -> None:
    text = squash(bullet(read_doc(SECURITY), SECURITY_BULLET))
    for sentence in SECURITY_SENTENCES:
        assert sentence in text, sentence


def test_the_command_line_loads_socket_through_multiprocessing_and_the_hook_does_not() -> None:
    assert _loads_socket("yakiire.cli") is True
    assert _loads_socket("yakiire.telemetry.hook") is False


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import socket", {"socket"}),
        ("from http import client", {"http", "http.client"}),
        ("import urllib.request as r", {"urllib.request"}),
        ("from urllib import request", {"urllib.request"}),
        ("import urllib.parse", set()),
        ("from . import socket", set()),
        ("import socketserverish", set()),
    ],
    ids=["socket", "from http", "urllib.request", "from urllib", "parse", "relative", "prefix"],
)
def test_the_check_finds_a_networking_import_in_each_spelling_and_leaves_the_rest(
    source: str, expected: set[str]
) -> None:
    assert networking(imported_modules(ast.parse(source))) == expected


@pytest.mark.parametrize(
    "source",
    [
        "from http import client",
        "import urllib.request",
        "import ssl",
        "from http.server import HTTPServer",
    ],
    ids=["from http", "urllib.request", "ssl", "from http.server"],
)
def test_the_exception_of_the_receiver_covers_its_three_imports_and_no_other(source: str) -> None:
    assert networking(imported_modules(ast.parse(source))) - RECEIVER_IMPORTS
