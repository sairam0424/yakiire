"""No module of the market package imports a networking module (contract C2, S02 step 4).

The sixteen names are the ones of `test_docs_offline.NETWORK_MODULES`, copied here as a literal
(this folder does not import `tests.contracts`) and matched by prefix on dotted boundaries:
`http` bans `http.client`, `socketserver` is its own name, `urllib.parse` stays allowed because
only `urllib.request` is banned. The check reads the syntax tree, so a function-local import, a
`TYPE_CHECKING` import, `from urllib import request` and `importlib.import_module("ssl")` all
count, and a comment or a string does not.

Mutation check: removing a name from `NETWORK` turns the size check and that name's control red.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, scan

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NETWORK: Final = frozenset(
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
SIXTEEN: Final = 16
# The same names written a second time, so that a name lost from `NETWORK` is seen.
EXPECTED: Final = (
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
)


def banned(imported: frozenset[str]) -> set[str]:
    """The imported names that are a networking module or below one."""
    return {
        name
        for name in imported
        if any(name == module or name.startswith(f"{module}.") for module in NETWORK)
    }


def offenders(folder: Path) -> dict[str, set[str]]:
    """Relative file name -> the networking names it imports, for every file below the folder."""
    found = {
        path.relative_to(folder).as_posix(): banned(scan.imported_modules(path))
        for path in scan.python_files(folder)
    }
    return {name: modules for name, modules in found.items() if modules}


def test_the_list_is_the_sixteen_names_of_the_offline_contract() -> None:
    assert len(NETWORK) == SIXTEEN
    assert len(EXPECTED) == SIXTEEN
    assert frozenset(EXPECTED) == NETWORK


def test_no_market_module_imports_a_networking_module() -> None:
    sources = scan.market_sources()
    assert sources != []
    assert offenders(scan.MARKET_DIR) == {}


@pytest.mark.parametrize("module", EXPECTED)
def test_each_of_the_sixteen_is_found_in_every_import_form(tmp_path: Path, module: str) -> None:
    package, _, _tail = module.rpartition(".")
    forms = {
        "plain.py": f"import {module}\n",
        "named.py": f"import {module} as net\n",
        "below.py": f"from {module} import thing\n",
        "local.py": f"def f() -> None:\n    import {module}\n",
        "literal.py": f"import importlib\nimportlib.import_module('{module}')\n",
    }
    if package:
        forms["from_parent.py"] = f"from {package} import {module.rpartition('.')[2]}\n"
    for name, source in forms.items():
        (tmp_path / name).write_text(source, encoding="utf-8")
    assert set(offenders(tmp_path)) == set(forms), module


def test_urllib_parse_is_allowed_and_urllib_request_is_not(tmp_path: Path) -> None:
    (tmp_path / "parse.py").write_text(
        "import urllib.parse\nfrom urllib.parse import quote\nfrom urllib import parse\n",
        encoding="utf-8",
    )
    (tmp_path / "request.py").write_text("from urllib import request\n", encoding="utf-8")
    assert offenders(tmp_path) == {"request.py": {"urllib.request"}}


def test_a_name_that_only_starts_like_a_networking_module_is_not_one() -> None:
    assert (
        banned(frozenset({"httpx_extra", "sockets", "requests_toolbelt", "sslx", "https"})) == set()
    )
    assert banned(frozenset({"http", "http.client", "socketserver", "xmlrpc.client"})) == {
        "http",
        "http.client",
        "socketserver",
        "xmlrpc.client",
    }


def test_comments_and_strings_import_nothing_networked(tmp_path: Path) -> None:
    source = (
        '"""import socket"""\n'
        "# import ssl\n"
        'TEXT = "from http import client"\n'
        "OTHER = \"importlib.import_module('requests')\"\n"
    )
    (tmp_path / "text_only.py").write_text(source, encoding="utf-8")
    assert offenders(tmp_path) == {}


def test_a_computed_import_is_not_a_networking_module_name_but_is_noted(tmp_path: Path) -> None:
    (tmp_path / "computed.py").write_text(
        "import importlib\nimportlib.import_module(name)\n", encoding="utf-8"
    )
    imported = scan.imported_modules(tmp_path / "computed.py")
    assert scan.DYNAMIC_IMPORT in imported
    assert banned(imported) == set()
