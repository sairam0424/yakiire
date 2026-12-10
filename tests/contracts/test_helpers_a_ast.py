"""The source readers that the static contracts IC-12, IC-14 and IC-15 share.

Not a contract. A static contract passes when it finds nothing, so each reader is shown here to
find what it is meant to find, in small pieces of source: every spelling of an import (plain,
`from`, with a submodule imported as a name, inside a function), every call by its bare name, by
a module and by a method, and the files below a folder or a module that stands for itself.
"""

import ast
from pathlib import Path

import pytest

from tests.contracts.helpers_a_ast import (
    Call,
    calls_in,
    imports_in,
    matching_import,
    python_files,
    relative_name,
)
from tests.support.paths import SRC


def _tree(source: str) -> ast.Module:
    return ast.parse(source)


@pytest.mark.parametrize(
    ("source", "names"),
    [
        ("import socket", {"socket"}),
        ("import os, urllib.request", {"os", "urllib.request"}),
        ("import urllib.request as r", {"urllib.request"}),
        ("from urllib import request", {"urllib", "urllib.request"}),
        ("from urllib.request import urlopen", {"urllib.request", "urllib.request.urlopen"}),
        ("from . import sibling", set()),
        ("from .sibling import thing", set()),
        ("from ..pkg.sibling import thing", set()),
        ("def f():\n    import subprocess\n    return subprocess", {"subprocess"}),
        ("if True:\n    import zlib", {"zlib"}),
    ],
)
def test_every_spelling_of_an_import_names_what_it_imports(source: str, names: set[str]) -> None:
    assert {name for _, name in imports_in(_tree(source))} == names


def test_an_import_is_reported_with_its_line() -> None:
    assert imports_in(_tree("x = 1\nimport socket\n")) == ((2, "socket"),)


@pytest.mark.parametrize(
    ("name", "banned", "expected"),
    [
        ("socket", ("socket",), "socket"),
        ("socket.socket", ("socket",), "socket"),
        ("urllib.request.urlopen", ("urllib.request",), "urllib.request"),
        ("urllib.parse", ("urllib.request",), None),
        ("urllib", ("urllib.request",), None),
        ("sockets", ("socket",), None),
        ("http.client", ("http",), "http"),
        ("httpx", ("http",), None),
    ],
)
def test_a_banned_name_matches_itself_and_what_is_below_it_and_nothing_else(
    name: str, banned: tuple[str, ...], expected: str | None
) -> None:
    assert matching_import(name, banned) == expected


def _call(source: str) -> Call:
    (found,) = calls_in(_tree(source))
    return found


def test_a_call_by_a_bare_name() -> None:
    found = _call("eval(x)")
    assert (found.line, found.text, found.bare, found.attr, found.base) == (
        1,
        "eval",
        "eval",
        "",
        "",
    )


def test_a_call_through_a_module() -> None:
    found = _call("os.replace(a, b)")
    assert (found.text, found.bare, found.attr, found.base) == ("os.replace", "", "replace", "os")


def test_a_call_through_a_chain_of_names() -> None:
    found = _call("a.b.c.read_text()")
    assert (found.attr, found.base) == ("read_text", "a.b.c")


@pytest.mark.parametrize(
    ("source", "text", "args"),
    [
        ("f()", "f", ""),
        ("f(a, b)", "f", "a, b"),
        ("f(a, key=b)", "f", "a, key=b"),
        ("f(*rest, **options)", "f", "*rest, **options"),
        ("f(g(x), 1)", "f", "g(x), 1"),
        ("handle.load(block)", "handle.load", "block"),
        ("YAML(typ='safe').load(open(path))", "YAML(typ='safe').load", "open(path)"),
        ("YAML(typ='safe').load(open(path))", "YAML", "typ='safe'"),
    ],
)
def test_a_call_carries_the_text_of_its_arguments(source: str, text: str, args: str) -> None:
    found = next(call for call in calls_in(_tree(source)) if call.text == text)
    assert found.args == args


def test_a_method_of_a_call_has_no_simple_base() -> None:
    found = next(call for call in calls_in(_tree("Path(p).read_text()")) if call.attr)
    assert (found.text, found.attr, found.base) == ("Path(p).read_text", "read_text", "")


def test_every_call_of_a_tree_is_found_and_each_nested_call_too() -> None:
    texts = sorted(found.text for found in calls_in(_tree("f(g(x))\nh.i(j())\n")))
    assert texts == ["f", "g", "h.i", "j"]


def test_a_python_file_given_by_name_stands_for_itself(tmp_path: Path) -> None:
    (tmp_path / "one.py").write_text("x = 1\n")
    assert python_files(tmp_path / "one.py") == (tmp_path / "one.py",)


def test_a_folder_gives_its_python_files_in_name_order_at_every_depth(tmp_path: Path) -> None:
    (tmp_path / "pkg" / "sub").mkdir(parents=True)
    for rel in ("pkg/b.py", "pkg/a.py", "pkg/sub/c.py", "pkg/readme.md", "pkg/sub/d.txt"):
        (tmp_path / rel).write_text("x = 1\n")
    found = [path.relative_to(tmp_path).as_posix() for path in python_files(tmp_path / "pkg")]
    assert found == ["pkg/a.py", "pkg/b.py", "pkg/sub/c.py"]


def test_a_source_file_is_named_by_its_path_below_the_source_folder() -> None:
    assert relative_name(SRC / "yakiire" / "core" / "safeio.py") == "yakiire/core/safeio.py"


def test_the_calls_come_in_the_order_of_their_lines_and_then_of_their_text() -> None:
    source = "a(b())\nc()\nd(\n    e()\n)\n"
    assert [(call.line, call.text) for call in calls_in(_tree(source))] == [
        (1, "a"),
        (1, "b"),
        (2, "c"),
        (3, "d"),
        (4, "e"),
    ]
