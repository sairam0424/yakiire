"""The listening module only answers: nothing in its source can start a connection.

`http.server` imports `http.client` itself, so a check of the imports cannot see that module being
used as an attribute. Here every name and attribute of the source is read instead.
"""

from __future__ import annotations

import ast
import inspect

import pytest

from yakiire.telemetry import receiver

CONNECTING = frozenset(
    {
        "connect",
        "connect_ex",
        "create_connection",
        "sendto",
        "sendmsg",
        "HTTPConnection",
        "HTTPSConnection",
        "client",
    }
)


def used_names(tree: ast.AST) -> set[str]:
    """Every name, attribute and imported name of `tree`."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
        elif isinstance(node, ast.alias):
            found.update(node.name.split("."))
            found.add(node.asname or node.name)
    return found


def test_the_listening_module_names_nothing_that_connects() -> None:
    assert used_names(ast.parse(inspect.getsource(receiver))) & CONNECTING == set()


@pytest.mark.parametrize(
    "source",
    [
        "s.connect(a)",
        "s.connect_ex(a)",
        "socket.create_connection(a)",
        "s.sendto(b, a)",
        "s.sendmsg([b])",
        "http.client.HTTPConnection(h)",
        "http.client.HTTPSConnection(h)",
        "http.client",
        "from http import client",
    ],
)
def test_the_check_sees_each_way_to_connect(source: str) -> None:
    assert used_names(ast.parse(source)) & CONNECTING
