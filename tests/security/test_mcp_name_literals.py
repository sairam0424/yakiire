"""Integration contract IC-01 as far as the scanner goes: one detector of the MCP files.

`core.mcpsurfaces.find_mcp_surfaces` is the only place that knows which names install an MCP
server. The contract is checked by an AST scan of the source tree for a string constant that is
exactly `.mcp.json` or `mcp.json`, with no allow-list, so a rule or an example of the scanner must
never hold one: a rule asks the detector, and an example is written with a folder in front of the
name (`tools/.mcp.json`), which the detector finds at any depth. A longer text that mentions the
name (the prose of a rule) is not such a constant.
"""

import ast
from pathlib import Path

import pytest

from tests.security.example_trees import build_example_tree
from tests.security.layout_helpers import scan_tree
from tests.support.paths import SRC
from yakiire.core import mcpsurfaces
from yakiire.security.catalog_examples import EXAMPLES

SECURITY_SOURCE = SRC / "yakiire" / "security"
MCP_FILE_NAMES = frozenset({".mcp.json", "mcp.json"})
DOT_MCP_JSON = ".mcp.json"
RULE_ID = "SCAN-AST-001"


def exact_name_literals(source: str) -> list[tuple[int, str]]:
    """(line, value) of every string constant in `source` that is exactly the name of an MCP file,
    wherever it stands: an assignment, an argument, a docstring or a part of an f-string."""
    return [
        (node.lineno, node.value)
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value in MCP_FILE_NAMES
    ]


def _source_files() -> list[Path]:
    return sorted(SECURITY_SOURCE.rglob("*.py"))


# --- the scan of the sources ---------------------------------------------------------------------


def test_no_string_constant_of_the_scanner_is_exactly_the_name_of_an_mcp_file() -> None:
    found = {
        f"{path.relative_to(SECURITY_SOURCE).as_posix()}:{line}": value
        for path in _source_files()
        for line, value in exact_name_literals(path.read_text(encoding="utf-8"))
    }
    assert found == {}


def test_the_scan_reads_every_module_of_the_scanner_including_the_examples_and_the_rules() -> None:
    names = {path.relative_to(SECURITY_SOURCE).as_posix() for path in _source_files()}
    assert {"catalog.py", "catalog_examples.py", "rules/layout.py", "rules/platform.py"} <= names


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("NAME = '.mcp.json'\n", [(1, ".mcp.json")]),
        ('NAME = "mcp.json"\n', [(1, "mcp.json")]),
        ("x = 1\nEXAMPLES = ('a', '.mcp.json')\n", [(2, ".mcp.json")]),
        ("def f():\n    '''mcp.json'''\n", [(2, "mcp.json")]),
        ("name = f'{base}{chr(46)}' + '.mcp.json'\n", [(1, ".mcp.json")]),
        ("name = f'{base}.mcp.json'\n", [(1, ".mcp.json")]),
    ],
    ids=["dot", "no-dot", "in-a-tuple", "docstring", "concatenated", "f-string-part"],
)
def test_the_scan_finds_a_constant_that_is_exactly_the_name(
    source: str, expected: list[tuple[int, str]]
) -> None:
    assert exact_name_literals(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "NAME = 'tools/.mcp.json'\n",
        "NAME = 'tools/mcp.json'\n",
        "NAME = 'notes.mcp.json.txt'\n",
        "NAME = '.MCP.JSON'\n",
        "NAME = 'a .mcp.json or mcp.json at any depth'\n",
        "NAME = 'mcp-json'\n",
        "NAME = b'.mcp.json'\n",
        "NAME = 3\n",
        "NAME = None\n",
        "NAME = ''\n",
    ],
)
def test_the_scan_leaves_a_longer_text_or_a_name_that_is_not_one_alone(source: str) -> None:
    assert exact_name_literals(source) == []


# --- the example that showed the name bare --------------------------------------------------------


def _the_dot_mcp_json_example() -> str:
    """The one positive example of SCAN-AST-001 that stands for a `.mcp.json` file."""
    named = [text for text in EXAMPLES[RULE_ID][0] if text.rsplit("/", 1)[-1] == DOT_MCP_JSON]
    assert len(named) == 1, named
    return named[0]


def test_the_example_of_the_dot_mcp_json_surface_is_a_file_of_that_name_inside_a_folder() -> None:
    example = _the_dot_mcp_json_example()
    assert "/" in example
    assert example not in MCP_FILE_NAMES


def test_the_detector_finds_the_example_at_its_depth(tmp_path: Path) -> None:
    example = _the_dot_mcp_json_example()
    root = build_example_tree(tmp_path, example)
    surfaces = mcpsurfaces.find_mcp_surfaces(root)
    assert [(each.id, each.kind, each.path) for each in surfaces] == [
        ("BAN-1", "mcp-json", example)
    ]


def test_the_example_is_still_a_finding_of_scan_ast_001_alone(tmp_path: Path) -> None:
    example = _the_dot_mcp_json_example()
    found = scan_tree(build_example_tree(tmp_path, example), "plugin")
    assert [(each.rule_id, each.file, each.excerpt) for each in found] == [
        (RULE_ID, example, "BAN-1 mcp-json")
    ]
