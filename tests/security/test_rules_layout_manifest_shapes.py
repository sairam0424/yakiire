"""SCAN-AST-005: which shapes of `experimental` count as a monitor declaration of a manifest.

Only a JSON object can hold the key `monitors`; a list or a string that holds the word does not
declare one. The positive case and the other negatives are in `test_rules_layout_plugin.py`.
"""

from pathlib import Path

import pytest

from tests.security.layout_helpers import make_tree, scan_tree


@pytest.mark.parametrize(
    "data",
    [
        b'{"experimental": ["monitors"]}',
        b'{"experimental": [{"monitors": {}}]}',
        b'{"experimental": [["monitors"]]}',
        b'{"experimental": 1}',
        b'{"experimental": true}',
    ],
)
def test_an_experimental_value_that_is_not_an_object_declares_no_monitor(
    tmp_path: Path, data: bytes
) -> None:
    root = make_tree(tmp_path, {"plugin.json": data})
    assert scan_tree(root, "plugin") == ()
