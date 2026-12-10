"""The size at which a plugin manifest is refused by AST-004 instead of being read for its keys.

The limit is `core.mcpsurfaces.MAX_MANIFEST_BYTES`: a manifest of exactly that many bytes is read,
one byte more is `manifest_too_large` (and the detector of MCP files reports its own ceiling on the
root for it). The test that exists for this uses a manifest far over the limit, which a limit that
is off by one would not notice.
"""

from pathlib import Path

import pytest

from tests.security.layout_helpers import MANIFEST_LIMIT, finding_keys, make_tree, scan_tree

HOOKS_MANIFEST = b'{"hooks": {}}'
MANIFEST_PATHS = [
    pytest.param("plugin.json", id="at-the-root"),
    pytest.param(".claude-plugin/plugin.json", id="in-the-plugin-folder"),
]


def _manifest(size: int) -> bytes:
    """A manifest that declares `hooks`, padded with blanks to exactly `size` bytes."""
    return HOOKS_MANIFEST + b" " * (size - len(HOOKS_MANIFEST))


@pytest.mark.parametrize("rel", MANIFEST_PATHS)
@pytest.mark.parametrize("size", [MANIFEST_LIMIT - 1, MANIFEST_LIMIT])
def test_a_manifest_of_up_to_the_limit_is_read_and_its_key_is_a_finding(
    tmp_path: Path, rel: str, size: int
) -> None:
    root = make_tree(tmp_path, {rel: _manifest(size)})
    assert finding_keys(scan_tree(root, "plugin")) == [
        ("SCAN-AST-005", rel, "plugin.json:hooks"),
    ]


@pytest.mark.parametrize("rel", MANIFEST_PATHS)
def test_a_manifest_one_byte_over_the_limit_is_not_read_and_is_a_gap(
    tmp_path: Path, rel: str
) -> None:
    root = make_tree(tmp_path, {rel: _manifest(MANIFEST_LIMIT + 1)})
    assert finding_keys(scan_tree(root, "plugin")) == [
        ("SCAN-AST-004", ".", "mcp_scan_limit"),
        ("SCAN-AST-004", rel, "manifest_too_large"),
    ]


def test_the_size_of_the_manifest_helper_is_the_size_asked_for() -> None:
    assert len(_manifest(MANIFEST_LIMIT)) == MANIFEST_LIMIT
    assert len(_manifest(MANIFEST_LIMIT + 1)) == MANIFEST_LIMIT + 1
