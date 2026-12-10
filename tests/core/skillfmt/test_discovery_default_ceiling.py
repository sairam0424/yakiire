"""The walk's shipped ceiling is the one of `core.mcpsurfaces` (S01 5.2).

Every other ceiling test replaces the constant with a small number, so this is the one place that
pins what a real run uses: the same 200,000 entries as the MCP surface scan, not a value of its own.
"""

import yakiire.core.skillfmt.discovery as discovery_module
from yakiire.core.mcpsurfaces import MAX_ENTRIES


def test_the_default_walk_ceiling_is_the_entry_limit_of_the_mcp_surface_scan() -> None:
    assert discovery_module.WALK_ENTRY_CAP == MAX_ENTRIES
