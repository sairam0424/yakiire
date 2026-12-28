"""Independent folder hash of the market tests: `yakiire-tree-sha256-v2`.

It never reads `yakiire.core.folderhash`: the market fixture goldens are checked against the
second implementation in `tests.core.tree_hash_reference` (stdlib only, the format is written
out there), so a mistake in one of the two shows up as a mismatch.
"""

from tests.core.tree_hash_reference import folder_hash

__all__ = ["folder_hash"]
