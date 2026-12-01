"""The rule registry: which of the 36 catalogued rules have a detector yet.

At this step of the build the regexes and the two multi-line scans exist (`rules.patterns`), but
the engine that runs them over a tree does not, so the registry only records what is still to
come. `PENDING_RULES` maps each rule that has no detector to the build step that adds it; that
step removes the id from the mapping and writes the rule's examples in `catalog_examples`, and
tests/security/test_catalog.py then runs them (a landed rule needs both kinds, a pending rule has
none). When the engine lands this module also gains `ALL_RULES`, the per-file rule functions.

Importing this package compiles no regex. Standard library only.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

PENDING_RULES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "SCAN-AST-001": "S3 layout rules: one finding per error surface of core.mcpsurfaces",
        "SCAN-AST-002": "S3 layout rules: known-bad magic bytes, extensions and __pycache__",
        "SCAN-AST-003": "S3 layout rules: symlinks, FIFOs, sockets and devices in the tree",
        "SCAN-AST-004": "S3 layout rules: files that cannot be scanned (size, encoding, caps)",
        "SCAN-AST-005": "S3 layout rules: plugin code components",
        "SCAN-AST-006": "S3 layout rules: editor and VCS debris",
        "SCAN-CHAIN-001": "S4 derived rules: credential access plus network send",
        "SCAN-DEP-001": "S3 dependency rules: the unpinned install-line grammar",
        "SCAN-DOC-001": "S4 derived rules: undeclared capability",
        "SCAN-EXEC-002": "S3 code rules: the Python AST check, the regex only as a fallback",
        "SCAN-EXEC-003": "S3 code rules and S4 derived rules: decode calls, literals, critical",
        "SCAN-EXT-002": "S4 features: the external URL inventory (no finding)",
        "SCAN-INJ-002": "S3 instruction rules: hidden code points, escalation in S4",
        "SCAN-PERM-001": "S3 platform rules: unrestricted Bash in allowed-tools",
        "SCAN-PERM-002": "S3 platform rules: a hooks key in the frontmatter",
        "SCAN-SECRET-001": "S3 secret rule: a line that holds a secret-shaped string",
    }
)
