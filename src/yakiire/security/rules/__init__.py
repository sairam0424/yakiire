"""The rule registry: which of the 36 catalogued rules have a detector yet.

At this step of the build the regexes and the two multi-line scans exist (`rules.patterns`) and so
do the rule functions of the layout, instruction and platform modules, but the engine that runs
them over a tree does not, so the registry only records what is still to come. `PENDING_RULES`
maps each rule that has no detector to the build step that adds it; that step removes the id from
the mapping and writes the rule's examples in `catalog_examples`, and the tests then run them (a
landed rule needs both kinds, a pending rule has none): tests/security/test_catalog.py at the level
of the regexes, the files next to it at the level of the rule for the rules that have no regex.
When the engine lands this module also gains `ALL_RULES`, the per-file rule functions.

Importing this package compiles no regex. Standard library only.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

PENDING_RULES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "SCAN-CHAIN-001": "S4 derived rules: credential access plus network send",
        "SCAN-DEP-001": "S3 dependency rules: the unpinned install-line grammar",
        "SCAN-DOC-001": "S4 derived rules: undeclared capability",
        "SCAN-EXEC-002": "S3 code rules: the Python AST check, the regex only as a fallback",
        "SCAN-EXEC-003": "S3 code rules and S4 derived rules: decode calls, literals, critical",
        "SCAN-EXT-002": "S4 features: the external URL inventory (no finding)",
        "SCAN-SECRET-001": "S3 secret rule: a line that holds a secret-shaped string",
    }
)
