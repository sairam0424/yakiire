"""The rule registry: which of the 36 catalogued rules have no detector yet.

Every rule of the catalogue has its detector now: the regexes and the two multi-line scans
(`rules.patterns`), the rule functions of the code, dependency, secret, instruction, layout and
platform modules, and the derived rules and features of the last step (CHAIN-001, DOC-001,
EXEC-003 critical, the INJ-002 escalation, and the external URL inventory EXT-002). The engine that
runs them over a tree is the step after this one.

`PENDING_RULES` maps each rule that has no detector to the build step that adds it. It is empty,
and it stays as the place where a rule that is added to the catalogue before its detector is
listed: that step removes the id from the mapping and writes the rule's examples in
`catalog_examples`, and tests/security/test_catalog.py then holds the two together (a pending rule
has no examples, every other rule has both kinds and they fire at the level of the regex or, for
the rules that have none, of the rule: the files next to it). When the engine lands this module also
gains `ALL_RULES`, the per-file rule functions.

Importing this package compiles no regex. Standard library only.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

PENDING_RULES: Final[Mapping[str, str]] = MappingProxyType({})
