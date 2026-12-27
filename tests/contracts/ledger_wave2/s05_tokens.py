"""Token rows of lane s05 (the telemetry pipeline): the `Entry` of each NEW paragraph.

`loader.wave2_tokens` hands these rows to `test_docs_ledger.py`. The row of a paragraph that
already has an `Entry` in the older ledger files is edited there, not here.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from tests.contracts.test_docs_ledger_checks import cmd, code
from tests.contracts.test_docs_ledger_support import Entry

CHANGELOG_TOKENS: Final[tuple[Entry, ...]] = (
    Entry("- The hook also treats `EVAL", (code("EVAL_YAKIIRE=1"),)),
)

README_TOKENS: Final[tuple[Entry, ...]] = (
    Entry("| `yakiire dash` | A local d", (cmd("", "yakiire dash"),)),
)

TOKENS: Final[Mapping[str, tuple[Entry, ...]]] = MappingProxyType(
    {"CHANGELOG.md": CHANGELOG_TOKENS, "README.md": README_TOKENS}
)
