"""Token rows of lane s02 (the marketplace command): the `Entry` of each NEW paragraph.

`loader.wave2_tokens` hands these rows to `test_docs_ledger.py`. Only the row of `market` in the
command table holds a code token; the sentences that were added beside it hold none, and no new
sentence holds a number, so this lane has no numbers module.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from tests.contracts.test_docs_ledger_checks import cmd
from tests.contracts.test_docs_ledger_support import Entry

README_TOKENS: Final[tuple[Entry, ...]] = (
    Entry("| `yakiire market` | Manage", (cmd("", "yakiire market"),)),
)

TOKENS: Final[Mapping[str, tuple[Entry, ...]]] = MappingProxyType({"README.md": README_TOKENS})
