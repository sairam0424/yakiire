"""Token rows of lane s12 (the supply-chain scan wiring): the `Entry` of each NEW paragraph.

`loader.wave2_tokens` hands these rows to `test_docs_ledger.py`. The row of a paragraph that already
has an `Entry` in the older ledger files is edited there, not here: two entries must not claim one
paragraph. Starts empty; the documentation units of the wave add the rows of the paragraphs
they add.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from tests.contracts.test_docs_ledger_support import Entry

TOKENS: Final[Mapping[str, tuple[Entry, ...]]] = MappingProxyType(
    {
        "README.md": (),
        "CHANGELOG.md": (),
        "SECURITY.md": (),
    }
)
