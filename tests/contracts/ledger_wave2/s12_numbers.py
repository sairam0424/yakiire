"""Number rows of lane s12 (the supply-chain scan wiring): the `NumberEntry` of each NEW paragraph.

`loader.wave2_numbers` hands these rows to `test_docs_ledger.py`. The row of a paragraph that
already has a `NumberEntry` in the older ledger files is edited there, not here: two entries must
not claim one paragraph. Starts empty; new prose of the wave uses no numbers, so it may stay empty.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from tests.contracts.test_docs_ledger_support import NumberEntry

NUMBERS: Final[Mapping[str, tuple[NumberEntry, ...]]] = MappingProxyType(
    {
        "README.md": (),
        "CHANGELOG.md": (),
        "SECURITY.md": (),
    }
)
