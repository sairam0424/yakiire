"""Number rows of lane s03 (the installer commands): none here.

The number ledger is matched in document order, and the two new numbers of the lane stand above the
paragraphs of the other lanes, so their rows are in `test_docs_ledger_numbers_readme.py`.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from tests.contracts.test_docs_ledger_support import NumberEntry

NUMBERS: Final[Mapping[str, tuple[NumberEntry, ...]]] = MappingProxyType({})
