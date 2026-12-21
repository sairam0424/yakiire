"""Every number and every inline code token of the three documents is tied to the code, one by one.

`README.md`, `CHANGELOG.md` and `SECURITY.md` are read for two lists. The number ledger holds each
number and number word outside the example outputs (the digits of `10,000`, the digits inside
`base64`, `one`, `half`), each with the words around it and either the value of the code it is
tied to or the reason that it says nothing about the code. The token ledger holds each inline code
token and each line of a code block, by the line it is in and by its kind (an option of a command,
a command line, a rule id, a string of the code, a path that exists, an escape that the printing
helper shows, or an example with its reason), and each kind is checked against the code.

Both comparisons are two-way: a number or a token that the document has and the ledger lacks fails
the test, and so does a ledger entry that the document no longer has. A sentence that is changed
therefore has to be re-tied, in the place that the failure names.
"""

from typing import Final

import pytest

from tests.contracts.ledger_wave2.loader import wave2_numbers, wave2_tokens
from tests.contracts.test_docs_ledger_checks import group_problems
from tests.contracts.test_docs_ledger_numbers_changelog import CHANGELOG_NUMBERS
from tests.contracts.test_docs_ledger_numbers_readme import README_NUMBERS
from tests.contracts.test_docs_ledger_numbers_security import SECURITY_NUMBERS
from tests.contracts.test_docs_ledger_support import (
    Entry,
    NumberEntry,
    block_problems,
    blocks,
    number_occurrences,
    number_problems,
    scrub,
)
from tests.contracts.test_docs_ledger_tokens_changelog import CHANGELOG_TOKENS
from tests.contracts.test_docs_ledger_tokens_readme import README_TOKENS
from tests.contracts.test_docs_ledger_tokens_readme_more import README_TOKENS_MORE
from tests.contracts.test_docs_ledger_tokens_security import SECURITY_TOKENS
from tests.contracts.test_docs_support import read_doc

NUMBERS: Final[dict[str, tuple[NumberEntry, ...]]] = {
    "README.md": (*README_NUMBERS, *wave2_numbers("README.md")),
    "CHANGELOG.md": (*CHANGELOG_NUMBERS, *wave2_numbers("CHANGELOG.md")),
    "SECURITY.md": (*SECURITY_NUMBERS, *wave2_numbers("SECURITY.md")),
}
TOKENS: Final[dict[str, tuple[Entry, ...]]] = {
    "README.md": (*README_TOKENS, *README_TOKENS_MORE, *wave2_tokens("README.md")),
    "CHANGELOG.md": (*CHANGELOG_TOKENS, *wave2_tokens("CHANGELOG.md")),
    "SECURITY.md": (*SECURITY_TOKENS, *wave2_tokens("SECURITY.md")),
}
DOCUMENTS: Final = tuple(NUMBERS)


@pytest.mark.parametrize("name", DOCUMENTS)
def test_every_number_of_the_document_is_in_the_ledger_and_tied(name: str) -> None:
    found = number_occurrences(scrub(read_doc(name)))
    assert len(found) > 0
    assert number_problems(NUMBERS[name], found) == []


@pytest.mark.parametrize("name", DOCUMENTS)
def test_every_inline_code_token_of_the_document_is_in_the_ledger(name: str) -> None:
    found = blocks(scrub(read_doc(name)))
    assert len(found) > 0
    assert block_problems(TOKENS[name], found) == []


@pytest.mark.parametrize("name", DOCUMENTS)
def test_every_group_of_tokens_is_what_its_kind_says_in_the_code(name: str) -> None:
    groups = [group for entry in TOKENS[name] for group in entry.groups]
    assert len(groups) > 0
    problems = [problem for group in groups for problem in group_problems(group)]
    assert problems == []
