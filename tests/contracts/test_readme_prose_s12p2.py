"""README sentences that registering `scan baseline add` would otherwise make false.

Three sentences of the README spoke of the approval of a baseline as something no command does:

- the Limits bullet (it listed a command that records an approval as not built),
- the sentence of "What it reads, and what it keeps" that says what the `scan` commands write,
- the paragraph "What a scan writes, and what it can send" (it ended on the sentence that no
  command records an approval).

Pinned here, each way a reword can go wrong:

- the registered tree holds `scan baseline add`, and the Limits bullet still names the withdrawal
  of an approval as not built (the phrase the claims test pins) and names the command that records;
- no sentence of the README says that no command records an approval, or that a baseline
  suppresses nothing for now;
- the reworded text adds no backticked token, no digit, no number word and no label of a build
  plan, because the two-way ledgers hold a row for each of those and these rewords carry none.

No call here renders Typer or Rich help (the Click tree is read, never printed), and nothing reads
the clock, the terminal width or the real home folder.
"""

import re
from typing import Final

import pytest

from tests.contracts.test_docs_ledger_support import NUMBER_WORD
from tests.contracts.test_docs_support import command_at, read_doc, section, squash

README: Final = "README.md"
LIMITS: Final = "Limits you should know"
NOT_BUILT: Final = "- **Not built yet:**"
KEPT_PHRASE: Final = "records or withdraws the approval of a baseline"
FALSE_SENTENCES: Final = (
    "no command records an approval",
    "for now a baseline suppresses nothing",
)
LABEL: Final = re.compile(
    r"\b(?:wave|stream|DQ\d?|queue|tranche|OD-W2\S*|J8|S12G-\d+|PROC-\d+|D-\d+[a-z]?)\b",
    re.IGNORECASE,
)

# The reworded text, found by its own opening words so that a change inside it is seen. Each
# pattern matches the whole new fragment (its first group is the part the reword added).
FRAGMENTS: Final = {
    "the Limits bullet": re.compile(
        r"a command that withdraws the approval of a baseline (\([^)]*\))"
    ),
    "what the scan commands write": re.compile(
        r"the `scan` commands write only what `--output` and `--record` name(, apart from [^.]*)\."
    ),
    "what a scan writes": re.compile(r"(The command that records an approval [^.]*\.)"),
}


def _readme() -> str:
    return squash(read_doc(README))


def _not_built_bullet() -> str:
    bullets = [
        line
        for line in section(read_doc(README), LIMITS).splitlines()
        if line.startswith(NOT_BUILT)
    ]
    assert len(bullets) == 1, bullets
    return squash(bullets[0])


def test_the_readme_not_built_list_matches_the_commands() -> None:
    # `scan baseline add` is registered, so the list may not say that it is missing.
    assert command_at("scan", "baseline", "add") is not None
    bullet = _not_built_bullet()
    assert KEPT_PHRASE in bullet
    assert "scan baseline add" in bullet
    assert "for now a baseline suppresses nothing" not in bullet
    assert "no command calls it yet, so for now" not in bullet


def test_the_readme_no_longer_says_that_no_command_records_an_approval() -> None:
    text = _readme().lower()
    for sentence in FALSE_SENTENCES:
        assert sentence not in text, sentence
    assert "The command that records an approval asks for your own terminal." in _readme()


@pytest.mark.parametrize("name", sorted(FRAGMENTS))
def test_the_reworded_sentences_carry_no_backtick_and_no_number_word(name: str) -> None:
    found = FRAGMENTS[name].search(_readme())
    assert found is not None, f"the README no longer holds {name}"
    added = found.group(1)
    assert "`" not in added, added
    assert re.search(r"\d", added) is None, added
    assert NUMBER_WORD.search(added) is None, added


@pytest.mark.parametrize("name", sorted(FRAGMENTS))
def test_the_reworded_sentences_name_no_label_of_a_build_plan(name: str) -> None:
    found = FRAGMENTS[name].search(_readme())
    assert found is not None, f"the README no longer holds {name}"
    assert LABEL.search(found.group(1)) is None, found.group(1)


def test_the_scan_commands_sentence_names_the_one_command_that_also_writes_a_ledger_row() -> None:
    found = FRAGMENTS["what the scan commands write"].search(_readme())
    assert found is not None
    tail = found.group(1)
    assert tail.startswith(", apart from scan baseline add,")
    assert "your terminal" in tail
    assert command_at("scan", "baseline", "add") is not None
