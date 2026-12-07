"""The sentences of the help start and end where the help puts them.

`test_cli_help_texts.py` looks for each sentence anywhere in the help, so a character added to the
end of one (or to the start of the next word) goes unseen. Here the help is padded with a blank on
each side and the sentence is looked for between blanks: the box the help is drawn in turns to
blanks in `plain`, so a sentence that is a whole option help or a whole paragraph has a blank
before and after it.
"""

import pytest

from tests.core.lint.cli_helpers import WIDE, lint, plain, runner
from tests.core.lint.test_cli_help_texts import CHECK_SENTENCES, COMMAND_SENTENCES
from yakiire.cli import app


def _padded(text: str) -> str:
    return f" {plain(text)} "


@pytest.mark.parametrize("sentence", CHECK_SENTENCES)
def test_the_check_help_has_this_sentence_between_blanks(sentence: str) -> None:
    assert f" {sentence} " in _padded(lint("check", "--help").stdout)


@pytest.mark.parametrize(("args", "sentences"), COMMAND_SENTENCES)
def test_the_help_of_the_other_commands_has_these_sentences_between_blanks(
    args: list[str], sentences: list[str]
) -> None:
    shown = _padded(lint(*args).stdout)
    for sentence in sentences:
        assert f" {sentence} " in shown, sentence


def test_the_group_sentence_is_between_blanks_in_the_group_help_and_the_root_help() -> None:
    sentence = "Check a skill against the format rules."
    assert f" {sentence} " in _padded(lint("--help").stdout)
    root = _padded(runner.invoke(app, ["--help"], env={"COLUMNS": WIDE}).stdout)
    assert f" lint {sentence} " in root


def test_the_usage_of_explain_ends_with_the_name_of_its_argument() -> None:
    assert " lint explain [OPTIONS] {RULE_ID} " in _padded(lint("explain", "--help").stdout)


def test_the_argument_of_explain_is_listed_with_its_name_and_type() -> None:
    assert " * RULE_ID <str> A rule id, like SK-WF-003. [required] " in _padded(
        lint("explain", "--help").stdout
    )
