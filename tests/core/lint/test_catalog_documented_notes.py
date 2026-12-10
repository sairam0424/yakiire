"""What `lint explain` says about four behaviours a reader could not guess (defects 12, 19, 22).

The behaviours are decided and pinned elsewhere; these tests hold that the explanation of the rule
says them in plain words, so that a person who is surprised by one can find it with
`yakiire lint explain <rule>`:

- SK-CFG-001: a well-formed ignore comment that names an unknown rule, or a rule whose finding is
  an error, is silently inert (it is not a malformed comment, so the rule does not report it);
- SK-FM-003: the nesting guard counts every opening bracket of the block, quoted or not;
- SK-FM-001: the opening delimiter is exactly `---`, the closing one may be followed by spaces;
- SK-SEC-001: reported once for a skill folder and once for the plugin root that holds it.
"""

import pytest

from tests.core.lint.cli_helpers import lint, out_lines, plain
from yakiire.core.lint.catalog import BY_ID

NOTES = [
    ("SK-CFG-001", "names an unknown rule, or a rule whose finding is an error"),
    ("SK-CFG-001", "is not reported and suppresses nothing"),
    ("SK-FM-003", "counts every opening bracket of the block, quoted or not"),
    ("SK-FM-003", "more than 32 unclosed ones in plain text also fail it"),
    ("SK-FM-001", "must be exactly --- with nothing after it"),
    ("SK-FM-001", "the closing one may be followed by spaces"),
    ("SK-SEC-001", "once for the skill folder and once for the plugin root that holds it"),
]


@pytest.mark.parametrize(("rule_id", "words"), NOTES)
def test_the_rationale_of_the_rule_says_it(rule_id: str, words: str) -> None:
    assert words in BY_ID[rule_id].rationale


@pytest.mark.parametrize(("rule_id", "words"), NOTES)
def test_the_explanation_on_the_command_line_says_it(rule_id: str, words: str) -> None:
    result = lint("explain", rule_id)
    assert result.exit_code == 0
    assert words in plain(" ".join(out_lines(result)))


@pytest.mark.parametrize("rule_id", ["SK-CFG-001", "SK-FM-003", "SK-FM-001", "SK-SEC-001"])
def test_the_rationale_stays_one_line(rule_id: str) -> None:
    assert "\n" not in BY_ID[rule_id].rationale
