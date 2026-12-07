"""The column of a PERM-001 or PERM-002 finding counts the spaces that open the line of the key.

Only spaces: a tab is no indent (as in YAML, see `frontmatter`), and the reader splits a line of the
file at a carriage return that no line feed follows, so a key can stand after blanks and a carriage
return on one line of the file. The column then counts the spaces at the start of that line and
stops at the first character that is not a space; it is approximate for such a line, as it is for
every line the scanner reads in a form other than the file's own, and these tests keep it from
drifting to a count of every kind of blank.
"""

import pytest

from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.models import RawFinding
from yakiire.security.rules.platform import perm_001, perm_002
from yakiire.security.rules.view import RuleFn

KEY_LINE = 2  # the line of the file that holds the blanks, the carriage return and the key

# What stands before the carriage return, and the column the finding then has.
PREFIXES = [
    pytest.param("", 1, id="nothing"),
    pytest.param("  ", 3, id="two-spaces"),
    pytest.param("\t", 1, id="tab"),
    pytest.param(" \t", 2, id="space-then-tab"),
    pytest.param("\t ", 1, id="tab-then-space"),
    pytest.param("   \t  ", 4, id="three-spaces-then-tab-then-spaces"),
]
RULES = [
    pytest.param(perm_001, "SCAN-PERM-001", "allowed-tools: Bash", id="PERM-001"),
    pytest.param(perm_002, "SCAN-PERM-002", "hooks: {}", id="PERM-002"),
]


def _found(rule: RuleFn, prefix: str, key_line: str) -> tuple[RawFinding, ...]:
    view = make_view(f"---\n{prefix}\r{key_line}\n---\n# Demo\n", "SKILL.md")
    return rule(view, make_ctx())


@pytest.mark.parametrize(("prefix", "column"), PREFIXES)
@pytest.mark.parametrize(("rule", "rule_id", "key_line"), RULES)
def test_the_column_counts_the_leading_spaces_of_the_line_and_stops_at_any_other_blank(
    rule: RuleFn, rule_id: str, key_line: str, prefix: str, column: int
) -> None:
    (found,) = _found(rule, prefix, key_line)
    assert (found.rule_id, found.line, found.col) == (rule_id, KEY_LINE, column)
    assert found.excerpt == key_line
