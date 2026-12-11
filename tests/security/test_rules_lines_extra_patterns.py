"""A line rule can read more than one constant: `LineRule.extra_patterns` (wave B1, step 18).

`SCAN-EXEC-001` reads `EXEC_001` and, since step 18, `EXEC_001_DECODE`; `SCAN-CRED-001` reads
three constants but merges their findings by hand. A rule has one finding for a line, so the
patterns of its constants are read as one: the match that starts first places the finding, and a
line that holds a match of each is one finding, not two. The same holds for a logical line (a
command that is continued over lines): two findings of one rule at two physical lines of the one
command would carry the same fingerprint (the digest is that of the joined text), which is why the
constants are read in one pass and not by two rules whose findings are merged by line.

The tests use `CRED_001` and `CRED_001_BROWSER`, which exist on their own, so that the engine is
held apart from the rule that is the first to need it.
"""

from typing import Final

import pytest

from tests.security.rule_helpers import make_ctx, make_view, places
from yakiire.security.models import LINE_WINDOW, Severity, Surface
from yakiire.security.rules.lines import LineRule, line_hits
from yakiire.security.rules.view import FileView

RULE: Final = "SCAN-CRED-001"
PRIMARY: Final = "CRED_001"
EXTRA: Final = "CRED_001_BROWSER"
BACKSLASH: Final = "\\"
AND: Final = "&& "  # what the second line of a continued command starts with below
CREDENTIAL: Final = "cat ~/.ssh/id_rsa"
STORE: Final = "cp ~/.config/chromium/Default/Cookies /tmp"
CREDENTIAL_AT: Final = CREDENTIAL.index(".ssh") + 1
STORE_AT: Final = STORE.index(".config") + 1


def rule(*, extra: tuple[str, ...] = (), logical: bool = False) -> LineRule:
    return LineRule(RULE, PRIMARY, Severity.HIGH, 0.7, logical=logical, extra_patterns=extra)


def view_of(text: str, surface: Surface = "instruction") -> FileView:
    return make_view(text, "notes.md", surface=surface, executable=surface == "code")


def found(
    text: str, line_rule: LineRule, surface: Surface = "instruction"
) -> list[tuple[str, int, int]]:
    return places(line_hits(view_of(text, surface), make_ctx(), line_rule))


def test_a_rule_reads_no_extra_constant_unless_it_names_one() -> None:
    assert rule().extra_patterns == ()
    assert found(STORE, rule()) == []


def test_a_rule_made_without_the_field_has_no_extra_constant() -> None:
    plain = LineRule(RULE, PRIMARY, Severity.HIGH, 0.7)
    assert plain.extra_patterns == ()
    assert found(STORE, plain) == []
    assert found(CREDENTIAL, plain) == [(RULE, 1, CREDENTIAL_AT)]


def test_a_rule_that_names_an_extra_constant_reads_it() -> None:
    assert found(STORE, rule(extra=(EXTRA,))) == [(RULE, 1, STORE_AT)]


def test_the_primary_constant_is_still_read_when_an_extra_one_is_named() -> None:
    assert found(CREDENTIAL, rule(extra=(EXTRA,))) == [(RULE, 1, CREDENTIAL_AT)]


@pytest.mark.parametrize("surface", ["instruction", "code", "config"])
def test_a_line_that_holds_a_match_of_each_constant_is_one_finding_at_the_first(
    surface: Surface,
) -> None:
    credential_first = f"{CREDENTIAL} && {STORE}"
    store_first = f"{STORE} && {CREDENTIAL}"
    assert found(credential_first, rule(extra=(EXTRA,)), surface) == [(RULE, 1, CREDENTIAL_AT)]
    assert found(store_first, rule(extra=(EXTRA,)), surface) == [(RULE, 1, STORE_AT)]


def test_each_line_is_a_finding_of_its_own_whichever_constant_reads_it() -> None:
    text = "\n".join((CREDENTIAL, "echo hi", STORE, CREDENTIAL)) + "\n"
    assert found(text, rule(extra=(EXTRA,))) == [
        (RULE, 1, CREDENTIAL_AT),
        (RULE, 3, STORE_AT),
        (RULE, 4, CREDENTIAL_AT),
    ]


def test_an_extra_constant_that_does_not_exist_is_a_key_error() -> None:
    with pytest.raises(KeyError):
        found(STORE, rule(extra=("NO_SUCH_CONSTANT",)))


def test_the_extra_constants_are_read_in_the_windows_of_a_long_line() -> None:
    line = "z" * (LINE_WINDOW + 5_000) + " " + STORE
    assert found(line, rule(extra=(EXTRA,))) == [(RULE, 1, line.index(".config") + 1)]


def test_a_logical_line_is_one_finding_whichever_line_each_match_starts_on() -> None:
    """The credential path starts on line 1 and the store on line 2 of one command: the read of
    the joined text gives one finding, at the line where the first match starts (two rules merged
    by line would give one at each line, with one fingerprint). Line 2 holds the store by itself
    too, and a join may only add findings (ENGINE-1), so the read of that line alone adds a
    finding of its own, with the digest of its own line."""
    text = f"{CREDENTIAL} {BACKSLASH}\n&& {STORE}\n"
    assert found(text, rule(extra=(EXTRA,), logical=True)) == [
        (RULE, 1, CREDENTIAL_AT),
        (RULE, 2, len(AND) + STORE_AT),
    ]


def test_a_logical_line_whose_store_comes_first_is_one_finding_at_the_store() -> None:
    text = f"{STORE} {BACKSLASH}\n&& {CREDENTIAL}\n"
    assert found(text, rule(extra=(EXTRA,), logical=True)) == [
        (RULE, 1, STORE_AT),
        (RULE, 2, len(AND) + CREDENTIAL_AT),
    ]


def test_a_logical_line_whose_only_match_is_of_the_extra_constant_is_placed_where_it_starts() -> (
    None
):
    text = f"echo {BACKSLASH}\ncp ~/.config/chromium/x /tmp\n"
    assert found(text, rule(extra=(EXTRA,), logical=True)) == [(RULE, 2, 6)]


def test_a_physical_line_rule_with_an_extra_constant_reads_each_line_on_its_own() -> None:
    text = f"{CREDENTIAL} {BACKSLASH}\n&& {STORE}\n"
    assert found(text, rule(extra=(EXTRA,))) == [
        (RULE, 1, CREDENTIAL_AT),
        (RULE, 2, 4 + STORE.index(".config")),
    ]
    # the join adds nothing to what the two lines give alone (ENGINE-1), and keeps its own hit
    assert found(text, rule(extra=(EXTRA,), logical=True)) == [
        (RULE, 1, CREDENTIAL_AT),
        (RULE, 2, len(AND) + STORE_AT),
    ]


def test_the_extra_constants_are_part_of_the_value_of_a_rule() -> None:
    assert rule(extra=(EXTRA,)) == rule(extra=(EXTRA,))
    assert rule(extra=(EXTRA,)) != rule()
