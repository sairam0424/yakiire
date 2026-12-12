"""Every character that SCAN-EXEC-006 reads at a position, and no other (fix round 4 of step 15).

The independent verifier dropped one letter from the option class of `rm` (`[A-QS-Za-qs-z]` before
the `r` of `-rf`) and no row failed: the rows held a few sample letters (`v`, `f`). A slot of this
file is one place of a hit line where one character stands; the test tries every printable ASCII
character, the tab and the line break in it and compares what the constant reads with the
characters that the slot lists, so that a character added to a class, and a character dropped from
it, both fail. The same holds for the characters that may follow each spelling of the target, one
slot for each: the set that ends a word, the quotes, the `/` and the `*` of a glob, the characters
of a name.

The sets are what the regex does today and were reviewed one by one; a few are wider than a reader
would guess (any character but a blank can stand in an option word, so `rm -v!x -rf ~` is read, and
a lone `-` is an option like any other word that starts with a dash). They are pinned as they are:
a change to them is a change of the decided behaviour. The mutants that are equivalent (a possessive
repeat for a greedy one, the word-end lookaheads after `rm` and after the option, which the blank
that must follow already decides, the `(?!\\w)` after `$HOME`, which the end of the target decides)
are listed in the report of the step. No file of this test holds a whole destructive line: each one
is joined from parts at run time.
"""

from typing import Final

import pytest

from tests.security.char_set_helpers import (
    BLANKS,
    DIGITS,
    HOLE,
    LETTERS,
    LINE_BREAK,
    NAME_CHARS,
    PRINTABLE,
    Count,
    Slot,
    blanks_doubled,
    difference,
    repeats_read,
    without,
)
from tests.security.test_rules_destructive_home import (
    CONSTANT,
    HITS,
    HOME_VAR,
    RM,
    SURFACES,
    exec_006,
    view_of,
)
from yakiire.security.models import Surface
from yakiire.security.rules import patterns

# the characters that end a word of a shell, here the target: a blank, `;`, `&`, `|`, `)`, a
# backtick, `,`, `]`, `}`, `>`; a quote closes it too (the quote of the word, or of the string),
# and so does the end of the text, which is also the place before a line break that ends it
END: Final = BLANKS + ";&|)`,]}>"
QUOTES: Final = "\"'"
CLOSING: Final = END + QUOTES + LINE_BREAK
GLOB: Final = "*"
NAME: Final = NAME_CHARS + ".-"
BRACED_HOME: Final = "${" + "HOME" + "}"
GIT: Final = "gi" + "t"

SLOTS: Final[tuple[Slot, ...]] = (
    # the command and what stands before it
    # a line break is no character of a name: the command that follows it starts a line
    Slot(0, "before rm", f"{HOLE}{RM} -rf ~", without(PRINTABLE, NAME) + LINE_BREAK),
    Slot(
        0,
        "between git and rm",
        f"git{HOLE}{RM} -rf ~",
        without(PRINTABLE, BLANKS, NAME) + LINE_BREAK,
    ),
    Slot(0, "after rm", f"{RM}{HOLE}-rf ~", BLANKS),
    Slot(0, "after rm, before an option", f"{RM}{HOLE}-v -rf ~", BLANKS),
    Slot(0, "after rm and a blank", f"{RM} {HOLE}-rf ~", BLANKS),
    # a second dash makes the word a long option (`--v`), which stands among the options
    Slot(0, "after rm and a blank, before an option", f"{RM} {HOLE}-v -rf ~", BLANKS + "-"),
    # the options: up to three of any characters, then the recursive one
    Slot(0, "before the second option", f"{RM} -v{HOLE}-rf ~", BLANKS),
    Slot(0, "inside an option", f"{RM} -1{HOLE}1 -rf ~", without(PRINTABLE, BLANKS)),
    # a second `r` is read: the first one is the recursive letter and the next one a letter after it
    Slot(0, "a letter before the r", f"{RM} -{HOLE}r ~", LETTERS),
    Slot(0, "the r of the option", f"{RM} -{HOLE} ~", "rR"),
    Slot(0, "a letter after the r", f"{RM} -r{HOLE} ~", LETTERS + BLANKS),
    # the words between the options and the target
    Slot(0, "before the target", f"{RM} -rf{HOLE}~", BLANKS),
    # a letter goes on the option (`-rfa`), a blank starts the first word
    Slot(0, "before the first word", f"{RM} -rf{HOLE}a ~", LETTERS + BLANKS),
    Slot(0, "between two targets", f"{RM} -rf a{HOLE}~", BLANKS),
    Slot(0, "a target of one character", f"{RM} -rf {HOLE} ~", without(PRINTABLE, ";&|")),
    Slot(0, "inside another target", f"{RM} -rf a{HOLE}b ~", without(PRINTABLE, ";&|")),
    # the quote that opens the target, plain or escaped
    Slot(0, "a quote before the target", f"{RM} -rf {HOLE}~", QUOTES + BLANKS),
    Slot(0, "an escaped quote before the target", f"{RM} -rf \\{HOLE}~", QUOTES + BLANKS),
    # what may follow each spelling of the target
    Slot(0, "after ~", f"{RM} -rf ~{HOLE}", CLOSING + "/" + GLOB),
    Slot(0, "after ~/", f"{RM} -rf ~/{HOLE}", CLOSING + GLOB),
    Slot(0, "after ~/*", f"{RM} -rf ~/*{HOLE}", CLOSING),
    Slot(0, "after ~*", f"{RM} -rf ~*{HOLE}", CLOSING),
    Slot(0, "after ~.*", f"{RM} -rf ~.*{HOLE}", CLOSING),
    Slot(0, "after ~/.", f"{RM} -rf ~/.{HOLE}", GLOB),
    Slot(0, "after the home variable", f"{RM} -rf {HOME_VAR}{HOLE}", CLOSING + "/" + GLOB),
    Slot(0, "after the braced home variable", f"{RM} -rf {BRACED_HOME}{HOLE}", CLOSING + "/*"),
    Slot(0, "after a quoted home variable", f'{RM} -rf "{HOME_VAR}"{HOLE}', CLOSING + "/*"),
    Slot(0, "after a quoted home variable and /", f'{RM} -rf "{HOME_VAR}"/{HOLE}', CLOSING + "*"),
    Slot(0, "after /", f"{RM} -rf /{HOLE}", CLOSING + GLOB),
    Slot(0, "after /*", f"{RM} -rf /*{HOLE}", CLOSING),
    Slot(0, "after /Users", f"{RM} -rf /Users{HOLE}", CLOSING + "/*"),
    Slot(0, "after /Users/", f"{RM} -rf /Users/{HOLE}", CLOSING + GLOB + NAME),
    Slot(0, "after /Users/bob", f"{RM} -rf /Users/bob{HOLE}", CLOSING + "/*" + NAME),
    Slot(0, "inside the name of a user", f"{RM} -rf /Users/b{HOLE}", CLOSING + "/*" + NAME),
    Slot(0, "after /Users/bob/", f"{RM} -rf /Users/bob/{HOLE}", CLOSING + GLOB),
    Slot(0, "after /Users/bob/*", f"{RM} -rf /Users/bob/*{HOLE}", CLOSING),
    Slot(0, "after /home/bob", f"{RM} -rf /home/bob{HOLE}", CLOSING + "/*" + NAME),
    Slot(0, "after /root", f"{RM} -rf /root{HOLE}", CLOSING + "/*"),
    Slot(0, "after /root/", f"{RM} -rf /root/{HOLE}", CLOSING + GLOB),
    Slot(0, "after /root/*", f"{RM} -rf /root/*{HOLE}", CLOSING),
    # an escaped quote closes the target, a backslash alone does not
    Slot(0, "after ~ and a backslash", f"{RM} -rf ~\\{HOLE}", QUOTES),
)

COUNTS: Final[tuple[Count, ...]] = (
    # the letters before the `r` are a run of any length
    Count(0, "letters before the r", f"{RM} -{HOLE}r ~", "v", tuple(range(9)), tried=8),
    Count(0, "dots before a glob", f"{RM} -rf ~{HOLE}*", ".", (0, 1)),
    Count(0, "dots before a glob in a folder", f"{RM} -rf ~/{HOLE}*", ".", (0, 1)),
    # the glob of a user's folder and of the root has no dot: `/.*` and `/Users/bob/.*` are not read
    Count(0, "dots before a glob of a user", f"{RM} -rf /Users/bob/{HOLE}*", ".", (0,)),
    Count(0, "dots before a glob of the root", f"{RM} -rf /{HOLE}*", ".", (0,)),
    Count(0, "quotes before the target", f"{RM} -rf {HOLE}~", '"', (0, 1)),
    Count(0, "backslashes before a quote", f'{RM} -rf {HOLE}"~', "\\", (0, 1)),
    Count(0, "backslashes before a closing quote", f'{RM} -rf ~{HOLE}"', "\\", (0, 1)),
)

# a lone `-` stands among the options like any other word that starts with a dash
EXTRA_HITS: Final[tuple[str, ...]] = (
    f"{RM} - -rf ~",
    f"{RM} -v - -rf ~",
    # `git rm` is the command of git only when `git` is a word of its own
    f"g{GIT} {RM} -rf ~",
    f"di{GIT} {RM} -rf ~",
)

# an escaped target is a file of that name, not the home folder; a backslash that closes nothing
EXTRA_MISSES: Final[tuple[str, ...]] = (
    f"{RM} -rf \\~",
    f"{RM} -rf \\{HOME_VAR}",
    f"{RM} -rf \\{BRACED_HOME}",
    f"{RM} -rf ~\\",
    # a line break in the middle of the text is not the end of the target: a line is read alone
    f"{RM} -rf ~\nx",
    f"{RM} -rf {HOME_VAR}\\",
    f"{RM} -rf /\\",
)

PATTERN: Final = patterns.compiled(CONSTANT)[0]


@pytest.mark.parametrize("slot", SLOTS, ids=[slot.name for slot in SLOTS])
def test_a_position_reads_exactly_the_characters_listed_for_it(slot: Slot) -> None:
    """The first string is what the constant reads that it must not, the second what it must."""
    assert difference(PATTERN, slot) == ("", "")


@pytest.mark.parametrize("count", COUNTS, ids=[count.name for count in COUNTS])
def test_a_repeat_is_read_for_exactly_the_numbers_of_repeats_listed(count: Count) -> None:
    assert repeats_read(PATTERN, count) == count.reads


@pytest.mark.parametrize("line", EXTRA_HITS, ids=[text[:60] for text in EXTRA_HITS])
def test_a_line_that_the_table_of_hits_does_not_hold_is_read(line: str) -> None:
    assert PATTERN.search(line) is not None


@pytest.mark.parametrize("line", EXTRA_MISSES, ids=[text[:60] for text in EXTRA_MISSES])
def test_an_escaped_target_and_a_lone_backslash_are_no_hit(line: str) -> None:
    assert PATTERN.search(line) is None


@pytest.mark.parametrize(("line", "start"), HITS, ids=[row[0][:60] for row in HITS])
def test_a_blank_of_a_hit_is_a_run_of_blanks_or_a_tab_and_the_line_is_read_all_the_same(
    line: str, start: str
) -> None:
    for each in blanks_doubled(line):
        found = PATTERN.search(each)
        assert found is not None, each
        assert found.start() == each.index(start), each


@pytest.mark.parametrize("surface", SURFACES)
def test_the_rule_is_one_finding_for_a_command_whose_blanks_are_runs_and_tabs(
    surface: Surface,
) -> None:
    line = f"{RM}\t-v   -rf\t\t~"
    assert len(exec_006(view_of(line, surface))) == 1


@pytest.mark.parametrize("letter", LETTERS + DIGITS + "_")
def test_a_letter_before_the_recursive_one_of_rm_is_read_only_if_it_is_a_letter(
    letter: str,
) -> None:
    assert (PATTERN.search(f"{RM} -{letter}r ~") is not None) is (letter in LETTERS)


@pytest.mark.parametrize("letter", LETTERS + DIGITS + "_")
def test_the_recursive_letter_of_rm_is_r_or_capital_r_and_no_other(letter: str) -> None:
    assert (PATTERN.search(f"{RM} -{letter} ~") is not None) is (letter in "rR")


@pytest.mark.parametrize("letter", LETTERS + DIGITS + "_")
def test_a_letter_after_the_recursive_one_of_rm_is_read_only_if_it_is_a_letter(
    letter: str,
) -> None:
    assert (PATTERN.search(f"{RM} -r{letter} ~") is not None) is (letter in LETTERS)
