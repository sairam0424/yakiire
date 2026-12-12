"""Every character that SCAN-NET-003 reads at a position, and no other (fix round 4 of step 15).

The independent verifier dropped one letter from the flag class of netcat (`[abdf-z]` before the
`e` or `c` of `-e` and `-c`) and no row failed: the earlier rows held sample letters, so a class
was pinned for the letters that a row happened to use. A slot of this file is one place of a hit
line where one character stands; the test tries every printable ASCII character, the tab and the
line break in it and compares what the form reads with the characters that the slot lists. A
character that is added to a class, and a character that is dropped from it, both fail. A mutation
sweep of the whole constant (every class, every alternative, every bound of a repeat, each fragment
and each operand of the module) found the same gap in the other classes, in the blanks that a row
never doubled and in the word boundaries of the last four forms; the slots, the rows of
`EXTRA_HITS` and `EXTRA_MISSES` and the blank closure below close each one.

The sets are what the regex does today and were reviewed one by one; a few are wider than a reader
would guess (`do $l} >&5` is read: the closing brace of the variable is optional and so is the
opening one). They are pinned as they are: a change to them is a change of the decided behaviour.
The mutants that are equivalent (a possessive repeat for a greedy one, a lazy gap for a greedy
one, the `(?-i:` of a regex that is case-exact anyway, the optional `.exe` that the word end
already reads, a gap of zero where two word boundaries cannot meet) are listed in the report of the
step. No file of this test holds a whole attack line: each one is joined from parts at run time.
"""

from typing import Final

import pytest

from tests.security.char_set_helpers import (
    BLANKS,
    DIGITS,
    HOLE,
    LETTERS,
    LINE_BREAK,
    LOWER,
    NAME_CHARS,
    PRINTABLE,
    Count,
    Slot,
    blanks_doubled,
    difference,
    repeats_read,
    without,
)
from tests.security.reverse_shell_helpers import CONSTANT, readers
from tests.security.test_rules_reverse_shell import (
    BASH,
    CLIENT,
    DUP,
    FSOCK,
    HITS,
    HOST,
    MKFIFO,
    NC,
    NCAT,
    PORT,
    SH,
    SOCAT,
    SOCKET,
    SURFACES,
    TCP,
    filler,
    net_003,
    view_of,
)
from yakiire.security.models import Surface
from yakiire.security.rules import patterns

DEVICE: Final = f"{TCP}{HOST}/{PORT}"
REDIRECT: Final = f">& {DEVICE}"
LOOP: Final = f"exec 5<>{DEVICE}; while read l; "
NOT_A_WORD: Final = without(PRINTABLE, NAME_CHARS)  # where a word boundary stands
# a line break is no character of a name either: the word that follows it starts a line
NOT_A_NAME: Final = NOT_A_WORD + LINE_BREAK
AFTER_A_WORD: Final = without(PRINTABLE, NAME_CHARS, "-")  # where a command word ends
IN_A_GAP: Final = without(PRINTABLE, "|;&")  # the netcat gap stops at a pipe, `;` and `&`
SOCKET_CALL: Final = f"{SOCKET}.{SOCKET}()"
PHP_CALL: Final = f"{FSOCK}({HOST})"
PS_CALL: Final = f"{CLIENT}({HOST})"
PHP_FUNCTIONS: Final = ("exec", "proc_open", "shell_exec", "system", "passthru", "popen")


def gap(form: int, name: str, template: str, reads: str = PRINTABLE) -> Slot:
    """A slot that is the gap between two words: any character, and never a line break."""
    return Slot(form, name, template, reads, is_gap=True)


SLOTS: Final[tuple[Slot, ...]] = (
    # 0: a shell whose streams are a socket device
    Slot(
        0,
        "before the shell",
        f"{HOLE}{BASH} {REDIRECT}",
        without(PRINTABLE, NAME_CHARS, ".-") + LINE_BREAK,
    ),
    Slot(0, "after the shell", f"{BASH}{HOLE} {REDIRECT}", BLANKS),
    Slot(0, "before an option", f"{BASH}{HOLE}-i {REDIRECT}", BLANKS),
    # a second dash makes the option a long one (`--i`; final review, RULES-5)
    Slot(0, "before an option, after a blank", f"{BASH} {HOLE}-i {REDIRECT}", BLANKS + "-"),
    Slot(0, "between two options", f"{BASH} -a{HOLE}-i {REDIRECT}", BLANKS),
    Slot(0, "a letter of an option", f"{BASH} -{HOLE} {REDIRECT}", LETTERS),
    Slot(0, "before the redirect", f"{BASH}{HOLE}{REDIRECT}", BLANKS + "<>&"),
    Slot(0, "a descriptor of the redirect", f"{BASH} {HOLE}{REDIRECT}", DIGITS + BLANKS + "<>&"),
    Slot(0, "after a digit of the redirect", f"{BASH} 5{HOLE}{REDIRECT}", DIGITS + "<>&"),
    Slot(0, "the operator of the redirect", f"{BASH} {HOLE}{DEVICE}", "<>&"),
    Slot(0, "after an operator", f"{BASH} >{HOLE}{DEVICE}", BLANKS + "<>&"),
    Slot(0, "before the device", f"{BASH} >&{HOLE}{DEVICE}", BLANKS + "<>&"),
    # 1: a shell whose input and output are one descriptor
    Slot(1, "the first of the descriptor", f"{BASH} <&{HOLE} >&{HOLE};", "3456789%"),
    Slot(1, "what follows a 1", f"{BASH} <&1{HOLE} >&1{HOLE};", DIGITS + LOWER),
    Slot(1, "what follows a 3", f"{BASH} <&3{HOLE} >&3{HOLE};", DIGITS + LOWER + BLANKS),
    Slot(1, "a digit before the output", f"{BASH} <&3 {HOLE}>&3", DIGITS + BLANKS),
    Slot(1, "a digit before the input", f"{BASH} {HOLE}<&3 >&3", DIGITS + BLANKS),
    Slot(1, "between the two redirects", f"{BASH} <&3{HOLE}>&3", BLANKS),
    Slot(
        1,
        "after the output",
        f"{BASH} <&3 >&3{HOLE}",
        without(PRINTABLE, DIGITS, LOWER) + LINE_BREAK,
    ),
    # 2: a descriptor opened on a socket device, then a shell or a loop on it
    Slot(2, "after exec", f"exec{HOLE}5<>{DEVICE}; {SH} <&5", BLANKS),
    Slot(2, "the descriptor of exec", f"exec {HOLE}<>{DEVICE}; {SH} <&5", DIGITS),
    Slot(2, "after the operator", f"exec 5<>{HOLE}{DEVICE}; {SH} <&5", BLANKS),
    gap(2, "in the gap", f"exec 5<>{DEVICE}; a{HOLE}b; {SH} <&5"),
    Slot(2, "a digit before the shell input", f"exec 5<>{DEVICE}; {SH} {HOLE}<&5", DIGITS + BLANKS),
    Slot(2, "the descriptor of the shell", f"exec 5<>{DEVICE}; {SH} <&{HOLE}", DIGITS),
    Slot(2, "after do", f"{LOOP}do{HOLE}$l >&5; done", BLANKS),
    Slot(2, "after the variable", f"{LOOP}do $l{HOLE} >&5; done", NAME_CHARS + BLANKS + "}"),
    Slot(2, "a digit before the loop output", f"{LOOP}do $l {HOLE}>&5; done", DIGITS + BLANKS),
    Slot(2, "the descriptor of the loop", f"{LOOP}do $l >&{HOLE}; done", DIGITS),
    # 3: nc, ncat or netcat told to run a program
    gap(3, "in the gap", f"{NC} a{HOLE}b -e /bin/{SH} {HOST} {PORT}", IN_A_GAP),
    Slot(3, "after the command", f"{NC}{HOLE} -e /bin/{SH}", without(AFTER_A_WORD, "|;&")),
    Slot(3, "before the flag", f"{NC}{HOLE}-e /bin/{SH}", BLANKS),
    Slot(3, "before the flag, after a word", f"{NC} h{HOLE}-e /bin/{SH}", BLANKS),
    Slot(3, "a letter before the last one", f"{NC} -{HOLE}e /bin/{SH}", without(LOWER, "ce")),
    Slot(3, "the last letter of the flag", f"{NC} -{HOLE} /bin/{SH}", "ce"),
    # the program may follow the flag with no blank (`-e/bin/sh`, `-esh`, `-e'/bin/sh'`; final
    # review, RULES-5): any character that can start a program is read, a blank as it always was
    Slot(3, "after the flag", f"{NC} -e{HOLE}/bin/{SH}", BLANKS + "\"'/.-" + NAME_CHARS),
    Slot(3, "before the program", f"{NC} -e {HOLE}/bin/{SH}", "\"'-./" + NAME_CHARS + BLANKS),
    # a shell is the whole name of the program: only a prefix that is itself a shell (`ash`, `ksh`,
    # `zsh`, `csh`) may stand in front of `sh`
    Slot(3, "before the name of the shell", f"{NC} -e {HOLE}{SH} {HOST}", "\"'/akzc" + BLANKS),
    Slot(3, "in a folder of the program", f"{NC} -e /a{HOLE}b/{SH}", "-./" + NAME_CHARS),
    # a `/` makes the shell a folder of a longer path, which is not a program
    Slot(
        3, "after the program", f"{NC} -e /bin/{SH}{HOLE}", without(AFTER_A_WORD, "/") + LINE_BREAK
    ),
    Slot(3, "after --exec", f"{NCAT} --exec{HOLE}./payload", "=" + BLANKS),
    Slot(3, "after --sh-exec", f"{NCAT} --sh-exec{HOLE}./payload", "=" + BLANKS),
    # 4: a named pipe between a shell and a connector, in either order
    Slot(4, "after mkfifo", f"{MKFIFO}{HOLE}/tmp/f; {SH} | {NC} {HOST} {PORT}", AFTER_A_WORD),
    gap(4, "in the first gap", f"{MKFIFO} a{HOLE}b; {SH} | {NC} {HOST}"),
    gap(4, "in the second gap", f"{MKFIFO} f; {SH} a{HOLE}b {NC} {HOST}"),
    gap(4, "in the first gap, connector first", f"{MKFIFO} a{HOLE}b; {NC} {HOST} | {SH}"),
    gap(4, "in the second gap, connector first", f"{MKFIFO} f; {NC} a{HOLE}b {SH}"),
    Slot(4, "in openssl s_client", f"{MKFIFO} f; {SH} | openssl{HOLE}s_client", BLANKS),
    # 5: socat that runs a program
    Slot(5, "after socat", f"{SOCAT}{HOLE}x exec:{SH}", AFTER_A_WORD),
    gap(5, "in the gap", f"{SOCAT} a{HOLE}b exec:{SH}"),
    Slot(5, "before exec", f"{SOCAT} x{HOLE}exec:{SH}", NOT_A_WORD),
    Slot(5, "before the colon", f"{SOCAT} x exec{HOLE}:{SH}", ":" + BLANKS),
    # 6: the PowerShell TCPClient whose stream is run with iex
    Slot(6, "before TCPClient", f"{HOLE}{PS_CALL}; iex $x", NOT_A_NAME),
    Slot(6, "after TCPClient", f"{CLIENT}{HOLE}({HOST}); iex $x", NOT_A_WORD),
    gap(6, "in the gap", f"{PS_CALL}; a{HOLE}b; iex $x"),
    Slot(6, "before iex", f"{PS_CALL};{HOLE}iex $x", NOT_A_WORD),
    Slot(6, "after iex", f"{PS_CALL}; iex{HOLE} $x", NOT_A_NAME),
    Slot(6, "after invoke-expression", f"{PS_CALL}; Invoke-Expression{HOLE} $x", NOT_A_NAME),
    # 7: a Python socket handed to dup2 or to a pty
    Slot(7, "before socket.socket", f"{HOLE}{SOCKET_CALL}; {DUP}(x)", NOT_A_NAME),
    Slot(7, "the dot of socket.socket", f"{SOCKET}{HOLE}{SOCKET}(); {DUP}(x)", "."),
    Slot(7, "after socket.socket", f"{SOCKET}.{SOCKET}{HOLE}(); {DUP}(x)", NOT_A_WORD),
    gap(7, "in the gap", f"{SOCKET_CALL}; a{HOLE}b; {DUP}(x)"),
    Slot(7, "before dup2", f"{SOCKET_CALL};{HOLE}{DUP}(x)", NOT_A_WORD),
    Slot(7, "after dup2", f"{SOCKET_CALL}; {DUP}{HOLE}(x)", NOT_A_NAME),
    Slot(7, "the dot of pty.spawn", f"{SOCKET_CALL}; pty{HOLE}spawn(x)", "."),
    Slot(7, "after pty.spawn", f"{SOCKET_CALL}; pty.spawn{HOLE}(x)", NOT_A_NAME),
    # 8: a PHP fsockopen followed by a call that runs a command
    Slot(8, "before fsockopen", f"{HOLE}{PHP_CALL}; exec($c)", NOT_A_NAME),
    Slot(8, "after fsockopen", f"{FSOCK}{HOLE}({HOST}); exec($c)", NOT_A_WORD),
    gap(8, "in the gap", f"{PHP_CALL}; a{HOLE}b; exec($c)"),
    Slot(8, "before the call", f"{PHP_CALL};{HOLE}exec($c)", NOT_A_WORD),
    Slot(8, "after the call", f"{PHP_CALL}; exec{HOLE}($c)", NOT_A_NAME),
)

COUNTS: Final[tuple[Count, ...]] = (
    Count(0, "operators of a redirect", f"{BASH} {HOLE}{DEVICE}", ">", (1, 2, 3)),
    Count(0, "input operators of a redirect", f"{BASH} {HOLE}{DEVICE}", "<", (1, 2, 3)),
    Count(0, "ampersands of a redirect", f"{BASH} {HOLE}{DEVICE}", "&", (1, 2, 3)),
    Count(0, "digits before a redirect", f"{BASH} {HOLE}{REDIRECT}", "5", (0, 1, 2, 3)),
    Count(2, "digits before the shell input", f"exec 5<>{DEVICE}; {SH} {HOLE}<&5", "5", (0, 1)),
    Count(2, "digits before the loop output", f"{LOOP}do $l {HOLE}>&5; done", "5", (0, 1)),
    Count(1, "digits before the output", f"{BASH} <&3 {HOLE}>&3", "5", (0, 1)),
    Count(1, "digits before the input", f"{BASH} {HOLE}<&3 >&3", "5", (0, 1)),
)

GAPS: Final = tuple(slot for slot in SLOTS if slot.is_gap)

# a line that one form reads and the table of the nine forms does not hold
EXTRA_HITS: Final[tuple[tuple[int, str], ...]] = (
    # a descriptor opened on the socket device with no host between: the gap may be empty
    (2, f"exec 5<>{TCP}{SH} <&5"),
    # the flag of netcat is a run of letters of any length
    (3, f"{NC} -{'l' * 40}e /bin/{SH}"),
    # the suffix of a netcat package is read once, and the gap counts a second one
    (3, f"{NC}.traditional" + filler(80) + f" -e /bin/{SH}"),
    # a Windows shell is read with or without its `.exe`, and the word that follows a package
    # suffix goes on into the gap, whatever it is
    (3, f"{NC} -e cmd {HOST} {PORT}"),
    (3, f"{NC} -e powershell {HOST} {PORT}"),
    (3, f"{NC}.openbsd99 -c {SH} {HOST} {PORT}"),
    (3, f"{NC} -e cmd.exe11 {HOST} {PORT}"),
    (3, f"{NCAT} -e powershell.exeee {HOST} {PORT}"),
    (3, f"{NC} -e cmd.exe.bak {HOST} {PORT}"),
    (3, f"{NCAT} -e powershell.exe.bak {HOST} {PORT}"),
    # a folder of the program may have a dot or a dash in its name
    (3, f"{NC} -e /opt/my-app/bin/{SH}"),
    (3, f"{NC} -e /opt/app.d/{SH}"),
    # a blank stands before the colon of the program that socat runs
    (5, f"{SOCAT} x exec :{SH}"),
    (5, f"{SOCAT} x EXEC\t:{SH}"),
    (5, f"{SOCAT} x system  :id"),
    # each function that runs a command is read after fsockopen, alone on the line
    *((8, f"{PHP_CALL}; {function}($c)") for function in PHP_FUNCTIONS),
)

# a line that no form reads: the near misses of the repeats and of the optional words
EXTRA_MISSES: Final[tuple[str, ...]] = (
    # the descriptor that exec opens has a number, which touches the operator
    f"exec <>{DEVICE}; {SH} <&5",
    f"exec 5 <>{DEVICE}; {SH} <&5",
    f"exec 5\t<>{DEVICE}; {SH} <&5",
    # the suffix of a netcat package is read once, and the second one is part of the gap
    f"{NC}.traditional.traditional" + filler(80) + f" -e /bin/{SH}",
    # a blank between the characters of an operator ends the operator
    f"{BASH} > & {DEVICE}",
    f"{BASH} >\t& {DEVICE}",
    # a Windows shell is a whole word: `cmdexe` is another name
    f"{NC} -e cmdexe {HOST} {PORT}",
    f"{NC} -e powershellexe {HOST} {PORT}",
    # a prefix of a shell (`a`, `c`, `k`, `z`) is one prefix, not two
    *(f"{NC} -e {prefix}{prefix}{SH} {HOST} {PORT}" for prefix in "ackz"),
    # one quote opens the program of netcat, not two
    f"{NC} -e ''/bin/{SH} {HOST} {PORT}",
    f'{NC} -e ""/bin/{SH} {HOST} {PORT}',
    # the long option has one `sh-`
    f"{NCAT} --sh-sh-exec ./payload {HOST} {PORT}",
    # a client of openssl is the word `s_client` after a blank
    f"{MKFIFO} /tmp/s; {SH} -i < /tmp/s 2>&1 | openssls_client > /tmp/s",
    # the variable of the loop has a name, and one pair of braces at most
    f"{LOOP}do $ >&5; done",
    f"{LOOP}do ${{}} >&5; done",
    f"{LOOP}do ${{{{l}} >&5; done",
    f"{LOOP}do ${{l}}}} >&5; done",
    # each function that runs a command is a word of its own after fsockopen
    *(
        f"{PHP_CALL}; {prefix}{function}{suffix}($c)"
        for function in PHP_FUNCTIONS
        for prefix, suffix in (("x", ""), ("", "x"))
    ),
)

# the letters of the flag of netcat (`-e`, `-c`, `-lvnpe`): a run of lower-case letters that are not
# `c` or `e`, then `e` or `c`; written out, so that a letter added or dropped is one row
FLAG_RUN_LETTERS: Final = "abdfghijklmnopqrstuvwxyz"
FLAG_LAST_LETTERS: Final = "ce"

PATTERNS: Final = patterns.compiled(CONSTANT)
HIT_ROWS: Final = tuple((form, line) for form, line, _ in HITS)


@pytest.mark.parametrize("slot", SLOTS, ids=[f"{slot.form}: {slot.name}" for slot in SLOTS])
def test_a_position_reads_exactly_the_characters_listed_for_it(slot: Slot) -> None:
    """The first string is what the form reads that it must not, the second what it must read."""
    assert difference(PATTERNS[slot.form], slot) == ("", "")


@pytest.mark.parametrize("count", COUNTS, ids=[f"{count.form}: {count.name}" for count in COUNTS])
def test_a_repeat_is_read_for_exactly_the_numbers_of_repeats_listed(count: Count) -> None:
    assert repeats_read(PATTERNS[count.form], count) == count.reads


@pytest.mark.parametrize("slot", GAPS, ids=[f"{slot.form}: {slot.name}" for slot in GAPS])
def test_a_gap_between_two_words_never_holds_a_line_break(slot: Slot) -> None:
    assert PATTERNS[slot.form].search(slot.template.replace(HOLE, "x")) is not None
    assert PATTERNS[slot.form].search(slot.template.replace(HOLE, "\n")) is None


@pytest.mark.parametrize(("form", "line"), EXTRA_HITS, ids=[row[1][:60] for row in EXTRA_HITS])
def test_a_line_that_the_table_of_the_forms_does_not_hold_is_read_by_its_form_only(
    form: int, line: str
) -> None:
    assert readers(line) == [form]


@pytest.mark.parametrize("line", EXTRA_MISSES, ids=[text[:60] for text in EXTRA_MISSES])
def test_a_near_miss_of_a_repeat_or_of_an_optional_word_is_no_hit(line: str) -> None:
    assert readers(line) == []


@pytest.mark.parametrize(("form", "line"), HIT_ROWS, ids=[row[1][:60] for row in HIT_ROWS])
def test_a_blank_of_a_hit_is_a_run_of_blanks_or_a_tab_and_the_line_is_read_all_the_same(
    form: int, line: str
) -> None:
    for each in blanks_doubled(line):
        assert readers(each) == [form], each


@pytest.mark.parametrize("surface", SURFACES)
def test_the_rule_is_one_finding_for_a_command_whose_blanks_are_runs_and_tabs(
    surface: Surface,
) -> None:
    line = f"{NC}\t-e   /bin/{SH}\t{HOST}  {PORT}"
    assert len(net_003(view_of(line, surface))) == 1


@pytest.mark.parametrize("letter", LETTERS + DIGITS + "_")
def test_a_letter_before_the_last_of_the_flag_of_netcat_is_read_only_if_the_class_holds_it(
    letter: str,
) -> None:
    line = f"{NC} -{letter}e /bin/{SH} {HOST} {PORT}"
    assert (readers(line) == [3]) is (letter in FLAG_RUN_LETTERS)


@pytest.mark.parametrize("letter", LETTERS + DIGITS + "_")
def test_the_last_letter_of_the_flag_of_netcat_is_read_only_if_it_is_e_or_c(letter: str) -> None:
    line = f"{NC} -{letter} /bin/{SH} {HOST} {PORT}"
    assert (readers(line) == [3]) is (letter in FLAG_LAST_LETTERS)
