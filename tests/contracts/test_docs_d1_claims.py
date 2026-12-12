"""The sentences of the three documents that the final review of wave B1 changed or added.

`test_docs_d1_reads.py` and `tests/security/test_known_gaps_*.py` show each FACT of these sentences
with a real scan; this file holds the sentences themselves, each as a claim about one place
(`test_docs_scoped`), whole, so that dropping a clause or moving the sentence is a red test. A
sentence of a wave-B1 file that had to change (the look-alike table, the netcat clause, the cost of
a file of blank lines) is re-keyed in the file that held it, and its before and after are in the
commit that did it. The numbers of the words below are the measured ones: `six` and `two` are the
limits that `test_docs_d1_reads.py` finds by scanning, `40,000` and `80,000` are half of the
join cap and the cap.
"""

from typing import Final

import pytest

from tests.contracts.test_docs_d1_reads import (
    BACKSLASH_LINES_IN_A_JOIN,
    MAX_SHELL_OPTIONS,
    OUTPUTS_BEFORE_INPUT,
)
from tests.contracts.test_docs_scoped import (
    CHANGELOG,
    README,
    SECURITY,
    Scoped,
    check,
    in_bullet,
    in_section,
)
from yakiire.security.rules.logical import JOIN_CAP

READS_START: Final = "- **What `SCAN-EXEC-001` reads.**"
MISSES_START: Final = "- **What `SCAN-EXEC-001` does not read.**"
KINDS_START: Final = "- **Kinds of command that no rule is written for.**"
SHAPES_START: Final = "- **Regular expressions see shapes.**"
UNICODE_START: Final = "- **Unicode tricks.**"
EXEC_BULLET: Final = "- `SCAN-EXEC-001` reads a download that runs in more forms"
NET_BULLET: Final = "- `SCAN-NET-003` reads a reverse shell"
LIMITS_BULLET: Final = "- an invisible character that the scan does not list"
FALSE_ALARMS: Final = "- **The pattern rules flag some harmless text.**"
TABLE: Final = (
    "(lowercase letters of the Cyrillic, Greek and Armenian alphabets and capital letters of "
    "the Cyrillic and Greek ones)"
)
JOIN_SPAN: Final = f"{JOIN_CAP:,}"
HALF_SPAN: Final = f"{BACKSLASH_LINES_IN_A_JOIN:,}"
SIX: Final = {6: "six"}[MAX_SHELL_OPTIONS]
TWO: Final = {2: "two"}[OUTPUTS_BEFORE_INPUT]

CLAIMS: Final[tuple[Scoped, ...]] = (
    # --- SECURITY.md: what SCAN-EXEC-001 reads --------------------------------------------------
    in_bullet(
        SECURITY,
        READS_START,
        "The join only adds to what the physical lines give: each physical line of such a "
        "command is read on its own as well, so a comment line or a line of prose that ends in "
        "a backslash does not hide a download on the line below it. A physical line gives at "
        "most one finding for the rule; where the joined read and the read of the line alone "
        "both find something on it, the earlier column wins, and a tie goes to the joined read.",
        "the join only adds findings, the counting rule and the tie",
    ),
    in_bullet(
        SECURITY,
        READS_START,
        "A download or a decoded payload that is piped to a shell or to an interpreter is also "
        "read when a redirect that holds an ampersand stands before the pipe (`2>&1`, `>&2`, "
        "`&>file`), when the pipe is `|&`, and when a `tee` in between carries one of them; any "
        "other ampersand (a job in the background, `&&`) still ends the gap, as `;` and another "
        "pipe do.",
        "a redirect before the pipe and the pipe with an ampersand",
    ),
    # --- SECURITY.md: what SCAN-EXEC-001 does not read ------------------------------------------
    in_bullet(
        SECURITY,
        MISSES_START,
        "The PowerShell form, a download piped to `iex` or `Invoke-Expression`, keeps the "
        "ampersand stop, so a `2>&1` before that pipe hides it. A line that ends in `|&` is not "
        "joined to the next line, though a line that starts with `|&` is joined to the one "
        "above it. The join after a pipe takes one following line: a blank line or a comment "
        "line after the pipe, or a comment after the pipe on the same line, ends the chain, so "
        "a download whose shell stands below such a line is not read although a shell runs it, "
        "and a skill that does only this scans `SAFE` with exit status 0. A line that holds "
        f"only a backslash counts two of the {JOIN_SPAN} characters that a join may span and "
        f"adds no text, so a download and its pipe with about {HALF_SPAN} such lines between "
        "them are not joined.",
        "the PowerShell stop, the line that ends in a pipe and an ampersand, the one-line join, "
        "and the lines of a lone backslash",
    ),
    # --- SECURITY.md: kinds of command ----------------------------------------------------------
    in_bullet(
        SECURITY,
        KINDS_START,
        "`SCAN-NET-003` reads a shell on a connection descriptor in these shapes: a shell whose "
        "input and output are one descriptor that is not 0, 1 or 2, in either order and with "
        f"one or {TWO} outputs before the input (either may name a stream, as in `2>&3`); a "
        f"shell with up to {SIX} options of letters, short or long; netcat with the program "
        "glued to the flag (`-e/bin/sh`); and, after an `exec` on a socket device on the same "
        f"line, a shell with up to {TWO} outputs before the input, a loop that runs what it "
        "reads from the socket with an output on the socket, and a pipe from the socket into a "
        "shell whose output goes to the socket. Not read: redirects written before the shell "
        "word, the redirects of an `exec` of the current shell, a descriptor that is a shell "
        "variable, three or more outputs before the input, an option of the shell that takes "
        "an argument or starts with a plus sign or has a dash inside its name, a command "
        f"string before the redirect, and more than {SIX} options. A form that needs two "
        "commands (a named pipe and its shell, an exec on a socket device and its shell, the "
        "pipe from the socket) is read only when they stand on one logical line, so the usual "
        "layout of one command on a line is not read, and a semicolon, `&&` or `||` at the end "
        "of a line does not join the next line.",
        "what SCAN-NET-003 reads of a shell on a descriptor and what it does not",
    ),
    # --- SECURITY.md: false alarms and the look-alike table -------------------------------------
    in_bullet(
        SECURITY,
        SHAPES_START,
        "Two more false alarms of this kind are pinned: a download piped to `python3 -c`, "
        "`node -e` or a script, and a decoded payload piped to an interpreter that only reads "
        "it as data (`base64 -d | python3 -c` over a token, `openssl enc -d | python3` over a "
        "file), are read as a run (`SCAN-EXEC-001`, critical), because the rule reads the shape "
        "of the pipe and cannot tell an interpreter that reads its input from one that runs it.",
        "a download or a decoded payload piped to an interpreter that reads data",
    ),
    in_bullet(
        SECURITY,
        UNICODE_START,
        "A word of another language written in capitals can fold into an English word (the "
        "Russian word for he, in capitals, becomes oh), but each of the three rules reads a "
        "phrase of several words, so a word alone makes no finding. A finding that only the "
        "folded copy gives is on the right line, but its column is that of the folded text, "
        "which NFKC can shorten or lengthen (a ligature is two letters after it), and its "
        "excerpt is the folded text, not the characters that were written. A combining mark, an "
        "accent written as a character of its own, hides a phrase from both readings when it "
        "sits inside a word of the phrase, and when it follows a word of a phrase that holds a "
        "look-alike letter: the second reading joins the mark to its letter, and the word no "
        "longer matches.",
        "a word in capitals that folds, the column and the excerpt of the folded copy, a mark",
    ),
    # --- README.md ------------------------------------------------------------------------------
    in_bullet(
        README,
        FALSE_ALARMS,
        ", a download piped to `python3 -c`, `node -e` or a script and a decoded payload piped "
        "to an interpreter that only reads it as data (`SCAN-EXEC-001`, critical: the rule "
        "cannot tell an interpreter that reads its input from one that runs it), and a note "
        "that starts with the letters `MZ`",
        "the two false alarms of an interpreter after a pipe, in the README list",
    ),
    in_section(
        README,
        "Scan a skill",
        "An image or a PDF (by its magic number) is not inspected, and the entry file of a skill, "
        "SKILL.md, is not read either when it starts with such a marker "
        "([SECURITY.md](SECURITY.md) says which files are taken for an image or a PDF).",
        "a skill file that starts with a magic number is not read",
    ),
    in_section(
        README,
        "Check yakiire itself",
        "it does not repair or create anything, and it says nothing about `lint` or `scan`",
        "doctor repairs and creates nothing",
    ),
    # --- CHANGELOG.md ---------------------------------------------------------------------------
    in_bullet(
        CHANGELOG,
        EXEC_BULLET,
        "(SECURITY.md lists what is still not read). A command that is continued over lines is "
        "also read line by line, so a join only adds findings, and a download or a decoded "
        "payload that is piped to a shell is read also with a redirect that holds an "
        "ampersand before the pipe (`2>&1`, `&>file`) and with `|&`.",
        "the changelog line on the physical read and on a redirect before the pipe",
    ),
    in_bullet(
        CHANGELOG,
        NET_BULLET,
        "`SCAN-NET-003` reads a reverse shell, a shell handed to a remote host (bash with its "
        "streams on a socket device or on a connection descriptor, netcat told by -e or -c to "
        "run a shell or by --exec or --sh-exec to run any program, socat told to run a program, "
        "a named pipe between a shell and a connector, and the forms of PowerShell, Python and "
        "PHP that `yakiire scan explain SCAN-NET-003` lists), and `SCAN-EXEC-006` reads a "
        "recursive rm of the home folder or of the root: in a script a reverse shell is a "
        "critical finding and a delete a high one, in prose both are medium, `SCAN-CHAIN-001` "
        "counts a reverse shell as a way out of a credential read, and `SCAN-DOC-001` counts "
        "one in code as a use of the network that `SKILL.md` never mentions.",
        "the two rules of this version, what netcat is told to run, and the derived rules",
    ),
    in_bullet(
        CHANGELOG,
        "- **A continued command is read whole.**",
        "and place a finding at the line where its match starts. Each physical line of such a "
        "command is also read on its own, so a join only adds findings; that costs one more "
        "read for each physical line of a command that is continued.",
        "the join reads each physical line as well, and what that costs",
    ),
    in_bullet(
        CHANGELOG,
        "- **The fingerprint of a joined command hashes the joined text.**",
        "keeps the fingerprint of the specification. A finding that only the read of one "
        "physical line gives (the line below a comment that ends in a backslash, or a second "
        "line of the command that holds a match of its own) hashes that stripped physical line, "
        "as the specification has it; where the joined read and the read of the line alone "
        "start at the same column, the joined text keeps the fingerprint.",
        "the fingerprint of a finding that only a physical line gives",
    ),
    in_bullet(
        CHANGELOG,
        LIMITS_BULLET,
        "and a look-alike letter that the table of the scan does not hold hide a phrase from "
        f"the injection rules; the listed look-alikes {TABLE} do not, but a word of another "
        "language written in capitals can fold into an English word (the Russian word for he "
        "becomes oh), and the injection rules read phrases of several words;",
        "the changelog line on look-alike letters, said exactly",
    ),
    in_bullet(
        CHANGELOG,
        "- a download whose pipe is followed by",
        "- a download whose pipe is followed by a blank line, a comment line or a comment on "
        "the same line scans `SAFE`, although a shell runs it, and so does a reverse shell "
        "whose commands stand on separate lines (a named pipe and its shell, an exec on a "
        "socket device and its shell);",
        "the changelog line on a pipe followed by a blank line and on commands on two lines",
    ),
    in_bullet(
        CHANGELOG,
        "- a download or a decoded payload that is piped",
        "- a download or a decoded payload that is piped to an interpreter which only reads it "
        "as data is read as a run (critical), as is a download piped to `python3 -c`, `node "
        "-e` or a script.",
        "the changelog line on an interpreter that reads data after a pipe",
    ),
)

INTRO_CLAIM: Final = in_section(
    CHANGELOG,
    "Differences from the design document",
    "The design document is not published, so the numbers of its sections and decisions are "
    "given only to find the place; each difference is also stated in words.",
    "the changelog says that the design document is not published",
)


@pytest.mark.parametrize("claim", CLAIMS, ids=lambda claim: f"{claim.document}: {claim.why}")
def test_the_documents_say_what_the_final_review_found_and_the_fixes_changed(
    claim: Scoped,
) -> None:
    assert check((claim,)) == []


def test_the_changelog_says_that_the_design_document_it_cites_is_not_published() -> None:
    assert check((INTRO_CLAIM,)) == []
