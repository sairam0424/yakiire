"""Sentences that have to be in one place of a document, not anywhere in it.

`test_docs_claims.py` asks whether a phrase is somewhere in a document. That is too loose for the
sentences a reader relies on most: `never runs or imports what it reads` is also in the scan
paragraph and in the changelog, so the same words could be deleted from the lint paragraph and
the test would stay green. A claim here names the place it has to be in, a section of the README
or SECURITY.md or one bullet of the changelog, and holds a whole sentence, so dropping a clause
of it, or the sentence, is a red test. The readers of the Markdown are tested on small documents
of their own, as the readers in `test_docs_support.py` are.
"""

from dataclasses import dataclass
from typing import Final, Literal

import pytest

from tests.contracts.test_docs_support import FENCE, read_doc, section, squash

README: Final = "README.md"
CHANGELOG: Final = "CHANGELOG.md"
SECURITY: Final = "SECURITY.md"
DOCUMENTS: Final = (README, CHANGELOG, SECURITY)

type Place = Literal["section", "bullet"]


@dataclass(frozen=True, slots=True)
class Scoped:
    """A phrase that has to be inside one section, or inside one line that starts as given."""

    document: str
    place: Place
    scope: str
    needle: str
    why: str


def in_section(document: str, title: str, needle: str, why: str) -> Scoped:
    return Scoped(document, "section", title, needle, why)


def in_bullet(document: str, start: str, needle: str, why: str) -> Scoped:
    return Scoped(document, "bullet", start, needle, why)


def bullet(document: str, start: str) -> str:
    """The one line of `document` that starts with `start`; the test fails if there is not one."""
    found = [line for line in document.splitlines() if line.startswith(start)]
    if len(found) != 1:
        pytest.fail(f"{len(found)} lines start with {start!r}, not one")
    return found[0]


def scope_text(claim: Scoped, text: str) -> str:
    """The words of the place `claim` names, white space squashed."""
    if claim.place == "section":
        return squash(section(text, claim.scope))
    return squash(bullet(text, claim.scope))


def is_missing(claim: Scoped) -> bool:
    return claim.needle not in scope_text(claim, read_doc(claim.document))


def check(claims: tuple[Scoped, ...]) -> list[str]:
    """One line for each claim whose sentence is not in its place."""
    return [f"{c.document} {c.scope!r}: {c.needle!r} ({c.why})" for c in claims if is_missing(c)]


LINT: Final = "Check a skill folder"
SCAN: Final = "Scan a skill"
CHANGELOG_LINT: Final = "- `yakiire lint check PATH...`:"
CHANGELOG_SCAN: Final = "- `yakiire scan skill`, `yakiire scan plugin`"
CHANGELOG_SKILLSPECTOR: Final = "- `--skillspector` adds the result"
CHANGELOG_ERROR: Final = "- An exception that a command did not expect"
CHANGELOG_REDACT: Final = "- `yakiire.core.redact`:"
HOSTILE: Final = "What a hostile folder cannot make them do"
CAPS: Final = "The caps, and what happens at one"
UNSEEN: Final = "What the scanner cannot see"
CLEAN: Final = "What a clean result means"
KNOWN: Final = "Known limits (these are documented behaviour, not bugs)"
KEEPS: Final = "What it reads, and what it keeps"

README_CLAIMS: Final = (
    in_section(
        README,
        LINT,
        "`lint` never runs or imports what it reads, never evaluates it either, and makes no "
        "network connection.",
        "lint reads and never runs, and opens no connection",
    ),
    in_section(
        README,
        LINT,
        "`gate PASS` means that no finding blocks at the tier you asked for. It does not mean "
        "that the skill works, is well written or is safe",
        "what a passing lint means",
    ),
    in_section(
        README,
        LINT,
        "**What it writes.** Nothing, unless you ask.",
        "lint writes only when asked",
    ),
    in_section(
        README,
        LINT,
        "`--home` without `--record` is a usage error.",
        "--home goes with --record",
    ),
    in_section(
        README,
        LINT,
        "An error is never suppressed, and at `--tier always-on` nothing is.",
        "what a suppression comment cannot silence",
    ),
    in_section(
        README,
        LINT,
        "A comment broken over two lines suppresses nothing: rule `SK-CFG-001` reports it as "
        "malformed and the finding stays.",
        "a comment over two lines in lint",
    ),
    in_section(
        README,
        LINT,
        "Standard output holds the report and nothing else: every note goes to standard error "
        "and starts with `note: `, and every refusal starts with `error: `.",
        "the two streams of lint",
    ),
    in_section(
        README,
        SCAN,
        "The scan never runs or imports what it reads, and never compiles it either; it uses no "
        "network and calls no model.",
        "scan reads and never runs and opens no connection",
    ),
    in_section(
        README,
        SCAN,
        "It writes nothing unless you ask it to: --output FILE writes the report to a private "
        "file instead of standard output, --record stores the run in the database of the state "
        "folder, --home DIR names that folder (with --record, --baseline or --skillspector), "
        "--baseline FILE together with --tier says which accepted findings count (a baseline "
        "needs --tier), and --skillspector adds the result of the optional scanner "
        "SkillSpector. To keep a report without any of them, redirect standard output.",
        "scan writes only when asked, and a report is kept by redirecting standard output",
    ),
    in_section(
        README,
        SCAN,
        "A link or a special file (a pipe, a socket, a device) is never followed or opened and "
        "is reported (`SCAN-AST-003`).",
        "a link the scan does not follow",
    ),
    in_section(
        README,
        SCAN,
        "It does not mean that the skill is safe. Exit status 0 means even less, since a "
        "`CAUTION` result exits 0 by default.",
        "SAFE is not safe and exit 0 is less",
    ),
    in_section(
        README,
        SCAN,
        "so a new finding never lowers the score",
        "the score never goes down when a finding is added",
    ),
    in_section(
        README,
        SCAN,
        "The risk class `R0` to `R3` is `R3` when some finding is high or critical",
        "when the risk class is R3",
    ),
    in_section(
        README,
        SCAN,
        "a comment broken over two lines is no allow-list and `SCAN-INJ-003` reports it",
        "a comment over two lines in the scan",
    ),
    in_section(
        README,
        SCAN,
        "`lint` finds the skills of a plugin by different rules, on purpose: it matches `skills` "
        "exactly and follows a link whose real path stays inside the repository, while `scan` "
        "never follows a link, reports it (`SCAN-AST-003`) and lists no skill behind it.",
        "lint and scan list the skills of a plugin apart",
    ),
    in_section(
        README,
        SCAN,
        "Do not run `python -m yakiire` from inside it",
        "the unsafe way to start the program",
    ),
    in_section(
        README,
        KEEPS,
        "the `scan` commands write only what `--output` and `--record` name",
        "scan writes only what it is asked to write",
    ),
)

CHANGELOG_CLAIMS: Final = (
    in_bullet(
        CHANGELOG,
        CHANGELOG_LINT,
        "Reads only: it never runs or imports what it reads and uses no network.",
        "lint reads and never runs, and opens no connection",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_LINT,
        "3 when the coverage is partial (1 beats 3).",
        "lint exit 3, and 1 beats it",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_LINT,
        'A suppression comment (`<!-- yakiire:ignore RULE reason="..." -->`) has to sit on '
        "one line.",
        "a suppression comment sits on one line",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_SCAN,
        "Reads only: it never runs or imports what it reads, uses no network (unless you pass "
        "`--skillspector`), calls no model and writes nothing unless you pass `--output` or "
        "`--record` (with `--skillspector`, SkillSpector also writes its report to a private "
        "temporary folder that is removed afterwards).",
        "scan reads and never runs, opens no connection of its own and writes only when asked, "
        "except for the temporary folder of SkillSpector",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_SKILLSPECTOR,
        "SkillSpector writes its report to a private temporary folder, which is removed "
        "afterwards.",
        "the option that starts SkillSpector says where its report is written",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_SCAN,
        "3 when the scan was incomplete (`reason: partial_coverage` on stderr); the precedence "
        "is 2, 1, 3, 0.",
        "scan exit 3 and the order of the statuses",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_SCAN,
        "none of them is a quiet pass. A link is never followed and is reported (`SCAN-AST-003`).",
        "a limit is never a quiet pass and a link is not followed",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_ERROR,
        "leaves the program as exit status 2 and the one line `error: internal error "
        "(TypeName)` on stderr: no traceback, and none of the text of the exception.",
        "an unexpected exception is one line",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_REDACT,
        "The hook collector does not use it, so what that stores is limited by shape only. The "
        "helper misses a bare hexadecimal key and about 1 in 64 random base64 secrets",
        "the limits of the redaction helper",
    ),
)

SECURITY_CLAIMS: Final = (
    in_section(
        SECURITY,
        HOSTILE,
        "Neither command executes, imports or evaluates what it reads.",
        "lint and scan never run what they read",
    ),
    in_section(
        SECURITY,
        HOSTILE,
        "A Python file is parsed into a syntax tree (`ast.parse`) and walked, and no code "
        "object is made.",
        "a Python file is parsed and not compiled",
    ),
    in_section(
        SECURITY,
        HOSTILE,
        "opens with `O_NONBLOCK` and `O_NOFOLLOW`, asks the open file (not the path) what it is, "
        "refuses a pipe, a device, a socket or a folder, checks the size before it reads a "
        "byte, reads at most the cap and one byte more",
        "the safe reader",
    ),
    in_section(
        SECURITY,
        HOSTILE,
        "The scan never follows a link: it lists every entry with `lstat`, records links and "
        "special files (pipes, sockets, devices) by name, never opens them, and reports each "
        "as `SCAN-AST-003`.",
        "a link the scan does not follow",
    ),
    in_section(
        SECURITY,
        HOSTILE,
        "`scan` writes nothing unless you pass `--output` or `--record`, and then only what "
        "they name (with `--skillspector`, SkillSpector also writes its report to a private "
        "temporary folder that is removed afterwards). `lint` writes only to the path you give "
        "with `--output` and to the state folder with `--record`",
        "what is written",
    ),
    in_section(
        SECURITY,
        CAPS,
        "A limit that is reached is never a quiet pass: the result says so",
        "a limit is never a quiet pass",
    ),
    in_section(
        SECURITY,
        CAPS,
        "leaves the program as exit status 2 and the single line `error: internal error "
        "(TypeName)` on standard error: no traceback, and none of the text of the exception",
        "an unexpected exception is one line",
    ),
    in_section(
        SECURITY,
        CAPS,
        "Given several paths, `scan` reports the failing one that way, still scans the others "
        "and ends with 2.",
        "one failing path does not stop the others",
    ),
    in_section(
        SECURITY,
        UNSEEN,
        "about 1 in 64 random base64 secrets of 45 or more characters (the helper exempts a "
        "token that starts with `/` as a path; a shorter secret is missed more often)",
        "the share of base64 secrets the helper exempts",
    ),
    in_section(
        SECURITY,
        CLEAN,
        "Exit status 0 means even less: a `CAUTION` result exits 0 unless you pass "
        "`--fail-on caution`.",
        "exit 0 is less than SAFE",
    ),
    in_section(
        SECURITY,
        CLEAN,
        "the risk class is `R3` when any finding is high or critical",
        "when the risk class is R3",
    ),
    in_section(
        SECURITY,
        CLEAN,
        "Read the findings, not only the band, and read the skill before you install it.",
        "what to do with a clean result",
    ),
    in_section(
        SECURITY,
        KNOWN,
        "(so about 1 in 64 random base64 secrets of 45 or more characters would pass, and more "
        "of a shorter one)",
        "the share of base64 secrets the helper exempts",
    ),
)

SCOPED: Final = (*README_CLAIMS, *CHANGELOG_CLAIMS, *SECURITY_CLAIMS)


@pytest.mark.parametrize("claim", SCOPED, ids=lambda claim: f"{claim.document}: {claim.why}")
def test_each_sentence_is_in_the_place_that_makes_the_promise(claim: Scoped) -> None:
    assert not is_missing(claim), f"{claim.document} {claim.scope!r}: {claim.needle!r}"


def test_the_scoped_sentences_are_not_empty_for_any_document() -> None:
    assert {claim.document for claim in SCOPED} == set(DOCUMENTS)
    assert len(README_CLAIMS) >= 10 and len(CHANGELOG_CLAIMS) >= 6 and len(SECURITY_CLAIMS) >= 10


# --- the readers, tested on a document of their own ---------------------------------------------

SAMPLE: Final = (
    "# Title\n\n## One\n\nthe  first\nsentence\n\n## Two\n\nthe second sentence\n\n"
    f"{FENCE}\n- not a bullet of the document, a line in a block\n{FENCE}\n\n"
    "- `a` starts a bullet\n- `b` starts another bullet\n"
)


def test_a_sentence_is_found_in_its_section_with_its_white_space_squashed() -> None:
    claim = in_section(README, "One", "the first sentence", "wrapped")
    assert scope_text(claim, SAMPLE) == "the first sentence"
    assert claim.needle in scope_text(claim, SAMPLE)


def test_a_sentence_of_another_section_is_not_in_this_one() -> None:
    claim = in_section(README, "One", "the second sentence", "elsewhere")
    assert claim.needle not in scope_text(claim, SAMPLE)


def test_a_bullet_is_the_one_line_that_starts_as_given() -> None:
    assert bullet(SAMPLE, "- `b`") == "- `b` starts another bullet"


@pytest.mark.parametrize("start", ["- `zzz`", "- `"], ids=["none", "two"])
def test_a_start_that_matches_no_line_or_two_lines_fails_the_test(start: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="lines start with"):
        bullet(SAMPLE, start)


def test_a_missing_sentence_is_named_in_the_report_and_a_present_one_is_not() -> None:
    present = in_section(README, "Check a skill folder", "never runs or imports", "present")
    absent = in_section(README, "Check a skill folder", "zzz not in the readme zzz", "absent")
    assert check((present,)) == []
    assert check((absent,)) == [
        f"{README} 'Check a skill folder': 'zzz not in the readme zzz' (absent)"
    ]
