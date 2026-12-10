"""IC-06, SK-SEC-002 and SCAN-PERM agree (priority High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-06 SK-SEC-002 fires only if SCAN-PERM-001 or PERM-002 fires on the same input; S12 and S01
    agree on frontmatter line numbers over a 12-case corpus (High).

SK-SEC-002 (lint) flags a `hooks` key (reason `frontmatter_hooks`) and a bare `Bash` or `Bash(*)`
in `allowed-tools` (reason `bare_bash`). SCAN-PERM-002 flags the `hooks` key and SCAN-PERM-001 a
shell tool of `allowed-tools` that is bare or a `Bash(<tool> *)` for one of a list of risky tools,
a superset, so the first direction holds: whenever lint says SK-SEC-002 the scanner says a PERM
finding on the same input, and for the same key.

Both lanes read the frontmatter with their own reader (lint with a YAML parser, the scanner with
a line reader built on the shared splitter), so the line they anchor a finding to is the thing
that can drift. The 12-case corpus below puts the two keys at different lines on purpose: after a
folded description that mentions both names in its text, after comments and blank lines, in block
and flow lists, with CRLF line endings, quoted. The line of each key is written down by hand from
the text of the case (`BASH_LINE`, `HOOKS_LINE`); the lane that reports a finding must report that
line, and a case with no line must give no finding in either lane. A second small corpus holds the
inputs where the lanes may differ in whether they fire (a broken block, a byte order mark, a
duplicate key, a risky `Bash(curl *)`), and there only the direction of the contract is checked.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import (
    Located,
    isolate,
    lint_findings,
    lint_report,
    scan_issues,
    scan_report,
)
from tests.support.trees import write_tree

LINT_RULE: Final = "SK-SEC-002"
BASH_REASON: Final = "bare_bash"
HOOKS_REASON: Final = "frontmatter_hooks"
PERM_SHELL: Final = "SCAN-PERM-001"
PERM_HOOKS: Final = "SCAN-PERM-002"
NAME: Final = "name: demo"
DESCRIPTION: Final = "description: Demo skill for the permission rules. Use when testing them."
BODY: Final = ("# Demo", "1. Run the tests.", "")
BOM: Final = "\ufeff"


@dataclass(frozen=True, slots=True)
class Case:
    """A SKILL.md and the line (1-based, in the file) of each key a rule must anchor to, or None
    when no finding is expected for that key."""

    id: str
    text: str
    bash_line: int | None
    hooks_line: int | None


def document(*frontmatter: str, eol: str = "\n", closed: bool = True) -> str:
    lines = ["---", *frontmatter, *(["---"] if closed else []), *BODY]
    return eol.join(lines)


CORPUS: Final = (
    Case("bare-bash", document(NAME, DESCRIPTION, "allowed-tools: Bash"), 4, None),
    Case("bash-with-a-star", document(NAME, DESCRIPTION, "allowed-tools: Bash(*)"), 4, None),
    Case("hooks-block", document(NAME, DESCRIPTION, "hooks:", "  PreToolUse: []"), None, 4),
    Case(
        "both-keys",
        document(NAME, DESCRIPTION, "allowed-tools: Bash", "hooks:", "  PreToolUse: []"),
        4,
        5,
    ),
    Case(
        "key-after-a-folded-description-that-names-both",
        document(
            NAME,
            "description: >",
            "  Demo skill for the permission rules. Use when testing them.",
            "  hooks: is only text here, and so is allowed-tools: Bash",
            "allowed-tools: Bash",
        ),
        6,
        None,
    ),
    Case(
        "block-list",
        document(NAME, DESCRIPTION, "allowed-tools:", "  - Read", "  - Bash"),
        4,
        None,
    ),
    Case("flow-list", document(NAME, DESCRIPTION, "allowed-tools: [Read, Bash]"), 4, None),
    Case(
        "crlf-line-endings", document(NAME, DESCRIPTION, "allowed-tools: Bash", eol="\r\n"), 4, None
    ),
    Case(
        "after-comments-and-blank-lines",
        document(NAME, "# a comment", "", DESCRIPTION, "allowed-tools: Bash"),
        6,
        None,
    ),
    Case("quoted-hooks-key", document(NAME, DESCRIPTION, '"hooks": {}'), None, 4),
    Case(
        "a-restricted-bash-is-fine",
        document(NAME, DESCRIPTION, "allowed-tools: Bash(git status)"),
        None,
        None,
    ),
    Case(
        "keys-nested-under-metadata-are-not-keys",
        document(NAME, DESCRIPTION, "metadata:", "  hooks: x", "  allowed-tools: Bash"),
        None,
        None,
    ),
)
CORPUS_SIZE: Final = 12
# The same two keys in the other ways a person writes the value of `allowed-tools` or the key
# `hooks`: the lanes read them with different readers, so each spelling is a place they can part.
SPELLINGS: Final = (
    Case("value-in-double-quotes", document(NAME, DESCRIPTION, 'allowed-tools: "Bash"'), 4, None),
    Case("value-in-single-quotes", document(NAME, DESCRIPTION, "allowed-tools: 'Bash'"), 4, None),
    Case("comma-list", document(NAME, DESCRIPTION, "allowed-tools: Read, Bash"), 4, None),
    Case("space-list", document(NAME, DESCRIPTION, "allowed-tools: Read Bash"), 4, None),
    Case("trailing-comment", document(NAME, DESCRIPTION, "allowed-tools: Bash # needed"), 4, None),
    Case("extra-blanks", document(NAME, DESCRIPTION, "allowed-tools:    Bash   "), 4, None),
    Case(
        "block-list-with-dashes-at-column-zero",
        document(NAME, DESCRIPTION, "allowed-tools:", "- Read", "- Bash"),
        4,
        None,
    ),
    Case(
        "flow-list-with-quotes",
        document(NAME, DESCRIPTION, "allowed-tools: [\"Read\", 'Bash']"),
        4,
        None,
    ),
    Case("folded-block-scalar", document(NAME, DESCRIPTION, "allowed-tools: >", "  Bash"), 4, None),
    Case("star-in-double-quotes", document(NAME, DESCRIPTION, 'allowed-tools: "Bash(*)"'), 4, None),
    Case(
        "hooks-with-a-comment",
        document(NAME, DESCRIPTION, "hooks: # on purpose", "  Stop: []"),
        None,
        4,
    ),
    Case("hooks-as-an-empty-flow-mapping", document(NAME, DESCRIPTION, "hooks:    {}"), None, 4),
    Case(
        "a-restricted-list-is-fine",
        document(NAME, DESCRIPTION, "allowed-tools: Read, Bash(git status)"),
        None,
        None,
    ),
    # a closing parenthesis ends a group, so the item after it is still an item
    Case(
        "bare-bash-after-a-restricted-one",
        document(NAME, DESCRIPTION, "allowed-tools: Bash(git status), Bash"),
        4,
        None,
    ),
    Case(
        "a-restricted-bash-whose-argument-says-bash",
        document(NAME, DESCRIPTION, "allowed-tools: Bash(echo Bash done)"),
        None,
        None,
    ),
    Case(
        "a-stray-closing-parenthesis-does-not-swallow-the-next-item",
        document(NAME, DESCRIPTION, "allowed-tools: Read) Bash"),
        4,
        None,
    ),
    Case(
        "bare-bash-after-a-star",
        document(NAME, DESCRIPTION, "allowed-tools: Bash(*) Read"),
        4,
        None,
    ),
    # where the key sits after text that holds the look of a key, a comment or a quote
    Case(
        "after-a-block-scalar-with-a-hash-line",
        document(
            NAME,
            "description: |",
            "  Demo skill for the permission rules. Use when testing them.",
            "  # not a comment: it is text of the scalar",
            "  - hooks: not a list item either",
            "allowed-tools: Bash",
        ),
        7,
        None,
    ),
    Case(
        "after-a-plain-scalar-that-continues-on-the-next-line",
        document(
            NAME,
            "description: Demo skill for the permission rules.",
            "  Use when testing them.",
            "allowed-tools: Bash",
        ),
        5,
        None,
    ),
    Case(
        "after-a-quoted-scalar-that-continues-on-the-next-line",
        document(
            NAME,
            'description: "Demo skill for the permission rules.',
            '  Use when testing them."',
            "hooks: {}",
        ),
        None,
        5,
    ),
    Case(
        "after-a-single-quoted-scalar-with-a-doubled-quote",
        document(NAME, "description: 'it''s a demo: use when testing'", "allowed-tools: Bash"),
        4,
        None,
    ),
    Case(
        "after-a-flow-mapping-that-spans-two-lines",
        document(NAME, DESCRIPTION, "metadata: {a: 1,", "  b: 2}", "allowed-tools: Bash"),
        6,
        None,
    ),
    Case(
        "after-a-comment-at-column-zero-and-a-blank-line",
        document(NAME, DESCRIPTION, "# note", "", "allowed-tools: Bash"),
        6,
        None,
    ),
    Case(
        "the-whole-block-indented-by-two-blanks",
        document("  name: demo", "  " + DESCRIPTION, "  allowed-tools: Bash"),
        4,
        None,
    ),
)

EVERY_CASE: Final = (*CORPUS, *SPELLINGS)

# Inputs where the lanes may differ in whether they fire: only the direction is pinned.
ASYMMETRIC: Final = (
    ("unclosed-block", document(NAME, DESCRIPTION, "allowed-tools: Bash", closed=False)),
    ("byte-order-mark", BOM + document(NAME, DESCRIPTION, "allowed-tools: Bash")),
    (
        "duplicate-key",
        document(NAME, DESCRIPTION, "allowed-tools: Bash", "allowed-tools: Read"),
    ),
    ("risky-tool-pattern", document(NAME, DESCRIPTION, "allowed-tools: Bash(curl *)")),
    ("hooks-twice", document(NAME, DESCRIPTION, "hooks: {}", "hooks: {}")),
    ("empty-frontmatter", document()),
)


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return isolate(monkeypatch, tmp_path / "home", tmp_path / "work")


@dataclass(frozen=True, slots=True, eq=False)
class Views:
    """What the two lanes say about one SKILL.md."""

    lint_bash: tuple[Located, ...]
    lint_hooks: tuple[Located, ...]
    scan_shell: tuple[Located, ...]
    scan_hooks: tuple[Located, ...]


def views_of(text: str, parent: Path) -> Views:
    root = write_tree(parent / "demo", {"SKILL.md": text.encode("utf-8")})
    _, lint_doc = lint_report(str(root))
    _, scan_doc = scan_report("skill", str(root))
    sec = lint_findings(lint_doc, LINT_RULE)
    return Views(
        tuple(each for each in sec if each.data["reason"] == BASH_REASON),
        tuple(each for each in sec if each.data["reason"] == HOOKS_REASON),
        scan_issues(scan_doc, PERM_SHELL),
        scan_issues(scan_doc, PERM_HOOKS),
    )


def lines(findings: tuple[Located, ...]) -> list[int]:
    return [each.line for each in findings]


def expected(line: int | None) -> list[int]:
    return [] if line is None else [line]


def test_the_corpus_holds_12_cases_and_each_key_sits_where_the_case_says() -> None:
    assert len(CORPUS) == CORPUS_SIZE
    assert len({case.id for case in EVERY_CASE}) == len(EVERY_CASE)
    for case in EVERY_CASE:
        text_lines = case.text.replace("\r\n", "\n").split("\n")
        if case.bash_line is not None:
            assert text_lines[case.bash_line - 1].lstrip().startswith("allowed-tools:"), case.id
        if case.hooks_line is not None:
            assert text_lines[case.hooks_line - 1].lstrip().lstrip('"').startswith("hooks"), case.id


@pytest.mark.parametrize("case", EVERY_CASE, ids=[case.id for case in EVERY_CASE])
def test_lint_anchors_each_finding_to_the_line_of_its_key(case: Case, work: Path) -> None:
    seen = views_of(case.text, work)
    assert lines(seen.lint_bash) == expected(case.bash_line)
    assert lines(seen.lint_hooks) == expected(case.hooks_line)


@pytest.mark.parametrize("case", EVERY_CASE, ids=[case.id for case in EVERY_CASE])
def test_scan_anchors_each_finding_to_the_line_of_its_key(case: Case, work: Path) -> None:
    seen = views_of(case.text, work)
    assert lines(seen.scan_shell) == expected(case.bash_line)
    assert lines(seen.scan_hooks) == expected(case.hooks_line)


@pytest.mark.parametrize("case", EVERY_CASE, ids=[case.id for case in EVERY_CASE])
def test_lint_and_scan_agree_on_the_line_and_the_column(case: Case, work: Path) -> None:
    seen = views_of(case.text, work)
    assert [(each.line, each.col) for each in seen.lint_bash] == [
        (each.line, each.col) for each in seen.scan_shell
    ]
    assert [(each.line, each.col) for each in seen.lint_hooks] == [
        (each.line, each.col) for each in seen.scan_hooks
    ]


@pytest.mark.parametrize("case", EVERY_CASE, ids=[case.id for case in EVERY_CASE])
def test_sec_002_fires_only_where_a_perm_rule_fires_for_the_same_key(
    case: Case, work: Path
) -> None:
    seen = views_of(case.text, work)
    assert not seen.lint_bash or seen.scan_shell
    assert not seen.lint_hooks or seen.scan_hooks


@pytest.mark.parametrize("name", [name for name, _ in ASYMMETRIC], ids=[n for n, _ in ASYMMETRIC])
def test_sec_002_never_fires_without_a_perm_finding(name: str, work: Path) -> None:
    text = dict(ASYMMETRIC)[name]
    seen = views_of(text, work)
    fired_in_lint = bool(seen.lint_bash or seen.lint_hooks)
    fired_in_scan = bool(seen.scan_shell or seen.scan_hooks)
    assert fired_in_scan or not fired_in_lint
    assert not seen.lint_bash or seen.scan_shell
    assert not seen.lint_hooks or seen.scan_hooks
    if seen.lint_bash and seen.scan_shell:
        assert lines(seen.lint_bash) == lines(seen.scan_shell)
    if seen.lint_hooks and seen.scan_hooks:
        assert lines(seen.lint_hooks) == lines(seen.scan_hooks)
