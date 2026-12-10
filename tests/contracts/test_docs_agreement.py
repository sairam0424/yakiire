"""A number that the documents say more than once is the same, correct number each time.

`test_docs_numbers.py` asks whether a phrase with the right number is somewhere in a document,
which a document that says `8 MiB` in one place and `80 MiB` in another still passes. Here each
phrase is found everywhere it occurs, with a pattern that captures the number, and every number
found has to be one the code sets; the count of occurrences is pinned too, so a sentence that is
deleted, or a new one that says it differently, is a reason to read the tests again. The patterns
leave out the neighbours that look alike but are another limit (a spool file over 128 MiB, a hook
name of at most 64 characters).
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.test_docs_scoped import CHANGELOG, README, SECURITY
from tests.contracts.test_docs_support import KIB, MIB, read_doc, run_in_repo, squash
from yakiire.core.skillfmt.constants import (
    DISCOVERY_ENTRY_CAP,
    LINT_TIME_BUDGET_S,
    MAX_FINDINGS_PER_SKILL,
)
from yakiire.security.models import (
    DEFAULT_MAX_AST_BYTES,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_TIME_BUDGET_S,
    MAX_BLOB_DEPTH,
    MAX_FINDINGS,
    MAX_SKILLS_PER_DIR,
)

DOCUMENTS: Final = (README, CHANGELOG, SECURITY)


@dataclass(frozen=True, slots=True, eq=False)
class Repeated:
    """A phrase with one number in it: where it occurs, how often, and which numbers are right."""

    label: str
    pattern: re.Pattern[str]
    allowed: frozenset[int]
    counts: Mapping[str, int]


def numbers_in(text: str, pattern: re.Pattern[str]) -> list[int]:
    """The number captured by `pattern` at each place it occurs in `text` (commas dropped)."""
    return [int(found.group(1).replace(",", "")) for found in pattern.finditer(squash(text))]


def problems(repeated: Repeated, documents: Mapping[str, str]) -> list[str]:
    """What is wrong with the occurrences of one phrase in the documents, one line each."""
    wrong: list[str] = []
    for name in DOCUMENTS:
        found = numbers_in(documents[name], repeated.pattern)
        if len(found) != repeated.counts[name]:
            wrong.append(
                f"{name}: {repeated.label} occurs {len(found)} times, not {repeated.counts[name]}"
            )
        wrong.extend(
            f"{name}: {repeated.label} says {number}, the code says {sorted(repeated.allowed)}"
            for number in found
            if number not in repeated.allowed
        )
    return wrong


def _counts(readme: int, changelog: int, security: int) -> dict[str, int]:
    return {README: readme, CHANGELOG: changelog, SECURITY: security}


def _table(lint_rules: int, scan_rules: int) -> tuple[Repeated, ...]:
    return (
        Repeated(
            "a file over N MiB",
            re.compile(r"(?<!refuse a )(?<!Python )\bfile over (\d+) MiB"),
            frozenset({DEFAULT_MAX_FILE_BYTES // MIB}),
            _counts(2, 2, 2),
        ),
        Repeated(
            "a Python file over N KiB",
            re.compile(r"\bPython file over (\d+) KiB"),
            frozenset({DEFAULT_MAX_AST_BYTES // KIB}),
            _counts(2, 2, 2),
        ),
        Repeated(
            "N seconds of a run",
            re.compile(r"(?:longer than|stops? after|more than) (\d+) seconds"),
            frozenset({int(LINT_TIME_BUDGET_S), int(DEFAULT_TIME_BUDGET_S)}),
            _counts(2, 1, 2),
        ),
        Repeated(
            "N skill folders",
            re.compile(r"(?:more than|[Aa]t most) (\d+) skill folders"),
            frozenset({DISCOVERY_ENTRY_CAP, MAX_SKILLS_PER_DIR}),
            _counts(2, 0, 2),
        ),
        Repeated(
            "N findings",
            re.compile(r"(?:more than|[Aa]t most) ([\d,]+) findings"),
            frozenset({MAX_FINDINGS, MAX_FINDINGS_PER_SKILL}),
            _counts(2, 0, 2),
        ),
        Repeated(
            "a depth of N",
            re.compile(r"\bdepth of (\d+)"),
            frozenset({MAX_BLOB_DEPTH}),
            _counts(1, 0, 2),
        ),
        Repeated(
            "N format rules",
            re.compile(r"\b(\d+) format rules"),
            frozenset({lint_rules}),
            _counts(2, 1, 0),
        ),
        Repeated(
            "N scan rules",
            re.compile(r"\b(\d+) (?:static )?rules\b"),
            frozenset({scan_rules}),
            _counts(2, 1, 1),
        ),
    )


def _rule_count(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, group: str) -> int:
    rows = json.loads(run_in_repo(monkeypatch, tmp_path, group, "rules", "--json").stdout)
    return len(rows["rules"] if isinstance(rows, dict) else rows)


def test_every_place_a_document_says_a_number_it_says_the_number_of_the_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    lint_rules = _rule_count(monkeypatch, tmp_path, "lint")
    scan_rules = _rule_count(monkeypatch, tmp_path, "scan")
    documents = {name: read_doc(name) for name in DOCUMENTS}
    wrong = [line for row in _table(lint_rules, scan_rules) for line in problems(row, documents)]
    assert wrong == []


# --- the reader, tested on documents of their own ------------------------------------------------

ROW: Final = Repeated(
    "a file over N MiB",
    re.compile(r"\bfile over (\d+) MiB"),
    frozenset({8}),
    _counts(2, 0, 0),
)


def _documents(readme: str) -> dict[str, str]:
    return {README: readme, CHANGELOG: "", SECURITY: ""}


def test_a_number_is_read_wherever_the_phrase_occurs_with_commas_dropped() -> None:
    pattern = re.compile(r"more than ([\d,]+) findings")
    assert numbers_in("more than 10,000 findings, and\nmore than 5 findings", pattern) == [10000, 5]


def test_two_right_numbers_and_the_pinned_count_are_no_problem() -> None:
    assert problems(ROW, _documents("a file over 8 MiB and a file over 8 MiB")) == []


def test_one_wrong_number_among_right_ones_is_named() -> None:
    wrong = problems(ROW, _documents("a file over 8 MiB and a file over 80 MiB"))
    assert wrong == ["README.md: a file over N MiB says 80, the code says [8]"]


def test_a_sentence_that_is_gone_or_new_changes_the_count_and_is_named() -> None:
    wrong = problems(ROW, _documents("a file over 8 MiB"))
    assert wrong == ["README.md: a file over N MiB occurs 1 times, not 2"]
