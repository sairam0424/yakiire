"""Each reason a single file is reported as SCAN-AST-004, and the documents that have to name it.

The README said "Three kinds of file are reported (`SCAN-AST-004`) and make the scan incomplete"
and listed a file over 8 MiB, a file that is not UTF-8 or holds a NUL byte, and a Python file over
256 KiB. The scan reports six: a file it cannot open (`unreadable_member`) and a file that changed
while it was scanned (`changed_during_scan`) were left out, and nothing tied the number "Three" to
the code. The set of reasons is taken from what the code names and from a real scan of a folder
that holds one file of each kind, never typed once more in a document; each document has to name
every one of them, and the README's number word has to be the size of the set.

A file that changes between the listing and the read cannot be provoked without racing the scan,
so `changed_during_scan` comes from the constant of the code only; the other five are run.

The same rule carries one more note that is not a kind of file: a scan that runs out of its time
says `time_budget` once, on the file it was at. The documents name it as well, and a scan on a
clock that is spent at the first look shows that it is one finding.
"""

import itertools
import os
import re
from pathlib import Path
from typing import Final, get_args

import pytest

from tests.contracts.helpers_b import Sandbox, as_text, scan_issues, skill_text
from tests.contracts.test_docs_blind_spot_count import NUMBER_WORDS
from tests.contracts.test_docs_scoped import CHANGELOG, README, SECURITY
from tests.contracts.test_docs_support import read_doc, squash
from yakiire.security.filescan import REASON_TIME_BUDGET
from yakiire.security.models import DEFAULT_MAX_AST_BYTES, DEFAULT_MAX_FILE_BYTES, ScanOptions
from yakiire.security.rules.pyast import ERROR_TOO_LARGE
from yakiire.security.scanner import scan_skill
from yakiire.security.text import DecodeReason
from yakiire.security.tree import REASON_CHANGED_DURING_SCAN, UnreadableReason

RULE: Final = "SCAN-AST-004"
PARTIAL_COVERAGE: Final = 3
NO_PERMISSION: Final = 0
FILE_TOO_LARGE: Final = "file_too_large"  # the one reason that classify.py spells as text
PYTHON_LINE: Final = b"x = 1\n"
FAR_FUTURE_S: Final = 1.0e9
PROVOKED: Final = {
    "big.txt": FILE_TOO_LARGE,
    "latin.txt": "not_utf8",
    "nul.txt": "contains_nul",
    "scripts/big.py": "ast_too_large",
    "locked.txt": "unreadable_member",
}
REASONS: Final = frozenset(PROVOKED.values()) | {REASON_CHANGED_DURING_SCAN}
NAMED_BY_THE_CODE: Final = frozenset(
    {*get_args(DecodeReason.__value__), *get_args(UnreadableReason.__value__), ERROR_TOO_LARGE}
)
NAMED_IN_THE_DOCUMENTS: Final = REASONS | {REASON_TIME_BUDGET}
KINDS_SENTENCE: Final = re.compile(r"\b(\w+) kinds of file are reported \(`SCAN-AST-004`\)")
KINDS_ABOVE: Final = re.compile(r"\(the (\w+) kinds above:")
DOCUMENTS: Final = (README, SECURITY, CHANGELOG)


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox.create(tmp_path, monkeypatch)


@pytest.mark.skipif(os.geteuid() == 0, reason="the superuser can read a file with no permission")
def test_a_scan_reports_each_kind_it_could_not_scan_with_its_own_reason(box: Sandbox) -> None:
    box.write(
        {
            "demo/SKILL.md": skill_text("demo"),
            "demo/latin.txt": b"ab\xff\xfe",
            "demo/nul.txt": b"a\x00b",
            "demo/scripts/big.py": PYTHON_LINE * (DEFAULT_MAX_AST_BYTES // len(PYTHON_LINE) + 1),
            "demo/locked.txt": (b"secret", NO_PERMISSION),
        }
    )
    with (box.work / "demo" / "big.txt").open("wb") as handle:
        handle.truncate(DEFAULT_MAX_FILE_BYTES + 1)
    ran = box.run("scan", "skill", "demo", "--json")
    assert ran.exit_code == PARTIAL_COVERAGE
    seen = {
        as_text(issue["file"]): as_text(issue["note"])
        for issue in scan_issues(ran)
        if as_text(issue["rule_id"]) == RULE
    }
    assert seen == PROVOKED


def test_the_set_holds_every_reason_the_code_names_and_the_one_it_spells_as_text() -> None:
    assert NAMED_BY_THE_CODE <= REASONS
    spelled_as_text = REASONS - NAMED_BY_THE_CODE
    assert spelled_as_text == {FILE_TOO_LARGE}


def test_a_scan_that_runs_out_of_time_reports_the_rule_once_on_the_file_it_was_at(
    tmp_path: Path,
) -> None:
    (tmp_path / "SKILL.md").write_text(skill_text("demo"), encoding="utf-8")
    readings = itertools.chain([0.0], itertools.repeat(FAR_FUTURE_S))
    result = scan_skill(tmp_path, ScanOptions(clock=lambda: next(readings)))
    assert [(item.file, item.note) for item in result.findings if item.rule_id == RULE] == [
        ("SKILL.md", REASON_TIME_BUDGET)
    ]
    assert not result.completeness.is_complete
    assert result.completeness.reasons == (REASON_TIME_BUDGET,)


@pytest.mark.parametrize("reason", sorted(NAMED_IN_THE_DOCUMENTS))
def test_each_document_names_each_reason_that_scan_ast_004_carries(reason: str) -> None:
    for name in DOCUMENTS:
        assert f"`{reason}`" in squash(read_doc(name)), f"{name} does not name `{reason}`"


@pytest.mark.parametrize("sentence", [KINDS_SENTENCE, KINDS_ABOVE], ids=["list", "exit row"])
def test_the_readme_counts_the_kinds_of_file_as_many_as_there_are_reasons(
    sentence: re.Pattern[str],
) -> None:
    found = sentence.findall(squash(read_doc(README)))
    assert [NUMBER_WORDS[word.lower()] for word in found] == [len(REASONS)]
