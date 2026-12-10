"""`SK-REF-001` compares names exactly as written, shown on a volume that folds case.

A reference of a skill used to be looked up with the file system, so on a volume that folds case
(the macOS default) `scripts/CHECK_URL.py` found the file `scripts/check_url.py` and the same skill
failed elsewhere. Now each name of the path has to be an entry of its folder, spelled as written,
with its letter case and with no Unicode normalisation. A path that differs from a file's name only
in case is reported as missing, also where the file system would find it, and the same skill with
the exact case passes.

The documents claim that and nothing about another file system: the control here is that, on the
volume under test, the system itself finds the wrong spelling when the volume folds case (the test
that shows it is skipped, with its reason printed, on a volume that tells case apart; the others
hold on any volume).
"""

import os
import unicodedata
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import Sandbox, as_text, lint_findings, skill_text
from tests.contracts.test_docs_scoped import (
    CHANGELOG,
    LINT,
    README,
    Scoped,
    check,
    in_bullet,
    in_section,
)

RULE: Final = "SK-REF-001"
GATE_FAILED: Final = 1
CLEAN: Final = 0
MISSING: Final = " does not exist in the skill folder"
FILE_TEXT: Final = "x\n"
COMPOSED: Final = unicodedata.normalize("NFC", "café.md")
DECOMPOSED: Final = unicodedata.normalize("NFD", "café.md")

# the reference as written, the file that is there, and the body that mentions the reference
WRONG_CASE: Final[dict[str, tuple[str, str, str]]] = {
    "a file name in a sentence": (
        "scripts/CHECK_URL.py",
        "scripts/check_url.py",
        "1. Run scripts/CHECK_URL.py and look.\n",
    ),
    "a file name in a code span": (
        "scripts/Check_Url.py",
        "scripts/check_url.py",
        "1. Run `scripts/Check_Url.py` and look.\n",
    ),
    "a file name in a link": (
        "references/Endpoints.md",
        "references/endpoints.md",
        "1. See [it](references/Endpoints.md).\n",
    ),
    "a folder name in a link": (
        "References/endpoints.md",
        "references/endpoints.md",
        "1. See [it](References/endpoints.md).\n",
    ),
    "a folder name and a file name in a link": (
        "References/Endpoints.md",
        "references/endpoints.md",
        "1. See [it](References/Endpoints.md).\n",
    ),
    "a folder below the first one": (
        "references/Guides/a.md",
        "references/guides/a.md",
        "1. See [it](references/Guides/a.md).\n",
    ),
}


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox.create(tmp_path, monkeypatch)


def references(box: Sandbox, body: str, there: str) -> list[dict[str, object]]:
    """The findings of `SK-REF-001` for a skill that mentions a path, with the file at `there`."""
    box.write({"demo/SKILL.md": skill_text("demo", body), f"demo/{there}": FILE_TEXT})
    ran = box.run("lint", "check", "demo", "--select", RULE, "--json")
    return [item for item in lint_findings(ran) if as_text(item["rule_id"]) == RULE]


@pytest.mark.parametrize(("written", "there", "body"), WRONG_CASE.values(), ids=WRONG_CASE.keys())
def test_a_path_that_differs_from_the_file_only_in_case_is_reported_as_missing(
    box: Sandbox, written: str, there: str, body: str
) -> None:
    found = references(box, body, there)
    assert [(as_text(item["severity"]), as_text(item["message"])) for item in found] == [
        ("error", written + MISSING)
    ]
    ran = box.run("lint", "check", "demo", "--select", RULE)
    assert ran.exit_code == GATE_FAILED


@pytest.mark.parametrize(("written", "there", "body"), WRONG_CASE.values(), ids=WRONG_CASE.keys())
def test_the_same_skill_with_the_exact_case_passes(
    box: Sandbox, written: str, there: str, body: str
) -> None:
    exact = body.replace(written, there)
    assert exact != body
    assert references(box, exact, there) == []
    ran = box.run("lint", "check", "demo", "--select", RULE)
    assert (ran.exit_code, ran.stderr) == (CLEAN, "")


@pytest.mark.parametrize(("written", "there", "body"), WRONG_CASE.values(), ids=WRONG_CASE.keys())
def test_on_a_volume_that_folds_case_the_system_itself_finds_the_wrong_spelling(
    box: Sandbox, written: str, there: str, body: str
) -> None:
    references(box, body, there)
    if not os.path.lexists(box.work / "demo" / written):
        pytest.skip("this volume tells case apart: the control needs one that folds it")
    assert os.path.lexists(box.work / "demo" / there)


def test_a_wrong_case_folder_does_not_borrow_the_file_of_the_folder_above(box: Sandbox) -> None:
    box.write({"demo/references/a.md": FILE_TEXT})
    body = "1. See [it](references/Guides/a.md).\n"
    found = references(box, body, "references/guides/a.md")
    assert [as_text(item["message"]) for item in found] == [f"references/Guides/a.md{MISSING}"]


def test_names_are_compared_as_they_are_with_no_unicode_normalisation(box: Sandbox) -> None:
    assert COMPOSED != DECOMPOSED
    body = f"1. See [it](references/{DECOMPOSED}).\n"
    found = references(box, body, f"references/{COMPOSED}")
    assert [as_text(item["message"]) for item in found] == [f"references/{DECOMPOSED}{MISSING}"]


def test_the_same_name_in_the_same_spelling_is_there(box: Sandbox) -> None:
    body = f"1. See [it](references/{COMPOSED}).\n"
    assert references(box, body, f"references/{COMPOSED}") == []


# --- the documents ------------------------------------------------------------------------------

CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        README,
        LINT,
        "**Names are compared as written.** For `SK-REF-001`, each name of a path has to be an "
        "entry of its folder spelled exactly as written, with its letter case and with no "
        "Unicode normalisation. A path that differs from a file's name only in case is "
        "therefore reported as missing, also on a volume whose file system would find the file "
        "(the macOS default), so the check does not depend on how the file system treats case.",
        "SK-REF-001 compares names exactly as written",
    ),
    in_bullet(
        CHANGELOG,
        "- `SK-REF-001` compares the names of a path",
        "exactly as written (letter case counts, no Unicode normalisation): a path that differs "
        "from a file's name only in case is reported as missing also on a volume that folds "
        "case.",
        "the changelog line on the exact comparison of names",
    ),
)


@pytest.mark.parametrize("claim", CLAIMS, ids=lambda claim: claim.document)
def test_the_documents_say_that_names_are_compared_exactly_as_written(claim: Scoped) -> None:
    assert check((claim,)) == []


def test_a_sentence_of_another_section_or_one_that_is_not_there_is_reported() -> None:
    elsewhere = in_section(
        README,
        "Scan a skill",
        "**Names are compared as written.** For `SK-REF-001`",
        "a sentence of the lint section, asked of the scan section",
    )
    invented = in_section(
        README,
        LINT,
        "a path is looked up on the file system whatever its case",
        "a sentence that the document does not say",
    )
    assert len(check((elsewhere, invented))) == 2
