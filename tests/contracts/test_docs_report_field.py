"""The `external` field of the scan report, as the README names it.

The README lists what is not built yet and says of the entry for the third-party scanner
SkillSpector that it is `null` unless the scan ran with `--skillspector`. The field that is `null`
is `external.skillspector`; `external` itself is an object, and a reader who tests `external is
None` is wrong. The report is read from a real run on a committed fixture (a run without the
option), and the README names each key of the object the way a reader reaches it.
"""

import json
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.test_docs_scoped import README, Scoped, check, in_bullet
from tests.contracts.test_docs_support import read_doc, run_in_repo, squash
from tests.support.paths import FIXTURES, REPO_ROOT

FIXTURE: Final = (FIXTURES / "security" / "f01-clean").relative_to(REPO_ROOT)
NOT_BUILT_YET: Final = "- **Not built yet:**"
WRONG_WORDS: Final = "its `external` field is always `null`"
OLD_CLAIM: Final = "field is always `null` for now"


def _external(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, object]:
    printed = run_in_repo(monkeypatch, tmp_path, "scan", "skill", str(FIXTURE), "--json")
    assert printed.exit_code == 0, printed.stderr
    external = json.loads(printed.stdout)["external"]
    assert isinstance(external, dict)
    return external


def test_the_external_field_is_an_object_whose_skillspector_entry_is_null(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert _external(monkeypatch, tmp_path) == {"skillspector": None}


def test_the_readme_names_each_null_entry_of_the_external_field_by_its_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    keys = sorted(_external(monkeypatch, tmp_path))
    assert keys
    claims: tuple[Scoped, ...] = tuple(
        in_bullet(
            README,
            NOT_BUILT_YET,
            f"The entry `external.{key}` of the `--json` report is `null` unless the scan ran "
            "with `--skillspector`.",
            f"the report entry of the adapter that a scan runs only on request: external.{key}",
        )
        for key in keys
    )
    assert check(claims) == []


def _calls_the_whole_external_field_null(text: str) -> bool:
    return WRONG_WORDS in squash(text).lower()


def test_the_readme_does_not_call_the_whole_external_field_null() -> None:
    assert not _calls_the_whole_external_field_null(read_doc(README))


@pytest.mark.parametrize(
    "sentence",
    (
        "its `external` field is always `null`.",
        "Its `external` field is always `null`.",
        "ITS `EXTERNAL` FIELD IS ALWAYS `NULL`.",
        "Its `external`\nfield is always `null`.",
    ),
)
def test_the_wrong_claim_is_found_in_any_letter_case_and_line_wrapping(sentence: str) -> None:
    assert _calls_the_whole_external_field_null(f"The report says that {sentence}")
    assert _calls_the_whole_external_field_null(f"Not built yet. {sentence} Nothing else.")


def test_the_true_sentence_about_the_entry_is_not_taken_for_the_wrong_claim() -> None:
    true_sentence = (
        "The entry `external.skillspector` of the `--json` report is `null` unless the scan ran "
        "with `--skillspector`."
    )
    assert not _calls_the_whole_external_field_null(true_sentence)


def test_the_readme_no_longer_says_that_the_adapter_is_not_built() -> None:
    text = squash(read_doc(README))
    assert OLD_CLAIM not in text
    assert "an adapter that would add" not in text
