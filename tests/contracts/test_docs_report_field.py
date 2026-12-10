"""The `external` field of the scan report, as the README names it.

The README lists what is not built yet and says of the adapter for the third-party scanner
SkillSpector that a field of the report is always `null`. The field that is `null` is
`external.skillspector`; `external` itself is an object, and a reader who tests `external is
None` is wrong. The report is read from a real run on a committed fixture, and the README names
each key of the object the way a reader reaches it.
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
            f"its `external.{key}` field is always `null` for now",
            f"the report field of the adapter that is not built: external.{key}",
        )
        for key in keys
    )
    assert check(claims) == []


def test_the_readme_does_not_call_the_whole_external_field_null() -> None:
    assert WRONG_WORDS not in squash(read_doc(README))
