"""The notes `--claude-validate` makes, for every status a plugin root's rule row can have and for
more than one plugin root in a report.

A row has one of four statuses: `pass`, `fail`, `n/a` (the rule was not selected) and `skipped`
(the adapter could not answer). Only a `skipped` row of the rule `SK-EXT-001` earns the note that
claude gave no usable answer, whatever the other rows say and whichever other rule is skipped.
With several plugin roots the notes follow the order of the report, one for each root that was
skipped, and the note that the version could not be asked comes after all of them.
"""

import dataclasses
import os
import tempfile
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.claude_fakes import PRINT_ANSWER, install_fake
from tests.core.lint.store_helpers import lint_report, skill_result
from yakiire.core.lint.catalog import BY_ID
from yakiire.core.lint.commands import with_claude_facts
from yakiire.core.lint.models import RuleOutcome, SkillResult, Status

SKIPPED: Final = "claude plugin validate gave no usable answer, so SK-EXT-001 was skipped"
VERSION_REFUSED: Final = "note: claude --version could not be asked: Permission denied"
STATUSES: Final[tuple[Status, ...]] = ("pass", "fail", "n/a", "skipped")


def _plugin(path: str, status: Status, *, rule_id: str = "SK-EXT-001") -> SkillResult:
    row = RuleOutcome(BY_ID[rule_id], status)
    return dataclasses.replace(skill_result(path, scope="plugin"), outcomes=(row,))


@pytest.fixture(autouse=True)
def _no_claude_on_the_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", os.fspath(tmp_path / "no-such-bin"))


@pytest.mark.parametrize("status", STATUSES)
def test_each_status_of_the_rule_row_has_its_own_answer(status: Status) -> None:
    _, notes = with_claude_facts(lint_report(_plugin("plugin", status)), True)
    expected = (f"note: plugin: {SKIPPED}",) if status == "skipped" else ()
    assert notes == expected


@pytest.mark.parametrize("status", STATUSES)
def test_the_status_of_another_rule_never_earns_the_note(status: Status) -> None:
    _, notes = with_claude_facts(lint_report(_plugin("plugin", status, rule_id="SK-FM-001")), True)
    assert notes == ()


def test_no_other_rule_of_the_catalog_earns_the_note_when_it_is_skipped() -> None:
    others = sorted(rule_id for rule_id in BY_ID if rule_id != "SK-EXT-001")
    assert len(others) > 40
    for rule_id in others:
        report = lint_report(_plugin("plugin", "skipped", rule_id=rule_id))
        assert with_claude_facts(report, True)[1] == (), rule_id


def test_a_rule_whose_id_only_begins_like_the_claude_rule_earns_no_note() -> None:
    other = dataclasses.replace(BY_ID["SK-EXT-001"], id="SK-EXT-002")
    row = RuleOutcome(other, "skipped")
    report = lint_report(
        dataclasses.replace(skill_result("plugin", scope="plugin"), outcomes=(row,))
    )
    assert with_claude_facts(report, True)[1] == ()


def test_a_report_of_several_plugin_roots_gets_one_note_for_each_skipped_one_in_order() -> None:
    report = lint_report(
        _plugin("plugins/a", "skipped"),
        _plugin("plugins/b", "pass"),
        _plugin("plugins/c", "n/a"),
        _plugin("plugins/d", "skipped"),
        _plugin("plugins/e", "fail"),
    )
    _, notes = with_claude_facts(report, True)
    assert notes == (f"note: plugins/a: {SKIPPED}", f"note: plugins/d: {SKIPPED}")


def test_every_status_in_one_report_makes_the_note_of_the_skipped_root_alone() -> None:
    report = lint_report(*(_plugin(f"plugins/{status}", status) for status in STATUSES))
    _, notes = with_claude_facts(report, True)
    assert notes == (f"note: plugins/skipped: {SKIPPED}",)


def test_the_note_of_the_version_comes_after_the_notes_of_every_skipped_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = install_fake(tmp_path / "bin", validate=PRINT_ANSWER)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")

    def refuse(
        suffix: str | None = None, prefix: str | None = None, directory: str | None = None
    ) -> str:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(tempfile, "mkdtemp", refuse)
    report = lint_report(_plugin("plugins/a", "skipped"), _plugin("plugins/b", "skipped"))
    returned, notes = with_claude_facts(report, True)
    assert notes == (f"note: plugins/a: {SKIPPED}", f"note: plugins/b: {SKIPPED}", VERSION_REFUSED)
    assert returned.claude_version is None
