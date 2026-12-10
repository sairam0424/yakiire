"""The notes of `lint check` on standard error: which ones there are, and in what order.

Five sources can speak in one run, and each line starts with `note: `: the settings (a config
`ignore` list that a tier other than domain drops), `--claude-validate` (no plugin root, a plugin
root whose rule was skipped, a `claude --version` that could not be asked), the report (cut at
`--max-findings`), `--output` (where the file went) and `--record` (which run was written). They
come in that order. A plugin whose rule was not selected is not a plugin whose rule was skipped, so
it gets no note about a skip.
"""

import dataclasses
import itertools
import os
import tempfile
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.claude_fakes import PRINT_ANSWER, canned, exits_with, install_fake
from tests.core.lint.cli_helpers import ULID_RE, lint, skill_with_unknown_keys
from tests.core.lint.jsonview import objs, parse, skills_of
from tests.core.lint.store_helpers import lint_report, skill_result
from tests.support.trees import copy_fixture
from yakiire.core.lint.catalog import BY_ID
from yakiire.core.lint.commands import with_claude_facts
from yakiire.core.lint.models import RuleOutcome, SkillResult, Status

SKIPPED: Final = "claude plugin validate gave no usable answer, so SK-EXT-001 was skipped"
VERSION_REFUSED: Final = "note: claude --version could not be asked: Permission denied"
NO_CLAUDE_PATH: Final = "/usr/bin:/bin"


def _with_claude(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    answer: str | None = None,
    validate: str = PRINT_ANSWER,
) -> Path:
    fake = install_fake(tmp_path / "bin", validate=validate, answer=answer)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    return fake


def _plugin_with(rows: tuple[RuleOutcome, ...], path: str = "plugin") -> SkillResult:
    return dataclasses.replace(skill_result(path, scope="plugin"), outcomes=rows)


def _row(rule_id: str, status: Status) -> RuleOutcome:
    return RuleOutcome(BY_ID[rule_id], status)


def _without_claude(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", os.fspath(tmp_path / "no-such-bin"))


def _refuse_folders_after(monkeypatch: pytest.MonkeyPatch, allowed: int) -> None:
    """The first `allowed` temporary folders are made as usual, every later one is refused."""
    real = tempfile.mkdtemp
    made = itertools.count(1)

    def mkdtemp(
        suffix: str | None = None, prefix: str | None = None, directory: str | None = None
    ) -> str:
        if next(made) > allowed:
            raise PermissionError(13, "Permission denied")
        return real(suffix, prefix, directory)

    monkeypatch.setattr(tempfile, "mkdtemp", mkdtemp)


# --- a rule that was not selected is not a rule that was skipped -------------------------------


@pytest.mark.parametrize("status", ["pass", "fail", "n/a"])
def test_a_rule_that_ran_or_was_not_selected_gets_no_skipped_note(
    status: Status, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _without_claude(monkeypatch, tmp_path)
    report = lint_report(_plugin_with((_row("SK-EXT-001", status),)))
    returned, notes = with_claude_facts(report, True)
    assert notes == () and returned.claude_version is None


def test_a_skipped_rule_gets_one_note_that_names_the_plugin_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _without_claude(monkeypatch, tmp_path)
    report = lint_report(_plugin_with((_row("SK-EXT-001", "skipped"),), "plugins/one"))
    _, notes = with_claude_facts(report, True)
    assert notes == (f"note: plugins/one: {SKIPPED}",)


def test_another_rule_that_was_skipped_gets_no_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _without_claude(monkeypatch, tmp_path)
    rows = (_row("SK-FM-001", "skipped"), _row("SK-EXT-001", "pass"))
    _, notes = with_claude_facts(lint_report(_plugin_with(rows)), True)
    assert notes == ()


def test_the_skipped_rule_is_found_among_the_other_rows_of_the_plugin_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _without_claude(monkeypatch, tmp_path)
    rows = (_row("SK-FM-001", "pass"), _row("SK-EXT-001", "skipped"), _row("SK-FM-002", "fail"))
    _, notes = with_claude_facts(lint_report(_plugin_with(rows)), True)
    assert notes == (f"note: plugin: {SKIPPED}",)


def test_only_a_plugin_root_gets_a_skipped_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _without_claude(monkeypatch, tmp_path)
    skipped = (_row("SK-EXT-001", "skipped"),)
    plugin = _plugin_with(skipped, "plugin")
    skill = dataclasses.replace(skill_result("skills/demo", scope="skill"), outcomes=skipped)
    _, notes = with_claude_facts(lint_report(skill, plugin), True)
    assert notes == (f"note: plugin: {SKIPPED}",)


def test_a_plugin_whose_rule_was_not_selected_gets_no_note_on_the_command_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plugin = copy_fixture("plugins/minimal", tmp_path / "plugin")
    monkeypatch.chdir(tmp_path)
    _with_claude(tmp_path, monkeypatch, answer=canned("ok", plugin.resolve()))
    result = lint("check", "plugin", "--claude-validate", "--select", "SK-FM", "--json")
    assert result.exit_code == 0 and result.stderr == ""
    body = parse(result.stdout)
    assert body["claude_version"] == "2.1.337"
    checks = objs(skills_of(body)[0]["checks"])
    assert {"rule_id": "SK-EXT-001", "status": "n/a", "finding_count": 0} in checks


# --- the claude notes keep their order ---------------------------------------------------------


def test_the_skipped_notes_come_before_the_note_about_the_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_claude(tmp_path, monkeypatch)
    _refuse_folders_after(monkeypatch, 0)
    report = lint_report(_plugin_with((_row("SK-EXT-001", "skipped"),), "one"))
    returned, notes = with_claude_facts(report, True)
    assert notes == (f"note: one: {SKIPPED}", VERSION_REFUSED)
    assert returned.claude_version is None


def test_the_skipped_note_comes_before_the_version_note_on_the_command_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy_fixture("plugins/minimal", tmp_path / "plugin")
    monkeypatch.chdir(tmp_path)
    _with_claude(tmp_path, monkeypatch, validate=exits_with(2))
    _refuse_folders_after(monkeypatch, 1)
    result = lint("check", "plugin", "--claude-validate", "--json")
    assert result.exit_code == 0
    assert result.stderr.splitlines() == [f"note: plugin: {SKIPPED}", VERSION_REFUSED]
    body = parse(result.stdout)
    assert body["claude_version"] is None and body["coverage"] == "complete"


# --- every source of notes, in one run ---------------------------------------------------------


def test_the_notes_of_the_five_sources_come_in_one_fixed_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy_fixture("plugins/minimal", tmp_path / "plugin")
    skill_with_unknown_keys(tmp_path, 3)
    config = tmp_path / "yakiire-lint.toml"
    config.write_text('tier = "core"\nignore = ["SK-FM-005"]\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", NO_CLAUDE_PATH)
    result = lint(
        "check",
        "plugin",
        "demo",
        "--claude-validate",
        "--select",
        "SK-EXT-001",
        "--select",
        "SK-FM-005",
        "--max-findings",
        "1",
        "--output",
        "report.txt",
        "--record",
        "--home",
        str(tmp_path / "state"),
    )
    lines = result.stderr.splitlines()
    assert lines[:4] == [
        f"note: {config}: ignore is honoured only at tier domain, so it is dropped at tier core",
        f"note: plugin: {SKIPPED}",
        "note: showing the first 1 of 3 findings (--max-findings 1); "
        "the summary counts all of them",
        "note: report written to report.txt",
    ]
    assert len(lines) == 5 and ULID_RE.fullmatch(lines[4].removeprefix("note: recorded run "))
    assert result.stdout == ""


def test_the_note_about_a_missing_plugin_root_comes_before_the_cut_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill_with_unknown_keys(tmp_path, 3)
    monkeypatch.chdir(tmp_path)
    result = lint(
        "check", "demo", "--claude-validate", "--select", "SK-FM-005", "--max-findings", "1"
    )
    assert result.stderr.splitlines() == [
        "note: --claude-validate checks plugin roots only, and no plugin root was found under "
        "the given paths; claude was not run",
        "note: showing the first 1 of 3 findings (--max-findings 1); "
        "the summary counts all of them",
    ]
