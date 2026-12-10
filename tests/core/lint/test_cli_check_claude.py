"""`yakiire lint check --claude-validate`: the opt-in `claude plugin validate` adapter.

It runs once per plugin root, never for a skills folder that has none (a note says so), and never
without the flag. What `claude` printed becomes findings of SK-EXT-001; the number `claude
--version` printed becomes `claude_version` of the report. A `claude` that cannot give an answer
skips the rule: a note on standard error, the coverage stays complete and the gate is untouched.
The tests put a stand-in `claude` first on PATH; none of them runs the real program.
"""

import errno
import os
import sqlite3
import tempfile
from pathlib import Path

import pytest
from typer.testing import Result

from tests.core.lint.claude_fakes import PRINT_ANSWER, calls, canned, exits_with, install_fake
from tests.core.lint.cli_helpers import bad_colon, lint
from tests.core.lint.jsonview import objs, parse, skills_of
from tests.support.trees import copy_fixture

MARK = "claude plugin validate gave no usable answer, so SK-EXT-001 was skipped"


@pytest.fixture
def plugin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A copy of the minimal plugin fixture at `tmp/plugin`; the working folder is `tmp`."""
    root = copy_fixture("plugins/minimal", tmp_path / "plugin")
    monkeypatch.chdir(tmp_path)
    return root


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


def _results(stdout: str) -> dict[str, dict[str, object]]:
    return {str(item["path"]): item for item in skills_of(parse(stdout))}


def test_a_plugin_that_validates_passes_and_the_version_is_in_the_report(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _with_claude(tmp_path, monkeypatch, answer=canned("ok", plugin.resolve()))
    result = lint("check", "plugin", "--claude-validate", "--json")
    assert result.exit_code == 0
    body = parse(result.stdout)
    assert body["claude_version"] == "2.1.337" and body["coverage"] == "complete"
    assert _results(result.stdout)["plugin"]["scope"] == "plugin"
    assert result.stderr == ""
    words = [call.args for call in calls(fake)]
    assert ("--version",) in words
    assert ("plugin", "validate", str(plugin.resolve()), "--json") in words


def test_what_claude_reports_becomes_findings_of_sk_ext_001(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_claude(tmp_path, monkeypatch, answer=canned("bad", plugin.resolve()))
    result = lint("check", "plugin", "--claude-validate", "--json")
    assert result.exit_code == 1
    found = objs(_results(result.stdout)["plugin"]["findings"])
    assert {item["rule_id"] for item in found} == {"SK-EXT-001"}
    assert {item["source"] for item in found} == {"claude-plugin-validate"}
    assert any(item["severity"] == "error" for item in found)


def test_the_text_report_lists_the_findings_of_claude_with_their_files(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_claude(tmp_path, monkeypatch, answer=canned("bad", plugin.resolve()))
    result = lint("check", "plugin", "--claude-validate")
    assert "plugin/.claude-plugin/plugin.json:1:1: error SK-EXT-001 " in result.stdout
    assert result.exit_code == 1


def test_without_the_flag_claude_is_never_started(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _with_claude(tmp_path, monkeypatch, answer=canned("ok", plugin.resolve()))
    result = lint("check", "plugin", "--json")
    assert parse(result.stdout)["claude_version"] is None
    assert calls(fake) == ()
    off = lint("check", "plugin", "--no-claude-validate", "--json")
    assert parse(off.stdout)["claude_version"] is None and calls(fake) == ()


def test_a_skills_folder_with_no_plugin_root_gets_a_note_and_no_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_colon(tmp_path / "skills")
    monkeypatch.chdir(tmp_path)
    fake = _with_claude(tmp_path, monkeypatch)
    result = lint("check", "skills", "--claude-validate", "--json")
    assert result.stderr.strip() == (
        "note: --claude-validate checks plugin roots only, and no plugin root was found under "
        "the given paths; claude was not run"
    )
    assert calls(fake) == () and parse(result.stdout)["claude_version"] is None
    assert result.exit_code == 1


def test_a_claude_that_cannot_validate_skips_the_rule_and_says_so(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_claude(tmp_path, monkeypatch, validate=exits_with(2))
    result = lint("check", "plugin", "--claude-validate", "--json")
    assert result.exit_code == 0
    assert result.stderr.strip() == f"note: plugin: {MARK}"
    body = parse(result.stdout)
    assert body["coverage"] == "complete" and body["claude_version"] == "2.1.337"
    checks = objs(_results(result.stdout)["plugin"]["checks"])
    assert {"rule_id": "SK-EXT-001", "status": "skipped", "finding_count": 0} in checks


def test_a_claude_that_is_not_on_the_path_skips_the_rule_and_the_version_is_null(
    plugin: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    result = lint("check", "plugin", "--claude-validate", "--json")
    assert result.exit_code == 0
    assert parse(result.stdout)["claude_version"] is None
    assert result.stderr.strip() == f"note: plugin: {MARK}"


def test_two_plugin_roots_are_two_notes_when_claude_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy_fixture("plugins/minimal", tmp_path / "one")
    copy_fixture("plugins/minimal", tmp_path / "two")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    result = lint("check", "one", "two", "--claude-validate")
    assert result.stderr.strip().splitlines() == [f"note: one: {MARK}", f"note: two: {MARK}"]


def test_a_path_that_starts_with_a_hyphen_starts_no_process(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _with_claude(tmp_path, monkeypatch, answer=canned("ok", plugin.resolve()))
    result = lint("check", "--claude-validate", "--", "-x")
    assert result.exit_code == 2
    assert result.stderr.strip() == "error: a path must not start with a hyphen: -x"
    assert calls(fake) == ()


def test_a_path_that_does_not_exist_starts_no_process(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _with_claude(tmp_path, monkeypatch, answer=canned("ok", plugin.resolve()))
    result = lint("check", "nowhere", "--claude-validate")
    assert result.exit_code == 2 and calls(fake) == ()


def test_the_version_is_recorded_with_the_run(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_claude(tmp_path, monkeypatch, answer=canned("ok", plugin.resolve()))
    home = tmp_path / "state"
    result = lint("check", "plugin", "--claude-validate", "--record", "--home", str(home))
    assert result.exit_code == 0
    conn = sqlite3.connect(home / "yakiire.db")
    try:
        (version,) = conn.execute("SELECT claude_version FROM cat_lint_run").fetchone()
    finally:
        conn.close()
    assert version == "2.1.337"


def test_a_version_that_cannot_be_asked_is_a_note_not_a_crash(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_claude(tmp_path, monkeypatch, answer=canned("ok", plugin.resolve()))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "no" / "such" / "folder"))
    result = lint("check", "plugin", "--claude-validate", "--json")
    assert parse(result.stdout)["claude_version"] is None
    assert "note: claude --version could not be asked: " in result.stderr


def test_the_name_of_a_plugin_root_in_the_skipped_note_is_shown_escaped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy_fixture("plugins/minimal", tmp_path / "pl\x1b[2Jug")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    result = lint("check", "pl\x1b[2Jug", "--claude-validate")
    assert "\x1b" not in result.stderr
    assert result.stderr.strip() == f"note: pl\\x1b[2Jug: {MARK}"


@pytest.mark.parametrize(
    ("refusal", "reason"),
    [
        (PermissionError(errno.EACCES, "Permission denied"), "Permission denied"),
        (OSError(errno.ENOSPC, "No space left on device"), "No space left on device"),
        (OSError(), "OSError"),
    ],
)
def test_a_version_that_cannot_be_asked_for_any_os_reason_is_a_note_not_a_crash(
    plugin: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    refusal: OSError,
    reason: str,
) -> None:
    _with_claude(tmp_path, monkeypatch, answer=canned("ok", plugin.resolve()))

    def no_folder(*args: object, **kwargs: object) -> str:
        raise refusal

    monkeypatch.setattr(tempfile, "mkdtemp", no_folder)
    result = lint("check", "plugin", "--claude-validate", "--json")
    _assert_noted_not_crashed(result, f"note: claude --version could not be asked: {reason}")


@pytest.mark.skipif(os.geteuid() == 0, reason="root can make a folder in a read-only folder")
def test_a_temporary_folder_that_may_not_be_written_is_a_note_not_a_crash(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_claude(tmp_path, monkeypatch, answer=canned("ok", plugin.resolve()))
    shut = tmp_path / "shut"
    shut.mkdir()
    shut.chmod(0o500)
    monkeypatch.setattr(tempfile, "tempdir", str(shut))
    try:
        result = lint("check", "plugin", "--claude-validate", "--json")
    finally:
        shut.chmod(0o700)
    _assert_noted_not_crashed(
        result, "note: claude --version could not be asked: Permission denied"
    )


def _assert_noted_not_crashed(result: Result, note: str) -> None:
    """The report is still printed, the version is null and the note says why; the rule that needed
    the same folder failed on its own and made the coverage partial (exit 3)."""
    assert isinstance(result.exception, SystemExit)  # the exit code, not an uncaught error
    assert note in result.stderr.splitlines()
    body = parse(result.stdout)
    assert body["claude_version"] is None and body["coverage"] == "partial"
    assert result.exit_code == 3
