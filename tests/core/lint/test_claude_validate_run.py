"""The adapter inside a lint run, and the version it reads (S01 2, D-S01-18).

`claude_version` is what the command line puts in `report.claude_version`: the first version
number `claude --version` prints, or None when the program cannot be found or run, exits with a
status other than 0, prints no number or takes longer than ten seconds. `run_validate` carries
the same number on its outcome. The second half runs the real engine on a plugin root with a fake
`claude`: the findings of the tool are findings of SK-EXT-001 at the path the report shows (the
errors block, the warnings do not), and an adapter that cannot run leaves the rule `skipped`, the
coverage `complete` and the exit code 0.
"""

import os
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.claude_fakes import (
    PRINT_ANSWER_AND_FAIL,
    calls,
    canned,
    exits_with,
    install_fake,
)
from tests.core.lint.helpers import check_of, write_files
from yakiire.core.clock import FixedClock
from yakiire.core.lint.claude_validate import (
    CLAUDE_BINARY,
    MAX_OUTPUT_BYTES,
    claude_version,
    run_validate,
)
from yakiire.core.lint.engine import lint_paths
from yakiire.core.lint.gate import exit_code
from yakiire.core.lint.models import LintContext

CLOCK_MS: Final = 1_795_000_000_000
SHORT_TIMEOUT_S: Final = 0.3


@pytest.fixture(autouse=True)
def _work_in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Discovery shows paths relative to the working folder."""
    monkeypatch.chdir(tmp_path)


def _printing(text: str, status: int = 0) -> str:
    """Shell that prints `text` (as one line, newline kept out of the quoting) and exits."""
    quoted = text.replace("'", "'\\''")
    return f"printf '%s\\n' '{quoted}'\nexit {status}"


def _version_of(tmp_path: Path, version_shell: str) -> str | None:
    fake = install_fake(tmp_path / "bin", version=version_shell)
    return claude_version(os.fspath(fake))


# --- reading the version -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("printed", "expected"),
    [
        ("2.1.337 (Claude Code)", "2.1.337"),
        ("2.1.337", "2.1.337"),
        ("10.20.30 (Claude Code)", "10.20.30"),
        ("0.0.0", "0.0.0"),
        ("1.2.3-beta.1+build.5 (Claude Code)", "1.2.3-beta.1+build.5"),
        ("  2.0.0  ", "2.0.0"),
        ("2.1.337 extra words", "2.1.337"),
    ],
)
def test_the_version_is_the_number_the_program_prints_first(
    tmp_path: Path, printed: str, expected: str
) -> None:
    assert _version_of(tmp_path, _printing(printed)) == expected


def test_only_the_first_line_is_read(tmp_path: Path) -> None:
    shell = "printf '10.20.30 (Claude Code)\\n9.9.9\\n'\nexit 0"
    assert _version_of(tmp_path, shell) == "10.20.30"


def test_blank_lines_before_the_number_are_skipped_over(tmp_path: Path) -> None:
    shell = "printf '\\n  \\n2.0.0\\n'\nexit 0"
    assert _version_of(tmp_path, shell) == "2.0.0"


def test_at_most_thirty_two_characters_follow_the_three_numbers(tmp_path: Path) -> None:
    printed = "2.1.337" + "x" * 40
    assert _version_of(tmp_path, _printing(printed)) == "2.1.337" + "x" * 32


@pytest.mark.parametrize("tail", ["x" * 32, "x" * 31, "a.b-c+d"])
def test_a_tail_of_up_to_thirty_two_characters_is_kept_whole(tmp_path: Path, tail: str) -> None:
    assert _version_of(tmp_path, _printing("2.1.337" + tail)) == "2.1.337" + tail


@pytest.mark.parametrize(
    "printed",
    [
        "Claude Code 2.1.337",
        "version 2.1.337",
        "v2.1.337",
        "1.2",
        "1",
        "a.b.c",
        "٣.٣.٣",
        "unknown",
    ],
)
def test_a_first_line_that_does_not_start_with_a_version_gives_none(
    tmp_path: Path, printed: str
) -> None:
    assert _version_of(tmp_path, _printing(printed)) is None


@pytest.mark.parametrize("shell", ["exit 0", "printf ' '\nexit 0", "printf '\\n\\n'\nexit 0"])
def test_a_blank_output_gives_none(tmp_path: Path, shell: str) -> None:
    assert _version_of(tmp_path, shell) is None


def test_output_that_is_not_utf8_is_read_up_to_the_bad_byte(tmp_path: Path) -> None:
    assert _version_of(tmp_path, "printf '2.1.337\\377\\376'\nexit 0") == "2.1.337"


@pytest.mark.parametrize("status", [1, 2, 127])
def test_a_version_call_that_exits_with_a_failure_gives_none_even_if_it_printed_one(
    tmp_path: Path, status: int
) -> None:
    assert _version_of(tmp_path, _printing("2.1.337", status)) is None


def test_a_version_call_that_takes_too_long_gives_none(tmp_path: Path) -> None:
    fake = install_fake(tmp_path / "bin", version="exec sleep 30")
    assert claude_version(os.fspath(fake), timeout_s=SHORT_TIMEOUT_S) is None


def test_the_version_timeout_can_be_given(tmp_path: Path) -> None:
    fake = install_fake(tmp_path / "bin", version=f"sleep 1\n{_printing('2.0.0')}")
    assert claude_version(os.fspath(fake), timeout_s=SHORT_TIMEOUT_S) is None
    assert claude_version(os.fspath(fake), timeout_s=20.0) == "2.0.0"


def test_a_version_output_over_the_cap_gives_none(tmp_path: Path) -> None:
    big = tmp_path / "bin" / "big.txt"
    big.parent.mkdir()
    big.write_text("2.0.0" + " " * MAX_OUTPUT_BYTES, encoding="utf-8")
    fake = install_fake(tmp_path / "bin", version='cat "$here/big.txt"\nexit 0')
    assert claude_version(os.fspath(fake)) is None


def test_a_missing_program_gives_none(tmp_path: Path) -> None:
    assert claude_version(os.fspath(tmp_path / "nowhere")) is None


def test_an_empty_program_name_gives_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = install_fake(tmp_path / "bin")
    monkeypatch.setenv("PATH", os.fspath(fake.parent) + os.pathsep + os.environ["PATH"])
    assert claude_version("") is None
    assert calls(fake) == ()


def test_no_program_name_means_claude_on_the_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = install_fake(tmp_path / "bin")
    monkeypatch.setenv("PATH", os.fspath(fake.parent) + os.pathsep + os.environ["PATH"])
    assert claude_version() == "2.1.337"
    assert CLAUDE_BINARY == "claude"


def test_the_version_call_is_one_word_in_a_fresh_empty_folder(tmp_path: Path) -> None:
    fake = install_fake(tmp_path / "bin")
    claude_version(os.fspath(fake))
    (only,) = calls(fake)
    assert only.args == ("--version",)
    assert only.config_entries == 0
    assert only.stdin == "other"
    assert not Path(only.values["CLAUDE_CONFIG_DIR"]).exists()
    assert Path(only.pwd).resolve() == Path(only.values["CLAUDE_CONFIG_DIR"]).resolve()


def test_an_outcome_that_could_not_run_carries_no_version(tmp_path: Path) -> None:
    outcome = run_validate(write_files(tmp_path / "plugin", {"a": "b"}), claude_bin="/nowhere")
    assert outcome.version is None


def test_an_unreadable_version_leaves_the_outcome_ok_with_no_version(tmp_path: Path) -> None:
    root = tmp_path / "plugin"
    fake = install_fake(
        tmp_path / "bin", version=_printing("not a version"), answer=canned("ok", root)
    )
    outcome = run_validate(write_files(root, {"a": "b"}), claude_bin=os.fspath(fake))
    assert (outcome.status, outcome.version) == ("ok", None)


# --- the engine ----------------------------------------------------------------------------------

WARNINGS_ONLY: Final = (
    '{"success": true, "manifest": {"errors": [], "warnings": '
    '[{"path": "author", "message": "No author", "code": null}]}, "contents": []}'
)


def _plugin(tmp_path: Path) -> Path:
    return write_files(tmp_path / "plugin", {".claude-plugin/plugin.json": '{"name": "demo"}'})


def _context(tmp_path: Path, fake: Path, *, validate: bool = True) -> LintContext:
    return LintContext(
        select=("SK-EXT-001",) if validate else ("SK-PLG-001",),
        claude_validate=validate,
        claude_bin=os.fspath(fake),
        clock=FixedClock(CLOCK_MS),
        cwd=tmp_path,
    )


def test_the_findings_of_the_tool_are_findings_of_the_rule_at_the_shown_path(
    tmp_path: Path,
) -> None:
    root = _plugin(tmp_path)
    fake = install_fake(
        tmp_path / "bin", validate=PRINT_ANSWER_AND_FAIL, answer=canned("bad", root)
    )
    report = lint_paths([root], _context(tmp_path, fake))
    (result,) = report.skills
    assert (result.scope, result.path) == ("plugin", "plugin")
    assert [(item.severity, item.file, item.blocking) for item in result.findings] == [
        ("error", "plugin/.claude-plugin/plugin.json", True),
        ("error", "plugin/.claude-plugin/plugin.json", True),
        ("warn", "plugin/.claude-plugin/plugin.json", False),
        ("error", "plugin/commands/old.md", True),
        ("warn", "plugin/skills/nofm/SKILL.md", False),
    ]
    assert {item.source for item in result.findings} == {"claude-plugin-validate"}
    assert {item.rule_id for item in result.findings} == {"SK-EXT-001"}
    assert check_of(result, "SK-EXT-001").status == "fail"
    assert (result.summary.errors, result.summary.warnings, result.summary.gate) == (3, 2, "fail")
    assert exit_code(report, "blocking") == 1


def test_a_clean_validation_passes_the_rule_and_the_gate(tmp_path: Path) -> None:
    root = _plugin(tmp_path)
    fake = install_fake(tmp_path / "bin", answer=canned("ok", root))
    report = lint_paths([root], _context(tmp_path, fake))
    (result,) = report.skills
    assert check_of(result, "SK-EXT-001").status == "pass"
    assert result.findings == ()
    assert (report.coverage, exit_code(report, "blocking")) == ("complete", 0)


def test_a_validation_with_only_warnings_does_not_fail_the_gate(tmp_path: Path) -> None:
    root = _plugin(tmp_path)
    fake = install_fake(tmp_path / "bin", answer=WARNINGS_ONLY)
    report = lint_paths([root], _context(tmp_path, fake))
    (result,) = report.skills
    assert check_of(result, "SK-EXT-001").status == "fail"
    assert [(item.severity, item.blocking) for item in result.findings] == [("warn", False)]
    assert (result.summary.gate, result.summary.blocking) == ("pass", 0)
    assert exit_code(report, "blocking") == 0
    assert exit_code(report, "warn") == 1


@pytest.mark.parametrize(
    "shell",
    [exits_with(2), "echo not json\nexit 0", "exit 0"],
    ids=["status", "garbage", "empty"],
)
def test_an_adapter_that_cannot_run_leaves_the_rule_skipped_and_the_run_clean(
    tmp_path: Path, shell: str
) -> None:
    root = _plugin(tmp_path)
    fake = install_fake(tmp_path / "bin", validate=shell, answer=canned("ok", root))
    report = lint_paths([root], _context(tmp_path, fake))
    (result,) = report.skills
    assert check_of(result, "SK-EXT-001").status == "skipped"
    assert result.findings == ()
    assert result.internal_errors == ()
    assert (report.coverage, report.internal_errors) == ("complete", ())
    assert (result.summary.gate, exit_code(report, "blocking")) == ("pass", 0)


def test_a_missing_program_leaves_the_rule_skipped_and_the_run_clean(tmp_path: Path) -> None:
    root = _plugin(tmp_path)
    report = lint_paths([root], _context(tmp_path, tmp_path / "nowhere"))
    (result,) = report.skills
    assert check_of(result, "SK-EXT-001").status == "skipped"
    assert (report.coverage, exit_code(report, "blocking")) == ("complete", 0)


def test_a_run_that_does_not_ask_for_the_validation_starts_no_process(tmp_path: Path) -> None:
    root = _plugin(tmp_path)
    fake = install_fake(tmp_path / "bin", answer=canned("bad", root))
    lint_paths([root], _context(tmp_path, fake, validate=False))
    assert calls(fake) == ()


def test_each_plugin_root_gets_its_own_validate_call_with_its_own_path(tmp_path: Path) -> None:
    first = write_files(tmp_path / "one", {".claude-plugin/plugin.json": "{}"})
    second = write_files(tmp_path / "two", {".claude-plugin/plugin.json": "{}"})
    fake = install_fake(tmp_path / "bin", answer=canned("ok", first))
    lint_paths([first, second], _context(tmp_path, fake))
    validates = [call.args for call in calls(fake) if call.args[:2] == ("plugin", "validate")]
    assert validates == [
        ("plugin", "validate", os.fspath(first), "--json"),
        ("plugin", "validate", os.fspath(second), "--json"),
    ]


@pytest.mark.parametrize("timeout", [0.0, -1.0, -0.001])
def test_a_version_timeout_that_is_not_positive_is_refused(tmp_path: Path, timeout: float) -> None:
    fake = install_fake(tmp_path / "bin")
    with pytest.raises(ValueError, match="timeout_s must be positive"):
        claude_version(os.fspath(fake), timeout_s=timeout)
    assert calls(fake) == ()
