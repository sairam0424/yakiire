"""Three edges of the lint commands that the command line tests did not reach.

The usage line of a command that takes paths names its argument `PATH...`; a rule id that only
begins with the letters SCAN is not a scan rule (the hint to `yakiire scan explain` is for the ids
that start with `SCAN-`); and `rules`, `explain` and `stages` hand their exit code (0) back to the
caller, which the Typer wrapper would hide, since `Exit(None)` is also 0.
"""

from pathlib import Path

import pytest

from tests.core.lint.cli_helpers import good_skill, lint, plain
from yakiire.cli_common import OutputFormat
from yakiire.core.lint.commands import run_explain, run_rules, run_stages
from yakiire.core.skillfmt.errors import UsageError


@pytest.mark.parametrize("command", ["check", "stages"])
def test_the_usage_line_names_the_paths_as_path_with_three_dots(command: str) -> None:
    shown = plain(lint(command, "--help").stdout)
    assert f"lint {command} [OPTIONS] {{PATH...}}..." in shown


@pytest.mark.parametrize("name", ["SCANNER-1", "SCAN", "scan", "SCANS-EXEC-001"])
def test_an_id_that_only_begins_with_scan_has_no_hint(name: str) -> None:
    result = lint("explain", name)
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr.strip() == f"error: unknown rule '{name}'"


def test_explain_with_an_id_that_begins_with_scan_and_a_hyphen_says_where_to_look() -> None:
    with pytest.raises(UsageError, match=r"run yakiire scan explain SCAN-X$"):
        run_explain("SCAN-X")


def test_rules_hands_back_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_rules(None, OutputFormat.TEXT) == 0
    assert capsys.readouterr().out != ""


def test_explain_hands_back_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_explain("SK-WF-003") == 0
    assert capsys.readouterr().out.startswith("SK-WF-003  ")


@pytest.mark.parametrize("fmt", [OutputFormat.TEXT, OutputFormat.JSON])
def test_stages_hands_back_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fmt: OutputFormat
) -> None:
    skill = good_skill(tmp_path)
    assert run_stages((skill,), fmt) == 0
    assert "checking-api-health" in capsys.readouterr().out
