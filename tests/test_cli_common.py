"""`--format text|json` and the boolean `--json` shorthand, declared once for every command.

A small probe command stands in for `lint check` and `scan skill`: it prints which format
`resolve_format` chose, so the tests see exactly what a real command would act on.
"""

import re

import pytest
import typer
from typer.testing import CliRunner

from yakiire.cli_common import FormatOption, JsonOption, OutputFormat, resolve_format

runner = CliRunner()

ANSI_CODES = re.compile(r"\x1b\[[0-9;]*m")  # typer colours its output when GITHUB_ACTIONS is set

probe = typer.Typer()


@probe.command()
def show(fmt: FormatOption = None, as_json: JsonOption = False) -> None:
    typer.echo(resolve_format(fmt, as_json).value)


def _plain(text: str) -> str:
    return " ".join(ANSI_CODES.sub("", text).replace("│", " ").split())


def test_output_format_has_exactly_the_two_values_the_spec_names() -> None:
    assert [member.value for member in OutputFormat] == ["text", "json"]
    assert OutputFormat("json") is OutputFormat.JSON
    assert str(OutputFormat.TEXT) == "text"


def test_no_flag_means_text() -> None:
    result = runner.invoke(probe, [])
    assert result.exit_code == 0 and result.stdout.strip() == "text"


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["--format", "text"], "text"),
        (["--format", "json"], "json"),
        (["--json"], "json"),
        (["--json", "--format", "json"], "json"),
        (["--format", "json", "--json"], "json"),
    ],
)
def test_the_flags_choose_the_format(args: list[str], expected: str) -> None:
    result = runner.invoke(probe, args)
    assert result.exit_code == 0, result.output
    assert result.stdout.strip() == expected


def test_json_together_with_format_text_is_a_usage_error_naming_both_flags() -> None:
    result = runner.invoke(probe, ["--json", "--format", "text"])
    assert result.exit_code == 2
    shown = _plain(result.output)
    assert "--json" in shown and "--format" in shown
    assert result.stdout.strip() == ""


def test_an_unknown_format_is_a_usage_error_that_lists_the_choices() -> None:
    result = runner.invoke(probe, ["--format", "xml"])
    assert result.exit_code == 2
    shown = _plain(result.output)
    assert "text" in shown and "json" in shown


def test_json_is_a_flag_and_never_takes_a_value() -> None:
    """`--json out.json` is not accepted anywhere (CLI.md D-X-12): the path is an extra argument."""
    result = runner.invoke(probe, ["--json", "out.json"])
    assert result.exit_code == 2
    assert result.stdout.strip() == ""


def test_the_help_names_both_spellings() -> None:
    shown = _plain(runner.invoke(probe, ["--help"]).output)
    assert "--format" in shown and "--json" in shown
    assert "text|json" in shown or ("text" in shown and "json" in shown)


def test_resolve_format_raises_the_typer_usage_error_for_the_conflict() -> None:
    with pytest.raises(typer.BadParameter):
        resolve_format(OutputFormat.TEXT, True)
    assert resolve_format(None, False) is OutputFormat.TEXT
    assert resolve_format(None, True) is OutputFormat.JSON
    assert resolve_format(OutputFormat.JSON, False) is OutputFormat.JSON
    assert resolve_format(OutputFormat.JSON, True) is OutputFormat.JSON
    assert resolve_format(OutputFormat.TEXT, False) is OutputFormat.TEXT
