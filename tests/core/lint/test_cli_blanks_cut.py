"""The two classes of input every verifier round found a gap in, for the lint commands.

Blank-only text (one space, one tab, one newline) given as a rule id, a tag, a selection, a path
or a home folder, and text so long that an error must cut it. An unknown rule id or tag is shown
cut to 80 characters with an ellipsis (and one of exactly 80 whole), and always escaped.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.cli_helpers import bad_colon, lint
from yakiire.core.lint.rules.fields import SHOWN_LIMIT
from yakiire.core.terminal import printable

BLANKS: Final = [(" ", " "), ("\t", "\\t"), ("\n", "\\n"), ("  ", "  "), ("", "")]


@pytest.fixture
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.parametrize(("given", "shown"), BLANKS)
def test_a_blank_only_rule_id_is_an_unknown_rule_shown_as_it_is(given: str, shown: str) -> None:
    result = lint("explain", given)
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr.strip("\n") == f"error: unknown rule '{shown}'"


@pytest.mark.parametrize(("given", "shown"), BLANKS)
def test_a_blank_only_tag_is_an_unknown_tag_shown_as_it_is(given: str, shown: str) -> None:
    result = lint("rules", "--tag", given)
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr.startswith(f"error: unknown tag '{shown}'; the tags are @ours, ")


def test_the_limit_of_a_shown_rule_id_is_eighty_characters() -> None:
    assert SHOWN_LIMIT == 80


def test_a_rule_id_of_exactly_the_limit_is_shown_whole() -> None:
    name = "S" * SHOWN_LIMIT
    assert lint("explain", name).stderr.strip() == f"error: unknown rule '{name}'"


def test_a_rule_id_one_over_the_limit_is_cut_with_an_ellipsis() -> None:
    name = "S" * (SHOWN_LIMIT + 1)
    assert lint("explain", name).stderr.strip() == f"error: unknown rule '{'S' * SHOWN_LIMIT}...'"


def test_a_rule_id_of_thousands_of_characters_does_not_fill_the_message() -> None:
    result = lint("explain", "S" * 50_000)
    assert result.exit_code == 2 and len(result.stderr) < 200


def test_a_scan_rule_id_is_cut_in_both_places_of_the_message() -> None:
    name = "SCAN-" + "E" * 100
    shown = name[:SHOWN_LIMIT] + "..."
    assert lint("explain", name).stderr.strip() == (
        f"error: unknown rule '{shown}'; it looks like a scan rule: "
        f"run yakiire scan explain {shown}"
    )


def test_a_rule_id_is_cut_before_it_is_escaped() -> None:
    result = lint("explain", "\x1b" * (SHOWN_LIMIT + 5))
    assert result.stderr.strip() == f"error: unknown rule '{'\\x1b' * SHOWN_LIMIT}...'"


def test_a_tag_of_exactly_the_limit_is_shown_whole_and_one_over_is_cut() -> None:
    whole = "@" + "t" * (SHOWN_LIMIT - 1)
    assert f"unknown tag '{whole}';" in lint("rules", "--tag", whole).stderr
    cut = lint("rules", "--tag", whole + "t").stderr
    assert f"unknown tag '{whole}...';" in cut


def test_a_tag_of_thousands_of_characters_does_not_fill_the_message() -> None:
    assert len(lint("rules", "--tag", "@" + "t" * 50_000).stderr) < 300


@pytest.mark.parametrize("given", [" ", "\t", "\n", "  "])
def test_a_blank_only_selection_names_nothing(in_tmp: Path, given: str) -> None:
    """The words of this message are the engine's, which quotes the escaped token with repr."""
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", "--select", given)
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr.startswith(f"error: unknown rule id or prefix {printable(given)!r}")


@pytest.mark.parametrize("given", [" ", "\t", "\n", "  "])
def test_a_blank_only_ignore_names_nothing(in_tmp: Path, given: str) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", "--ignore", given)
    assert result.exit_code == 2
    assert result.stderr.startswith(f"error: unknown rule id for --ignore: {printable(given)!r}")


@pytest.mark.parametrize(("given", "shown"), [(" ", " "), ("\t", "\\t"), ("\n", "\\n")])
def test_a_blank_only_home_is_a_relative_home(in_tmp: Path, given: str, shown: str) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", "--record", "--home", given)
    assert result.exit_code == 2
    assert result.stderr.strip("\n") == f"error: --home must be an absolute path, got '{shown}'"


@pytest.mark.parametrize(("given", "shown"), [(" ", " "), ("\t", "\\t"), ("\n", "\\n")])
def test_a_blank_only_path_is_a_folder_that_does_not_exist(
    in_tmp: Path, given: str, shown: str
) -> None:
    result = lint("check", given)
    assert result.exit_code == 2
    assert result.stderr.strip("\n") == f"error: no such folder: {shown}"
    assert lint("stages", given).stderr.strip("\n") == f"error: no such folder: {shown}"


def test_a_blank_only_config_name_is_a_file_that_cannot_be_read(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", "--config", " ")
    assert result.exit_code == 2
    assert result.stderr.startswith("error: cannot read the config file  :")


def test_a_blank_only_output_name_is_a_file_with_that_name(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", "--output", " ")
    assert result.exit_code == 1 and result.stdout == ""
    assert (in_tmp / " ").is_file()
    assert result.stderr.strip("\n") == "note: report written to  "
