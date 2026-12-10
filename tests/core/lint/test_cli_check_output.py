"""`yakiire lint check --output FILE`: the report in a private file, standard output left empty.

The file is written atomically through `safeio.write_private_file` (mode 0600, a link or a folder
as the destination refused) and holds exactly the document that standard output would have held,
with a newline at its end. Standard error says where it went (`note: report written to <path>`)
after any other note.
"""

import os
import stat
from pathlib import Path

import pytest

from tests.core.lint.cli_helpers import (
    BAD_COLON_LINES,
    SPEC,
    bad_colon,
    good_skill,
    lint,
    plain,
)
from tests.core.lint.jsonview import parse, skills_of
from tests.support.paths import REPO_ROOT

PLUG = "tests/fixtures/skills/plug-skill"


@pytest.fixture
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_the_text_report_goes_to_the_file_and_standard_output_stays_empty(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", *SPEC, "--output", "report.txt")
    assert result.exit_code == 1
    assert result.stdout == ""
    assert result.stderr.strip() == "note: report written to report.txt"
    assert (in_tmp / "report.txt").read_text(encoding="utf-8") == "\n".join(BAD_COLON_LINES) + "\n"


def test_the_json_report_goes_to_the_file_as_it_would_to_standard_output(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    shown = lint("check", "bad-colon", *SPEC, "--format", "json")
    written = lint("check", "bad-colon", *SPEC, "--format", "json", "--output", "report.json")
    assert written.exit_code == shown.exit_code == 1
    body = parse((in_tmp / "report.json").read_text(encoding="utf-8"))
    assert skills_of(body) == skills_of(parse(shown.stdout))
    assert (in_tmp / "report.json").read_text(encoding="utf-8").endswith("}\n")


def test_the_file_is_private_to_its_owner(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    lint("check", "bad-colon", *SPEC, "--output", "report.txt")
    assert _mode(in_tmp / "report.txt") == 0o600


def test_a_passing_run_writes_its_file_too(in_tmp: Path) -> None:
    good_skill(in_tmp)
    result = lint("check", "checking-api-health", "--output", "report.txt")
    assert result.exit_code == 0 and result.stdout == ""
    assert (in_tmp / "report.txt").read_text(encoding="utf-8") == (
        "1 skill, 0 errors, 0 warnings, 0 infos; blocking 0; gate PASS (tier domain)\n"
    )


def test_an_existing_file_is_replaced_and_made_private(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    old = in_tmp / "report.txt"
    old.write_text("old text that must go\n", encoding="utf-8")
    old.chmod(0o644)
    lint("check", "bad-colon", *SPEC, "--output", "report.txt")
    assert "old text" not in old.read_text(encoding="utf-8")
    assert _mode(old) == 0o600


def test_no_temporary_file_is_left_beside_the_report(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    (in_tmp / "out").mkdir()
    lint("check", "bad-colon", *SPEC, "--output", "out/report.txt")
    assert [item.name for item in (in_tmp / "out").iterdir()] == ["report.txt"]


def test_a_cut_note_comes_before_the_note_about_the_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(REPO_ROOT)
    target = tmp_path / "plug.txt"
    result = lint("check", PLUG, "--max-findings", "1", "--output", os.fspath(target))
    notes = result.stderr.strip().splitlines()
    assert notes == [
        "note: showing the first 1 of 3 findings (--max-findings 1); "
        "the summary counts all of them",
        f"note: report written to {target}",
    ]
    assert len(target.read_text(encoding="utf-8").splitlines()) == 2


def test_a_destination_that_is_a_link_is_refused_and_the_target_is_left_alone(
    in_tmp: Path,
) -> None:
    bad_colon(in_tmp)
    precious = in_tmp / "precious.txt"
    precious.write_text("keep me\n", encoding="utf-8")
    os.symlink(precious, in_tmp / "report.txt")
    result = lint("check", "bad-colon", *SPEC, "--output", "report.txt")
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr.startswith("error: report.txt: a symbolic link, which is not followed")
    assert precious.read_text(encoding="utf-8") == "keep me\n"


def test_a_destination_that_is_a_folder_is_refused(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    (in_tmp / "report.txt").mkdir()
    result = lint("check", "bad-colon", *SPEC, "--output", "report.txt")
    assert result.exit_code == 2
    assert result.stderr.strip() == "error: report.txt: not a regular file"


def test_a_destination_in_a_folder_that_does_not_exist_is_a_usage_error(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", *SPEC, "--output", "no/such/folder/report.txt")
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr.strip() == (
        "error: cannot write no/such/folder/report.txt: No such file or directory"
    )
    assert not (in_tmp / "no").exists()


def test_a_run_that_ends_in_a_usage_error_writes_no_file(in_tmp: Path) -> None:
    result = lint("check", "nowhere", "--output", "report.txt")
    assert result.exit_code == 2
    assert not (in_tmp / "report.txt").exists()


def test_the_name_of_the_file_in_the_note_is_shown_escaped(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", *SPEC, "--output", "re\x1b[2Jport.txt")
    assert result.stderr.strip() == "note: report written to re\\x1b[2Jport.txt"
    assert "\x1b" not in result.stderr
    assert (in_tmp / "re\x1b[2Jport.txt").exists()


def test_without_the_flag_nothing_is_written_anywhere(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    before = sorted(item.name for item in in_tmp.rglob("*"))
    lint("check", "bad-colon", *SPEC)
    lint("check", "bad-colon", *SPEC, "--json")
    assert sorted(item.name for item in in_tmp.rglob("*")) == before


def test_the_usage_error_text_names_the_flag(in_tmp: Path) -> None:
    result = lint("check", "bad-colon", *SPEC, "--output")
    assert result.exit_code == 2
    assert "--output" in plain(result.stderr)


def test_the_name_of_a_file_that_cannot_be_written_is_shown_escaped(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", *SPEC, "--output", "no\x1b[2J/report.txt")
    assert result.exit_code == 2 and "\x1b" not in result.stderr
    assert result.stderr.strip() == (
        "error: cannot write no\\x1b[2J/report.txt: No such file or directory"
    )
