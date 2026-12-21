"""S05 pipeline M3, unit U7: `dash build` through the Typer runner, on the T5 database.

The app is driven as it is (`yakiire.dash.cli.dash_app`, which is not registered in the root CLI):
the one-command group must keep `build` as a sub-command, the group help is the pinned sentence,
the stdout line and the exit codes follow R10, a refusal leaves the disk exactly as it was, and
`_now` is patched (a function of the module, not code under test) so two builds can be compared
byte for byte.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

import pytest
import typer.main
from typer.testing import CliRunner

from tests.dash import build_support as bs
from tests.dash import support
from yakiire.dash import cli
from yakiire.dash.cli import dash_app

GROUP_HELP: Final[str] = "A local dashboard over the telemetry pipeline."
MISSING_DB_HINT: Final[str] = "(nothing collected yet: run `yakiire telemetry ingest` and `rollup`)"
SUMMARY_TEXT: Final[str] = "built 4 pages (2 skills, 0 skipped, 0 removed) in "
EXIT_OK: Final[int] = 0
EXIT_RUNTIME: Final[int] = 1
EXIT_USAGE: Final[int] = 2

runner = CliRunner()

# A help or usage text read by a test must not depend on the machine: CI forces colour, and Rich
# then splits an option such as --out between escape codes. Unset the variables that force it.
PLAIN_HELP_ENV: Final[dict[str, str | None]] = {
    "COLUMNS": "200",
    "NO_COLOR": "1",
    "TERM": "dumb",
    "CI": None,
    "GITHUB_ACTIONS": None,
    "FORCE_COLOR": None,
    "PY_COLORS": None,
    "TERMINAL_WIDTH": None,
}


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "_now", lambda: bs.NOW)


def _home_with_t5(root: Path, name: str = "home") -> Path:
    home = root / name
    home.mkdir()
    support.make_db(home)[1].close()
    return home


def _invoke(*args: str) -> tuple[int, str, str]:
    result = runner.invoke(dash_app, list(args), env=dict(PLAIN_HELP_ENV))
    return result.exit_code, result.stdout, result.stderr


def _words(text: str) -> str:
    return " ".join(text.split())


@contextmanager
def _unwritable(folder: Path) -> Iterator[None]:
    folder.mkdir()
    folder.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        yield
    finally:
        folder.chmod(stat.S_IRWXU)


# --- the group: one command, the pinned help ----------------------------------------------------


def test_build_is_a_sub_command_of_the_group_and_the_only_one() -> None:
    commands = getattr(typer.main.get_command(dash_app), "commands", None)
    assert isinstance(commands, dict), "the callback is gone: Typer collapsed the app"
    assert sorted(commands) == ["build"]


def test_group_help_is_the_pinned_sentence_and_lists_build() -> None:
    code, out, err = _invoke("--help")
    assert (code, err) == (EXIT_OK, "")
    assert GROUP_HELP in _words(out)
    assert "build" in out


def test_build_help_lists_out_and_home_and_not_the_group_sentence() -> None:
    code, out, _err = _invoke("build", "--help")
    assert code == EXIT_OK
    assert "--out" in out and "--home" in out
    assert GROUP_HELP not in _words(out)


def test_there_is_no_serve_command() -> None:
    code, out, err = _invoke("serve")
    assert code == EXIT_USAGE
    assert out == ""
    assert "serve" in err


def test_no_arguments_print_the_help() -> None:
    code, out, _err = _invoke()
    assert GROUP_HELP in _words(out)
    assert code in (EXIT_OK, EXIT_USAGE)


# --- a build ------------------------------------------------------------------------------------


def test_build_writes_the_site_and_prints_one_summary_line(tmp_path: Path) -> None:
    home = _home_with_t5(tmp_path)
    out = tmp_path / "site"
    code, stdout, stderr = _invoke("build", "--out", str(out), "--home", str(home))
    assert (code, stderr) == (EXIT_OK, "")
    assert stdout == f"{SUMMARY_TEXT}{out}\n"
    assert bs.layout(out) == bs.T5_LAYOUT


def test_the_home_option_is_honoured_over_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home_with_t5(tmp_path)
    empty = tmp_path / "empty-home"
    empty.mkdir()
    monkeypatch.setenv("YAKIIRE_HOME", str(empty))
    out = tmp_path / "site"
    refused, _stdout, _stderr = _invoke("build", "--out", str(out))
    assert refused == EXIT_USAGE
    built, _stdout, _stderr = _invoke("build", "--out", str(out), "--home", str(home))
    assert built == EXIT_OK
    assert bs.layout(out) == bs.T5_LAYOUT


def test_the_environment_home_is_used_without_the_option(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home_with_t5(tmp_path)
    monkeypatch.setenv("YAKIIRE_HOME", str(home))
    out = tmp_path / "site"
    code, stdout, _stderr = _invoke("build", "--out", str(out))
    assert code == EXIT_OK
    assert stdout.startswith("built 4 pages")


def test_building_twice_gives_identical_files(tmp_path: Path) -> None:
    home = _home_with_t5(tmp_path)
    out = tmp_path / "site"
    args = ("build", "--out", str(out), "--home", str(home))
    assert _invoke(*args)[0] == EXIT_OK
    first = bs.contents(out)
    code, stdout, _stderr = _invoke(*args)
    assert code == EXIT_OK
    assert stdout == f"{SUMMARY_TEXT}{out}\n"
    assert bs.contents(out) == first
    assert sorted(first) == bs.T5_LAYOUT


def test_a_database_without_write_permission_is_built_from_and_left_as_it_was(
    tmp_path: Path,
) -> None:
    home = _home_with_t5(tmp_path)
    db = home / "yakiire.db"
    db.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    before = bs.snapshot(home)["yakiire.db"]
    code, _stdout, stderr = _invoke("build", "--out", str(tmp_path / "site"), "--home", str(home))
    assert (code, stderr) == (EXIT_OK, "")
    after = bs.snapshot(home)["yakiire.db"]
    assert after == before


def test_the_summary_shows_a_hostile_out_name_as_visible_escapes(tmp_path: Path) -> None:
    home = _home_with_t5(tmp_path)
    out = tmp_path / "site\x1b[31m\x07red"
    code, stdout, _stderr = _invoke("build", "--out", str(out), "--home", str(home))
    assert code == EXIT_OK
    assert "\x1b" not in stdout and "\x07" not in stdout
    assert "site\\x1b[31m\\x07red" in stdout


# --- what is refused ----------------------------------------------------------------------------


def test_a_missing_database_is_refused_and_nothing_is_created(tmp_path: Path) -> None:
    home = tmp_path / "never-made"
    out = tmp_path / "site"
    before = bs.snapshot(tmp_path, dir_times=True)
    code, stdout, stderr = _invoke("build", "--out", str(out), "--home", str(home))
    assert (code, stdout) == (EXIT_USAGE, "")
    assert f"no telemetry database at {home / 'yakiire.db'} {MISSING_DB_HINT}" in stderr
    assert bs.snapshot(tmp_path, dir_times=True) == before
    assert not out.exists() and not home.exists()


def test_a_missing_database_in_an_existing_home_leaves_the_home_untouched(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    out = tmp_path / "site"
    before = bs.snapshot(tmp_path, dir_times=True)
    code, stdout, _stderr = _invoke("build", "--out", str(out), "--home", str(home))
    assert (code, stdout) == (EXIT_USAGE, "")
    assert bs.snapshot(tmp_path, dir_times=True) == before


def test_the_missing_database_message_shows_a_hostile_home_escaped(tmp_path: Path) -> None:
    home = tmp_path / "home\x1b[2J"
    code, stdout, stderr = _invoke("build", "--out", str(tmp_path / "site"), "--home", str(home))
    assert (code, stdout) == (EXIT_USAGE, "")
    assert "\x1b" not in stderr
    assert "home\\x1b[2J" in stderr


def test_a_missing_out_option_is_a_usage_error(tmp_path: Path) -> None:
    home = _home_with_t5(tmp_path)
    code, stdout, stderr = _invoke("build", "--home", str(home))
    assert (code, stdout) == (EXIT_USAGE, "")
    assert "--out" in stderr


def test_an_empty_home_option_is_a_usage_error(tmp_path: Path) -> None:
    code, stdout, stderr = _invoke("build", "--out", str(tmp_path / "site"), "--home", "")
    assert (code, stdout) == (EXIT_USAGE, "")
    assert "--home" in stderr


def test_a_foreign_folder_is_refused_and_left_as_it_was(tmp_path: Path) -> None:
    home = _home_with_t5(tmp_path)
    out = tmp_path / "foreign"
    out.mkdir()
    (out / "README.txt").write_text("not ours", encoding="utf-8")
    before = bs.snapshot(out, dir_times=True)
    code, stdout, stderr = _invoke("build", "--out", str(out), "--home", str(home))
    assert (code, stdout) == (EXIT_USAGE, "")
    assert "refusing --out" in stderr
    assert bs.snapshot(out, dir_times=True) == before


def test_a_symbolic_link_as_out_is_refused(tmp_path: Path) -> None:
    home = _home_with_t5(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target)
    code, stdout, stderr = _invoke("build", "--out", str(link), "--home", str(home))
    assert (code, stdout) == (EXIT_USAGE, "")
    assert "symbolic link" in stderr
    assert os.listdir(target) == []


def test_a_file_as_out_is_refused(tmp_path: Path) -> None:
    home = _home_with_t5(tmp_path)
    out = tmp_path / "file"
    out.write_text("x", encoding="utf-8")
    code, stdout, _stderr = _invoke("build", "--out", str(out), "--home", str(home))
    assert (code, stdout) == (EXIT_USAGE, "")
    assert out.read_text(encoding="utf-8") == "x"


def test_a_missing_parent_folder_is_refused(tmp_path: Path) -> None:
    home = _home_with_t5(tmp_path)
    out = tmp_path / "no-parent" / "site"
    code, stdout, stderr = _invoke("build", "--out", str(out), "--home", str(home))
    assert (code, stdout) == (EXIT_USAGE, "")
    assert "parent folder does not exist" in stderr
    assert not (tmp_path / "no-parent").exists()


def test_an_operating_system_error_is_exit_one_with_the_reason_and_the_file(
    tmp_path: Path,
) -> None:
    home = _home_with_t5(tmp_path)
    parent = tmp_path / "read-only"
    out = parent / "site"
    with _unwritable(parent):
        code, stdout, stderr = _invoke("build", "--out", str(out), "--home", str(home))
    assert (code, stdout) == (EXIT_RUNTIME, "")
    assert stderr.startswith("cannot build the dashboard: ")
    assert "Permission denied" in stderr
    assert f"({out})" in stderr
    assert not out.exists()


def test_any_other_exception_propagates_to_main(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home_with_t5(tmp_path)
    boom: Callable[..., object] = _raise_runtime
    monkeypatch.setattr(cli, "build_site", boom)
    result = runner.invoke(
        dash_app, ["build", "--out", str(tmp_path / "site"), "--home", str(home)]
    )
    assert isinstance(result.exception, RuntimeError), "another exception must reach main()"
    assert result.exit_code == EXIT_RUNTIME


def _raise_runtime(*_args: object, **_kwargs: object) -> object:
    raise RuntimeError("unexpected")
