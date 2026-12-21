"""S05 pipeline M3, unit U8: the plumbing of `cli_pipeline` that every later command shares.

`paths`, `now_utc` and `today_utc`, `emit_json`, `open_readonly` and the `mapped_errors` table of
R10. The module functions are called directly; typed failures are caught as `typer.Exit` and the
stderr text is read with `capsys` (stdout must stay empty on every failure).
"""

from __future__ import annotations

import calendar
import dataclasses
import errno
import json
import re
import sqlite3
from pathlib import Path
from typing import Final

import pytest
import typer

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from yakiire.core.config import db_path
from yakiire.core.errors import ConfigError
from yakiire.core.safeio import UnsafeFile
from yakiire.telemetry import cli_pipeline as cp
from yakiire.telemetry.drain import STATE_FILE_NAME
from yakiire.telemetry.pipeline_types import OtlpDecodeError, StoreBusy, TelemetryError
from yakiire.telemetry.pseudonym import KEY_FILE_NAME

EXIT_RUNTIME: Final[int] = 1
EXIT_USAGE: Final[int] = 2
NOW_SHAPE_PATTERN: Final[re.Pattern[str]] = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z")
DAY_SHAPE_PATTERN: Final[re.Pattern[str]] = re.compile(r"\d{4}-\d\d-\d\d")
ESCAPE: Final[str] = "\x1b"
FIXED_MS: Final[int] = calendar.timegm((2026, 12, 22, 3, 4, 5, 0, 0, 0)) * 1000 + 678


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


class _FrozenClock:
    def now_ms(self) -> int:
        return FIXED_MS


def _exit_of(error: BaseException, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    """Raise `error` inside `mapped_errors`; the exit code and stderr, with stdout checked empty."""
    with pytest.raises(typer.Exit) as raised, cp.mapped_errors("read the thing"):
        raise error
    captured = capsys.readouterr()
    assert captured.out == ""
    return raised.value.exit_code, captured.err


# --- paths ------------------------------------------------------------------------------------


def test_paths_follow_the_documented_layout_and_create_nothing(tmp_path: Path) -> None:
    home = tmp_path / "state-folder"
    where = cp.paths(home)
    telemetry = home / "telemetry"
    assert where.home == home
    assert where.db == db_path(home)
    assert where.telemetry_dir == telemetry
    assert where.spool_dir == telemetry / "spool"
    assert where.drain_state == telemetry / STATE_FILE_NAME
    assert where.token_file == telemetry / "collector.token"
    assert where.key_file == telemetry / KEY_FILE_NAME
    assert not home.exists()


def test_paths_without_a_home_follow_yakiire_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "from-env"))
    assert cp.paths(None).home == tmp_path / "from-env"


def test_paths_are_frozen(tmp_path: Path) -> None:
    where = cp.paths(tmp_path)
    for field in dataclasses.fields(where):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(where, field.name, tmp_path)


# --- the clock and JSON ------------------------------------------------------------------------


def test_now_and_today_follow_the_system_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cp, "SystemClock", _FrozenClock)
    assert cp.now_utc() == "2026-12-22T03:04:05.678Z"
    assert cp.today_utc() == "2026-12-22"


def test_now_and_today_have_the_documented_shape() -> None:
    assert NOW_SHAPE_PATTERN.fullmatch(cp.now_utc())
    assert DAY_SHAPE_PATTERN.fullmatch(cp.today_utc())


def test_emit_json_sorts_keys_indents_by_two_and_ends_with_one_newline(
    capsys: pytest.CaptureFixture[str],
) -> None:
    value = {"b": 1, "a": [1, 2], "name": "caf\u00e9"}
    cp.emit_json(value)
    out = capsys.readouterr().out
    assert json.loads(out) == value
    assert out.index('"a"') < out.index('"b"')
    assert '\n  "a": [\n    1,' in out
    assert out.endswith("}\n")
    assert "\u00e9" not in out


def test_emit_json_refuses_not_a_number() -> None:
    with pytest.raises(ValueError, match="Out of range"):
        cp.emit_json({"x": float("nan")})


# --- open_readonly --------------------------------------------------------------------------------


def test_open_readonly_without_a_database_exits_2_and_creates_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / f"h{ESCAPE}[31m"
    before = cs.tree(tmp_path)
    with pytest.raises(typer.Exit) as raised:
        cp.open_readonly(cp.paths(home))
    captured = capsys.readouterr()
    assert raised.value.exit_code == EXIT_USAGE
    assert captured.out == ""
    assert captured.err.startswith("no telemetry database at ")
    assert ESCAPE not in captured.err
    assert cs.tree(tmp_path) == before


def test_open_readonly_returns_a_connection_that_cannot_write(tmp_path: Path) -> None:
    home = cs.t5_home(tmp_path)
    conn = cp.open_readonly(cp.paths(home))
    try:
        assert conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0] > 0
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("CREATE TABLE intruder (a)")
    finally:
        conn.close()


# --- mapped_errors ----------------------------------------------------------------------------


def test_an_os_error_is_exit_1_with_the_action_reason_and_file(
    capsys: pytest.CaptureFixture[str],
) -> None:
    error = FileNotFoundError(errno.ENOENT, "No such file or directory", "dir/file")
    assert _exit_of(error, capsys) == (
        EXIT_RUNTIME,
        "cannot read the thing: No such file or directory (dir/file)\n",
    )


def test_an_os_error_file_name_is_shown_escaped(capsys: pytest.CaptureFixture[str]) -> None:
    error = FileNotFoundError(errno.ENOENT, "No such file or directory", f"a{ESCAPE}b")
    code, message = _exit_of(error, capsys)
    assert code == EXIT_RUNTIME
    assert ESCAPE not in message
    assert message.startswith("cannot read the thing: No such file or directory (a")


def test_an_os_error_without_a_file_or_reason_still_says_what_failed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert _exit_of(OSError(errno.EIO, "Input/output error"), capsys) == (
        EXIT_RUNTIME,
        "cannot read the thing: Input/output error\n",
    )
    assert _exit_of(OSError("boom"), capsys) == (EXIT_RUNTIME, "cannot read the thing: OSError\n")


def test_a_busy_store_is_exit_1_with_the_retry_text(capsys: pytest.CaptureFixture[str]) -> None:
    error = StoreBusy("the telemetry database is busy, retry after 2 seconds")
    assert _exit_of(error, capsys) == (
        EXIT_RUNTIME,
        "the database is busy: retry in a moment\n",
    )


def test_telemetry_errors_are_exit_1_and_their_text_is_escaped(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for error in (OtlpDecodeError(400, f"bad body {ESCAPE}"), TelemetryError(f"plain {ESCAPE}")):
        code, message = _exit_of(error, capsys)
        assert code == EXIT_RUNTIME
        assert message.startswith(("bad body", "plain"))
        assert ESCAPE not in message


def test_config_and_unsafe_file_errors_are_exit_2(capsys: pytest.CaptureFixture[str]) -> None:
    code, message = _exit_of(ConfigError(f"bad {ESCAPE} setting"), capsys)
    assert code == EXIT_USAGE
    assert message.startswith("bad ")
    assert ESCAPE not in message
    unsafe = UnsafeFile("symlink", f"p{ESCAPE}q")
    assert _exit_of(unsafe, capsys) == (EXIT_USAGE, f"{unsafe}\n")


def test_other_errors_and_typer_exits_pass_through(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ValueError, match="plain"), cp.mapped_errors("read the thing"):
        raise ValueError("plain")
    with pytest.raises(typer.Exit) as raised, cp.mapped_errors("read the thing"):
        raise typer.Exit(5)
    assert raised.value.exit_code == 5
    with cp.mapped_errors("read the thing"):
        pass
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")
