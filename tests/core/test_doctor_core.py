"""doctor_core: the three checks of the module `core`, read-only, and what they must never do.

ORACLES. The checks are designer proposals (OD13, OD14, OD18), pinned as such. The plan names
them: `core.home` is absent = skip, not a folder = fail, a bit for group or others = warn
(BUILD-SPEC 3.1: "state root; dirs 0700"), a relative `$YAKIIRE_HOME` a fail result and not an
abort; `core.config` is absent = pass "defaults apply", refused by `load_settings` = fail naming
file, dotted key and kind of value, writable by group or others = warn; `core.db` is absent = skip,
a regular non-link file whose first 16 bytes are `SQLite format 3` and a NUL = pass saying "header
ok; schema not checked in this version", anything else = fail. The 16 bytes are the SQLite magic
(a literal here, checked against a database that the real `sqlite3` writes). Every expected message
and mode is typed in this file, not produced by the code; the messages of `safeio` and `settings`
are those of the wave A modules.

WHY HEADER BYTES ONLY (OD14). A probe on sqlite 3.54.1 showed that `immutable=1` ignores the -wal
file (a healthy, live WAL database would read as broken) and that `mode=ro` creates the -shm and
-wal files. So `doctor` opens no database and imports no `sqlite3`; the tests build a WAL database
with a writer that stays open, and one whose -shm is gone, and show that nothing about them changes.
"""

import ast
import json
import os
import random
import shlex
import shutil
import sqlite3
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import write_skill
from tests.contracts.helpers_a_probe import (
    Audited,
    differences,
    run_audited_code,
    snapshot,
)
from tests.support.adversarial import run_cli
from tests.support.paths import SRC
from yakiire.core.doctor import (
    DoctorContext,
    Outcome,
    render_json,
    render_text,
    run_doctor,
)

CONFIG_NAME: Final = "config.yaml"
INSTALL_STATE_FILES: Final = (
    "state/install-state.json",
    "state/installed-skills.json",
    "state/sync-status.json",
)
DB_NAME: Final = "yakiire.db"
SQLITE_MAGIC: Final = b"SQLite format 3\x00"  # the SQLite file format, section "database header"
HEADER_OK: Final = "header ok; schema not checked in this version"
DEFAULTS_APPLY: Final = "no config.yaml; the defaults apply"
NO_FOLDER: Final = "no state folder to look in"
PRIVATE_DIR: Final = 0o700
PRIVATE_FILE: Final = 0o600
LIMIT_BYTES: Final = 262_144  # 256 KiB, inclusive (OD13)
LEAK: Final = "leak7d41"  # a value of a refused file that no report may repeat
VALID_CONFIG: Final = "scanner:\n  approve_without_tty: false\ndiscover:\n  servers: []\n"
CORE_SOURCE: Final = SRC / "yakiire" / "core" / "doctor_core.py"
FORBIDDEN_IMPORTS: Final = ("sqlite3", "subprocess", "socket", "shutil", "urllib", "http", "ctypes")
LANES: Final = ("yakiire.core.db", "yakiire.core.lint", "yakiire.security", "yakiire.telemetry")
NOT_A_FOLDER_HINT: Final = "move it away, or point --home or $YAKIIRE_HOME at a folder"
GIVE_ABSOLUTE_HINT: Final = "give an absolute path in --home or $YAKIIRE_HOME"
DB_FAIL_HINT: Final = (
    "yakiire does not repair it: restore a backup, or move it away so that a new one is created"
)

# --- helpers -----------------------------------------------------------------------------------


def _checks(
    home: Path | None = None, environ: Mapping[str, str] | None = None
) -> dict[str, Outcome]:
    """The three outcomes of `core` for the state folder `home` (or the one `environ` names) by
    their check id. The module is imported here, so a red run for a missing one counts failures,
    and the real environment never decides where the folder is."""
    from yakiire.core.doctor_core import run_checks

    outcomes = run_checks(DoctorContext(home=home, environ=environ))
    assert [outcome.check for outcome in outcomes] == ["home", "config", "db"]
    return {outcome.check: outcome for outcome in outcomes}


def _state(tmp_path: Path, name: str = "state") -> Path:
    home = tmp_path / name
    home.mkdir()
    home.chmod(PRIVATE_DIR)
    return home


def _config(home: Path, content: bytes | str, mode: int = PRIVATE_FILE) -> Path:
    path = home / CONFIG_NAME
    path.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
    path.chmod(mode)
    return path


def _plain_database(path: Path) -> None:
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("CREATE TABLE t (x INTEGER)")
        conn.execute("INSERT INTO t VALUES (1)")
        conn.commit()


@contextmanager
def _live_wal_database(path: Path) -> Iterator[sqlite3.Connection]:
    """A WAL database whose rows are all in the -wal file, with its writer still connected."""
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.execute("CREATE TABLE t (x INTEGER)")
        conn.executemany("INSERT INTO t VALUES (?)", [(n,) for n in range(50)])
        conn.commit()
        yield conn
    finally:
        conn.close()


def _row(outcome: Outcome) -> tuple[str, str]:
    return (outcome.status.value, outcome.message)


def _names(folder: Path) -> list[str]:
    return sorted(item.name for item in folder.iterdir())


# --- core.home ---------------------------------------------------------------------------------


def test_a_state_folder_that_is_not_there_yet_is_a_skip(tmp_path: Path) -> None:
    home = tmp_path / "state"
    assert _row(_checks(home)["home"]) == (
        "skip",
        f"no state folder at {home} yet; a command that records something creates it",
    )
    assert not home.exists()


@pytest.mark.parametrize("mode", [0o700, 0o500])
def test_a_state_folder_that_only_its_owner_can_use_passes(tmp_path: Path, mode: int) -> None:
    home = _state(tmp_path)
    home.chmod(mode)
    try:
        outcome = _checks(home)["home"]
    finally:
        home.chmod(PRIVATE_DIR)
    assert _row(outcome) == ("pass", f"{home} is a folder that only its owner can use")
    assert outcome.hint is None


@pytest.mark.parametrize(
    ("mode", "shown"),
    [
        (0o710, "0710"),
        (0o720, "0720"),
        (0o740, "0740"),
        (0o701, "0701"),
        (0o702, "0702"),
        (0o704, "0704"),
    ],
)
def test_a_bit_for_group_or_others_on_the_state_folder_is_a_warning(
    tmp_path: Path, mode: int, shown: str
) -> None:
    home = _state(tmp_path, "it's here")
    home.chmod(mode)
    try:
        outcome = _checks(home)["home"]
    finally:
        home.chmod(PRIVATE_DIR)
    assert _row(outcome) == ("warn", f"{home} can be used by group or others (mode {shown})")
    assert outcome.hint == f"it holds usage data; run: chmod 700 {shlex.quote(str(home))}"


def test_what_is_not_a_folder_is_a_fail_and_a_link_to_a_folder_is_followed(
    tmp_path: Path,
) -> None:
    dangling = tmp_path / "dangling"
    dangling.symlink_to(tmp_path / "nowhere")
    outcome = _checks(dangling)["home"]
    assert _row(outcome) == ("fail", f"{dangling} is a link that leads nowhere")
    assert outcome.hint == NOT_A_FOLDER_HINT
    (tmp_path / "file").write_text("x", encoding="utf-8")
    outcome = _checks(tmp_path / "file")["home"]
    assert _row(outcome) == ("fail", f"{tmp_path / 'file'} exists and is not a folder")
    assert outcome.hint == NOT_A_FOLDER_HINT
    real = _state(tmp_path, "real")
    link = tmp_path / "link"
    link.symlink_to(real)
    assert _row(_checks(link)["home"]) == (
        "pass",
        f"{link} is a folder that only its owner can use",
    )


def test_a_folder_below_a_file_cannot_be_there_and_is_a_fail(tmp_path: Path) -> None:
    (tmp_path / "plain").write_text("x", encoding="utf-8")
    home = tmp_path / "plain" / "state"
    checks = _checks(home)
    assert _row(checks["home"]) == ("fail", f"{home} cannot be looked at (NotADirectoryError)")
    assert _row(checks["config"]) == ("pass", DEFAULTS_APPLY)
    assert checks["db"].status.value == "skip"


@pytest.mark.skipif(os.geteuid() == 0, reason="root can look into a folder with no mode bits")
def test_a_folder_that_cannot_be_looked_into_is_a_fail_and_never_a_traceback(
    tmp_path: Path,
) -> None:
    guarded = tmp_path / "guarded"
    guarded.mkdir()
    home = guarded / "state"
    home.mkdir()
    guarded.chmod(0)
    try:
        checks = _checks(home)
    finally:
        guarded.chmod(PRIVATE_DIR)
    assert _row(checks["home"]) == ("fail", f"{home} cannot be looked at (PermissionError)")
    assert _row(checks["config"]) == (
        "fail",
        f"{home / CONFIG_NAME} cannot be looked at (PermissionError)",
    )
    assert _row(checks["db"]) == ("fail", f"{home / DB_NAME} cannot be looked at (PermissionError)")


# --- where the state folder is -----------------------------------------------------------------


def test_the_folder_is_the_home_option_then_yakiire_home_then_dot_yakiire(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    option, from_env, default = (_state(tmp_path, name) for name in ("o", "e", ".yakiire"))
    monkeypatch.setenv("HOME", str(tmp_path))
    both = {"YAKIIRE_HOME": str(from_env)}
    assert _checks(option, both)["home"].message.startswith(str(option))
    assert _checks(None, both)["home"].message.startswith(str(from_env))
    assert _checks(None, {})["home"].message.startswith(str(default))
    assert _checks(None, {"YAKIIRE_HOME": ""})["home"].message.startswith(str(default))


@pytest.mark.parametrize(
    ("home", "environ", "message"),
    [
        (
            None,
            {"YAKIIRE_HOME": "relative/dir"},
            "YAKIIRE_HOME must be an absolute path, got 'relative/dir'",
        ),
        (Path("rel"), {}, "the state folder must be an absolute path, got 'rel'"),
        (
            None,
            {"YAKIIRE_HOME": "~no_such_user_q7z/state"},
            "the home directory of the user cannot be worked out",
        ),
    ],
    ids=["relative-yakiire-home", "relative-home-option", "home-of-a-user-that-does-not-exist"],
)
def test_a_folder_that_cannot_be_worked_out_is_a_fail_result_and_the_others_skip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    home: Path | None,
    environ: dict[str, str],
    message: str,
) -> None:
    monkeypatch.chdir(tmp_path)  # a broken file in the working folder is not looked at
    (tmp_path / CONFIG_NAME).write_text("scanner: [broken\n", encoding="utf-8")
    checks = _checks(home, environ)
    assert _row(checks["home"]) == ("fail", message)
    assert checks["home"].hint == GIVE_ABSOLUTE_HINT
    assert _row(checks["config"]) == ("skip", NO_FOLDER)
    assert _row(checks["db"]) == ("skip", NO_FOLDER)


# --- core.config -------------------------------------------------------------------------------


def test_no_config_file_is_a_pass_and_a_valid_one_is_a_pass_naming_the_file(tmp_path: Path) -> None:
    home = _state(tmp_path)
    assert _row(_checks(home)["config"]) == ("pass", DEFAULTS_APPLY)
    assert _row(_checks(tmp_path / "missing")["config"]) == ("pass", DEFAULTS_APPLY)
    path = _config(home, VALID_CONFIG)
    outcome = _checks(home)["config"]
    assert _row(outcome) == ("pass", f"{path} is valid")
    assert outcome.hint is None


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (
            "scanner:\n  approve_without_tty: yes\n",
            "scanner.approve_without_tty: expected true or false, got text",
        ),
        (
            "scaner: {}\n",
            "scaner: unknown key; the keys here are discover, papercuts, signals, scanner, ablate",
        ),
        ("trace: {}\n", "trace: not supported in this version"),
        ("scanner: [unclosed\n  - {\n", None),
        (b"scanner: {}\n\x00\xff", "not valid UTF-8 text (or it contains a NUL byte)"),
        (b"#" * (LIMIT_BYTES + 1), "larger than 262144 bytes (256 KiB)"),
    ],
    ids=[
        "yes-for-a-switch",
        "typo-in-a-top-level-key",
        "trace-is-not-supported",
        "not-yaml",
        "nul-and-bad-utf8",
        "one-byte-over-the-limit",
    ],
)
def test_a_file_that_load_settings_refuses_is_a_fail_naming_the_file_and_the_key(
    tmp_path: Path, content: bytes | str, reason: str | None
) -> None:
    home = _state(tmp_path)
    path = _config(home, content)
    outcome = _checks(home)["config"]
    assert outcome.status.value == "fail"
    assert outcome.message.startswith(f"{path}: ")
    if reason is not None:
        assert outcome.message == f"{path}: {reason}"
    assert outcome.hint == "fix the file as described, or move it away to use the defaults"


def test_a_folder_a_link_and_a_pipe_named_config_yaml_are_fails_that_end_at_once(
    tmp_path: Path,
) -> None:
    refusals: dict[str, str] = {}
    for name, build in (
        ("folder", lambda path: path.mkdir()),
        ("pipe", os.mkfifo),
        ("link", lambda path: path.symlink_to(tmp_path / "target")),
    ):
        home = _state(tmp_path, name)
        (tmp_path / "target").write_text(VALID_CONFIG, encoding="utf-8")
        build(home / CONFIG_NAME)
        outcome = _checks(home)["config"]
        assert outcome.status.value == "fail", name
        refusals[name] = outcome.message.removeprefix(f"{home / CONFIG_NAME}: ")
    assert refusals == {
        "folder": "not a regular file",
        "pipe": "not a regular file",
        "link": "a symbolic link, which is not followed",
    }


def test_the_value_of_a_refused_file_is_in_no_message_and_no_rendering(tmp_path: Path) -> None:
    home = _state(tmp_path)
    _config(home, f"scanner:\n  approve_without_tty: {LEAK}\n")
    report = run_doctor(("core",), context=DoctorContext(home=home))
    assert LEAK not in repr(report) + render_text(report) + render_json(report)
    assert "scanner.approve_without_tty" in render_text(report)


@pytest.mark.parametrize("mode", [0o620, 0o602, 0o660, 0o666])
def test_a_config_file_that_group_or_others_can_write_is_a_warning(
    tmp_path: Path, mode: int
) -> None:
    home = _state(tmp_path, "it's here")  # a name that the shell needs quoted
    path = _config(home, VALID_CONFIG, mode)
    outcome = _checks(home)["config"]
    assert _row(outcome) == (
        "warn",
        f"{path} can be changed by group or others (mode {mode:04o})",
    )
    assert outcome.hint == (
        "it can switch on network use and weaken an approval gate; "
        f"run: chmod go-w {shlex.quote(str(path))}"
    )


@pytest.mark.parametrize("mode", [0o600, 0o644, 0o640, 0o604, 0o444])
def test_a_config_file_that_others_can_only_read_is_a_pass(tmp_path: Path, mode: int) -> None:
    home = _state(tmp_path)
    _config(home, VALID_CONFIG, mode)
    assert _checks(home)["config"].status.value == "pass"


@pytest.mark.parametrize("mode", [0o700, 0o710, 0o701, 0o711, 0o740, 0o741, 0o750, 0o751, 0o755])
def test_an_executable_bit_alone_does_not_make_a_config_file_a_warning(
    tmp_path: Path, mode: int
) -> None:
    """The warning is about who can WRITE the file (the write bits of the group and of others,
    0o022): an executable bit of the owner, the group or others changes nobody's right to change
    the file, so none of these modes may be reported as 'can be changed by group or others'."""
    home = _state(tmp_path)
    _config(home, VALID_CONFIG, mode)
    outcome = _checks(home)["config"]
    assert _row(outcome) == ("pass", f"{home / CONFIG_NAME} is valid")
    assert outcome.hint is None


def test_a_refusal_wins_over_a_warning(tmp_path: Path) -> None:
    home = _state(tmp_path)
    _config(home, "scanner:\n  approve_without_tty: yes\n", 0o666)
    assert _checks(home)["config"].status.value == "fail"


# --- core.db: the header and nothing else ------------------------------------------------------


def test_the_magic_is_what_the_real_sqlite_writes(tmp_path: Path) -> None:
    """The literal of this file against the library: if SQLite ever changed its header, this
    fails and the oracle is wrong, not the code."""
    _plain_database(tmp_path / "real.db")
    assert (tmp_path / "real.db").read_bytes()[:16] == SQLITE_MAGIC
    assert len(SQLITE_MAGIC) == 16


def test_no_database_is_a_skip(tmp_path: Path) -> None:
    home = _state(tmp_path)
    outcome = _checks(home)["db"]
    assert _row(outcome) == (
        "skip",
        "no yakiire.db yet; a command that records something creates it",
    )
    assert not (home / DB_NAME).exists()


def test_a_database_that_sqlite_wrote_is_a_pass_that_says_the_schema_was_not_checked(
    tmp_path: Path,
) -> None:
    home = _state(tmp_path)
    _plain_database(home / DB_NAME)
    outcome = _checks(home)["db"]
    assert _row(outcome) == ("pass", HEADER_OK)
    assert outcome.hint is None
    (home / DB_NAME).write_bytes(SQLITE_MAGIC + random.Random(7).randbytes(4096))  # header only
    assert _row(_checks(home)["db"]) == ("pass", HEADER_OK)


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(random.Random(20261210).randbytes(100), id="100-random-bytes"),
        pytest.param(b"", id="empty-file"),
        pytest.param(SQLITE_MAGIC[:15], id="one-byte-short"),
        pytest.param(b"SQLite format 2\x00" + b"\x00" * 90, id="format-2"),
        pytest.param(b"sqlite format 3\x00" + b"\x00" * 90, id="lower-case"),
        pytest.param(b"SQLite format 3 " + b"\x00" * 90, id="space-for-the-nul"),
        pytest.param(b" SQLite format 3\x00" + b"\x00" * 90, id="shifted-by-one"),
    ],
)
def test_a_file_that_does_not_begin_with_the_header_is_a_fail(
    tmp_path: Path, content: bytes
) -> None:
    home = _state(tmp_path)
    (home / DB_NAME).write_bytes(content)
    outcome = _checks(home)["db"]
    assert _row(outcome) == (
        "fail",
        f"{home / DB_NAME} is not a SQLite database (its first 16 bytes are not the SQLite header)",
    )
    assert outcome.hint == DB_FAIL_HINT


def test_a_link_a_folder_and_a_pipe_named_yakiire_db_are_fails_that_end_at_once(
    tmp_path: Path,
) -> None:
    target = tmp_path / "real.db"
    _plain_database(target)
    refusals: dict[str, str] = {}
    for name, build in (
        ("link", lambda path: path.symlink_to(target)),
        ("folder", lambda path: path.mkdir()),
        ("pipe", os.mkfifo),
    ):
        home = _state(tmp_path, name)
        build(home / DB_NAME)
        outcome = _checks(home)["db"]
        assert outcome.status.value == "fail", name
        assert outcome.hint == DB_FAIL_HINT
        refusals[name] = outcome.message.removeprefix(f"{home / DB_NAME}: ")
    assert refusals == {
        "link": "a symbolic link, which is not followed",
        "folder": "not a regular file",
        "pipe": "not a regular file",
    }


@pytest.mark.parametrize("leads_to_itself", [False, True], ids=["leads-nowhere", "leads-to-itself"])
@pytest.mark.parametrize(
    ("name", "check", "hint"),
    [
        (CONFIG_NAME, "config", "fix the file as described, or move it away to use the defaults"),
        (DB_NAME, "db", DB_FAIL_HINT),
    ],
    ids=[CONFIG_NAME, DB_NAME],
)
def test_a_link_that_leads_nowhere_is_not_nothing_there_but_a_fail_and_nothing_is_created(
    tmp_path: Path, leads_to_itself: bool, name: str, check: str, hint: str
) -> None:
    """The check looks at the link itself (lstat), not at what it leads to. A link whose target is
    missing, or that leads round to itself, is something that is there: `load_settings` and the
    safe reader both refuse it, so a check that followed it would report 'nothing here' (a pass
    for config.yaml, a skip for yakiire.db) about a file that the loader refuses."""
    home = _state(tmp_path)
    (home / name).symlink_to(name if leads_to_itself else "nowhere")
    report = run_doctor(("core",), context=DoctorContext(home=home))
    outcome = _checks(home)[check]
    assert _row(outcome) == ("fail", f"{home / name}: a symbolic link, which is not followed")
    assert outcome.hint == hint
    quiet = {"home": "pass", "config": "pass", "db": "skip"}  # the two that have nothing to say
    assert {item.check: item.status.value for item in report.results} == quiet | {check: "fail"}
    assert report.exit_code == 1
    assert _names(home) == [name]  # the target was not made, and nothing else was either
    assert not (tmp_path / "nowhere").exists() and not (home / "nowhere").exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a file with no mode bits")
def test_a_database_that_cannot_be_read_is_a_fail_and_not_a_traceback(tmp_path: Path) -> None:
    home = _state(tmp_path)
    path = home / DB_NAME
    _plain_database(path)
    path.chmod(0)
    try:
        outcome = _checks(home)["db"]
    finally:
        path.chmod(PRIVATE_FILE)
    assert _row(outcome) == ("fail", f"{path}: cannot be read")


# --- a live database, and nothing about it changes ---------------------------------------------


def test_a_wal_database_with_rows_only_in_the_wal_and_an_open_writer_is_not_a_fail(
    tmp_path: Path,
) -> None:
    home = _state(tmp_path)
    with _live_wal_database(home / DB_NAME):
        assert (home / f"{DB_NAME}-wal").stat().st_size > 0  # the rows are in the -wal
        assert (home / f"{DB_NAME}-shm").exists()
        before = snapshot(home)
        report = run_doctor(("core",), context=DoctorContext(home=home))
        assert differences(before, snapshot(home)) == ()
    rows = {item.check: item.status.value for item in report.results}
    assert rows == {"config": "pass", "db": "pass", "home": "pass"}
    assert report.exit_code == 0


def test_a_database_that_lint_recorded_is_header_ok_and_doctor_changes_nothing(
    tmp_path: Path,
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    home = tmp_path / "state"
    skill = write_skill(tmp_path / "tree")
    done = run_cli(
        ["lint", "check", str(skill), "--record", "--home", str(home)],
        cwd=work,
        env={"YAKIIRE_HOME": str(tmp_path / "elsewhere")},
    )
    assert done.returncode == 0, done.stderr
    assert (home / DB_NAME).stat().st_size > 0
    before = snapshot(home)
    outcome = _checks(home)["db"]
    assert _row(outcome) == ("pass", HEADER_OK)
    assert differences(before, snapshot(home)) == ()
    assert _names(home) == [DB_NAME]


def test_a_wal_without_its_shm_gets_no_shm_from_doctor(tmp_path: Path) -> None:
    """The state after a crash: the main file and the -wal, and no -shm. Opening that database,
    even read-only, makes the -shm; the instrument is shown to see it, then doctor is run."""
    source = _state(tmp_path, "source")
    crashed = _state(tmp_path, "crashed")
    with _live_wal_database(source / DB_NAME):
        for name in (DB_NAME, f"{DB_NAME}-wal"):
            shutil.copy2(source / name, crashed / name)
    assert _names(crashed) == [DB_NAME, f"{DB_NAME}-wal"]
    probe = tmp_path / "probe"
    shutil.copytree(crashed, probe)
    with closing(sqlite3.connect(f"file:{probe / DB_NAME}?mode=ro", uri=True)) as conn:
        conn.execute("SELECT count(*) FROM t").fetchone()
    if f"{DB_NAME}-shm" not in _names(probe):
        pytest.skip("this sqlite makes no -shm for a read-only open: the probe cannot see one")
    before = snapshot(crashed)
    assert _row(_checks(crashed)["db"]) == ("pass", HEADER_OK)
    assert differences(before, snapshot(crashed)) == ()
    assert _names(crashed) == [DB_NAME, f"{DB_NAME}-wal"]


# --- through the runner ------------------------------------------------------------------------


def test_a_plain_run_over_a_fresh_state_folder_is_green_and_lists_what_is_not_built(
    tmp_path: Path,
) -> None:
    home = _state(tmp_path)
    text = render_text(run_doctor(context=DoctorContext(home=home)))
    assert text.splitlines() == [
        "pass core.config: no config.yaml; the defaults apply",
        "skip core.db: no yakiire.db yet; a command that records something creates it",
        f"pass core.home: {home} is a folder that only its owner can use",
        "skip gateway: not built in this version",
        "skip install.agents-detected: install-state.json is not there yet",
        "skip install.drift: install-state.json is not there yet",
        "skip install.duplicates: install-state.json is not there yet",
        "skip install.listing-budget: not computable from the state files",
        "skip install.lock-consistent: install-state.json is not there yet",
        "skip install.marketplace-fresh: sync-status.json is not there yet",
        "skip papercut: not built in this version",
        "skip scan: not built in this version",
        "skip telemetry.db-modes: no database yet",
        "pass telemetry.otel-log-env: no OTEL_LOG_* variable is set",
        "skip telemetry.pseudonym-key: no database yet",
        "doctor: 3 pass, 0 warn, 0 fail, 12 skip",
    ]


def test_a_folder_name_with_a_control_character_cannot_drive_the_terminal(
    tmp_path: Path,
) -> None:
    home = tmp_path / "h\x1b[2Jx"
    try:
        home.mkdir()
    except OSError:
        pytest.skip("this file system refuses a control character in a name")
    home.chmod(PRIVATE_DIR)
    report = run_doctor(("core",), context=DoctorContext(home=home))
    text = render_text(report)
    assert "\x1b" not in text
    assert "h\\\\x1b[2Jx" not in text.replace(str(tmp_path), "")  # shown once, not twice
    assert "h\\x1b[2Jx is a folder that only its owner can use" in text


# --- what the module may import ----------------------------------------------------------------


def test_the_source_imports_no_database_no_network_no_process_and_no_other_lane() -> None:
    imported: set[str] = set()
    for node in ast.walk(ast.parse(CORE_SOURCE.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module is not None
            imported.add(node.module)
            imported.update(f"{node.module}.{alias.name}" for alias in node.names)
    for name in imported:
        assert not name.startswith(FORBIDDEN_IMPORTS + LANES), name
    assert "yakiire.core.doctor" in imported


def test_importing_the_checks_loads_no_database_no_yaml_library_and_no_cli() -> None:
    probe = (
        "import sys\n"
        "import yakiire.core.doctor_core\n"
        "names = ('sqlite3', 'ruamel', 'typer', 'yakiire.cli', 'yakiire.core.db')\n"
        "print(','.join(m for m in names if m in sys.modules))\n"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", probe], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == ""


# --- the write audit (IC-12 style): a run changes nothing and reaches nothing -------------------

# The child runs the real doctor with the real environment of the run (HOME, YAKIIRE_HOME and
# TMPDIR are the folders of the test) under the instrument of `run_audited_code`, which records
# every call that writes, makes a folder, renames, removes, connects a database or starts a
# process. This hook adds the other half: every file opened (to find a read of `~/.claude` or of
# anything but the expected files of the state folder) and every network call.
CHILD_PRELUDE: Final = """
import json
import os
import sys

opened = []
network = []


def watch(event, args):
    if event == "open" and isinstance(args[0], (str, bytes, os.PathLike)):
        opened.append(os.fsdecode(args[0]))
    elif event.startswith(("socket.", "urllib.", "http.client.")):
        network.append(event)


sys.addaudithook(watch)
"""
CHILD_RUN: Final = """
from yakiire.core.doctor import render_text, run_doctor

report = run_doctor()
print(json.dumps({
    "exit": int(report.exit_code),
    "text": render_text(report),
    "opened": opened,
    "network": network,
    "sqlite3": "sqlite3" in sys.modules,
}))
"""
UNSET_STATE: Final = "os.environ.pop('YAKIIRE_HOME')\n"


@dataclass(frozen=True, slots=True, eq=False)
class World:
    """The four folders a program sees (HOME, YAKIIRE_HOME, cwd, TMPDIR) and the probe's own."""

    home: Path
    state: Path
    cwd: Path
    tmp: Path
    probe: Path

    def run(self, body: str, *, unset_state: bool = False) -> Audited:
        source = CHILD_PRELUDE + (UNSET_STATE if unset_state else "") + body
        return run_audited_code(
            source, cwd=self.cwd, home=self.home, state=self.state, tmp=self.tmp, probe=self.probe
        )


@pytest.fixture
def world(tmp_path: Path) -> World:
    folders = {name: tmp_path / name for name in ("home", "cwd", "tmp", "probe")}
    for folder in folders.values():
        folder.mkdir()
    return World(state=tmp_path / "state", **folders)


def _audited(
    world: World, state: Path, *, default_folder: bool = False
) -> tuple[Audited, dict[str, object]]:
    watched = {"home": world.home, "cwd": world.cwd, "tmp": world.tmp, "state": state}
    before = {name: snapshot(path) for name, path in watched.items() if path.exists()}
    result = world.run(CHILD_RUN, unset_state=default_folder)
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    after = {name: snapshot(path) for name, path in watched.items() if path.exists()}
    assert before.keys() == after.keys()  # nothing was created, not even the state folder
    for name in before:
        assert differences(before[name], after[name]) == (), name
    assert result.writes == ()
    return result, json.loads(result.stdout)


def _reads_below(world: World, report: Mapping[str, object]) -> set[str]:
    """The files of the four folders that the run opened."""
    roots = tuple(str(path) for path in (world.home, world.state, world.cwd, world.tmp))
    opened = report["opened"]
    assert isinstance(opened, list)
    return {path for path in opened if path.startswith(roots)}


def _healthy_state(state: Path) -> None:
    state.mkdir(mode=PRIVATE_DIR)
    state.chmod(PRIVATE_DIR)
    _config(state, VALID_CONFIG)
    _plain_database(state / DB_NAME)
    (state / DB_NAME).chmod(0o600)  # 0600 so that telemetry.db-modes passes


def _empty_state(state: Path) -> None:
    state.mkdir(mode=PRIVATE_DIR)
    state.chmod(PRIVATE_DIR)


def _broken_state(state: Path) -> None:
    state.mkdir()
    state.chmod(0o755)
    _config(state, "scanner:\n  approve_without_tty: yes\n", 0o666)
    (state / DB_NAME).write_bytes(random.Random(5).randbytes(100))


def _nothing(state: Path) -> None:
    """No state folder at all."""


@dataclass(frozen=True, slots=True)
class Scene:
    """A state that a run is audited in: how to make the state folder, the exit code, the files
    of it that the run opens besides the install state files, and lines that its report must hold
    (`{state}` is the folder)."""

    build: Callable[[Path], None]
    exit_code: int
    reads: tuple[str, ...]
    lines: tuple[str, ...]
    default_folder: bool = False


NOT_THERE: Final = (
    "skip core.home: no state folder at {state} yet; a command that records something creates it",
    "pass core.config: no config.yaml; the defaults apply",
    "doctor: 2 pass, 0 warn, 0 fail, 13 skip",
)
SCENES: Final[dict[str, Scene]] = {
    "folder-not-there": Scene(_nothing, 0, (), NOT_THERE),
    "default-folder-not-there": Scene(_nothing, 0, (), NOT_THERE, default_folder=True),
    "folder-empty": Scene(
        _empty_state,
        0,
        (),
        (
            "pass core.home: {state} is a folder that only its owner can use",
            "skip core.db: no yakiire.db yet; a command that records something creates it",
        ),
    ),
    "healthy": Scene(
        _healthy_state,
        0,
        (CONFIG_NAME, DB_NAME),
        ("pass core.db: header ok; schema not checked in this version",),
    ),
    "broken": Scene(
        _broken_state,
        1,
        (CONFIG_NAME, DB_NAME),
        ("warn core.home: {state} can be used by group", "fail core.config:", "fail core.db:"),
    ),
}


@pytest.mark.parametrize("scene", SCENES.values(), ids=SCENES.keys())
def test_a_run_changes_nothing_reaches_nothing_and_opens_only_the_state_files(
    world: World, scene: Scene
) -> None:
    """The four folders are the same before and after (bytes, modes, times, links), the audit shows
    no write, folder, rename, connection or process, no network call and no `sqlite3`, and the
    only files opened below the four folders are of the state folder (not `~/.claude`)."""
    (world.home / ".claude").mkdir()
    (world.home / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    (world.cwd / CONFIG_NAME).write_text("scanner:\n  approve_without_tty: yes\n", encoding="utf-8")
    state = world.home / ".yakiire" if scene.default_folder else world.state
    scene.build(state)
    _, report = _audited(world, state, default_folder=scene.default_folder)
    assert report["exit"] == scene.exit_code
    assert report["network"] == []
    assert report["sqlite3"] is False
    read = (*scene.reads, *INSTALL_STATE_FILES)
    assert _reads_below(world, report) == {str(state / name) for name in read}
    lines = str(report["text"]).splitlines()
    for expected in scene.lines:
        wanted = expected.format(state=state)
        assert any(line.startswith(wanted) for line in lines), wanted


def test_the_instrument_sees_a_read_of_a_file_below_home(world: World) -> None:
    secret = world.home / ".claude" / "settings.json"
    secret.parent.mkdir()
    secret.write_text("{}", encoding="utf-8")
    result = world.run(f"open({str(secret)!r}).read()\nprint(json.dumps(opened))\n")
    assert str(secret) in json.loads(result.stdout)
