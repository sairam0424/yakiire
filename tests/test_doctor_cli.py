"""`yakiire doctor` on the command line: its options, exit codes and report, and what it never does.

ORACLES. CLI.md section 13 gives the command two sentences: `doctor [--module NAME...] [--json]`
runs the modules' checks, and the exit code is 0 when all pass, 1 when any check fails and 2 for
usage. Everything else is a designer proposal (OD13, OD14, OD18) and is pinned here as one: the
status words, the module `core`, a `skip` line for each module that is listed and not built, the
refusal of an explicit request for one of those, `--home`, and the text and the JSON of the report.
Every expected line, word and number below is typed in this file; none is produced by the code.

HOW IT IS DRIVEN. `standalone` is the function of `core.cli_doctor` in a Typer application of its
own, `root` is the real `yakiire` application with the command registered in it; each test that
takes `driver` runs through both, so the registration cannot change what the command does. The
module is imported inside the test body (a missing module is then a counted failure, not a
collection error). HOME, YAKIIRE_HOME, the working folder and TMPDIR are folders of the test.

WHAT IT MUST NOT DO. A run writes nothing, creates no folder (not even the state folder), opens no
file but `config.yaml` and `yakiire.db` of the state folder (never `~/.claude`, a `config.yaml` of
the working folder or a `settings.json`), makes no network call and loads neither `sqlite3` nor
the YAML library unless a `config.yaml` has to be read. That is measured in a child interpreter
under the audit hook of the interpreter, through the real `main()` of the command line.
"""

import json
import os
import random
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest
import typer
from typer.testing import CliRunner

from tests.contracts.helpers_a import Run, as_dict, as_list, flat
from tests.contracts.helpers_a_probe import (
    Audited,
    differences,
    loaded_modules,
    run_audited_code,
    snapshot,
)
from tests.support.adversarial import run_cli
from tests.support.paths import REPO_ROOT
from yakiire.cli import app as root_app

STANDALONE: Final = "standalone"
ROOT: Final = "root"
DRIVERS: Final = (STANDALONE, ROOT)
CONFIG_NAME: Final = "config.yaml"
DB_NAME: Final = "yakiire.db"
SQLITE_MAGIC: Final = b"SQLite format 3\x00"
PRIVATE_DIR: Final = 0o700
PRIVATE_FILE: Final = 0o600
OPEN_DIR: Final = 0o755
HELP_COLUMNS: Final = "200"
SCHEMA: Final = "yakiire.doctor-report/1"
NOT_BUILT: Final = "not built in this version"
UNBUILT: Final = ("gateway", "papercut", "scan")  # sorted: the report order
INSTALL_STATE_FILES: Final = (
    "state/install-state.json",
    "state/installed-skills.json",
    "state/sync-status.json",
)
NO_STATE_FILES: Final = (
    "skip install.agents-detected: install-state.json is not there yet",
    "skip install.drift: install-state.json is not there yet",
    "skip install.duplicates: install-state.json is not there yet",
    "skip install.listing-budget: not computable from the state files",
    "skip install.lock-consistent: install-state.json is not there yet",
    "skip install.marketplace-fresh: sync-status.json is not there yet",
)
NO_DATABASE_LINES: Final = (
    "skip telemetry.db-modes: no database yet",
    "pass telemetry.otel-log-env: no OTEL_LOG_* variable is set",
    "skip telemetry.pseudonym-key: no database yet",
)
DATABASE_LINES: Final = (
    "pass telemetry.db-modes: the database files are owner-only",
    "pass telemetry.otel-log-env: no OTEL_LOG_* variable is set",
    "skip telemetry.pseudonym-key: no pseudonym key yet; yakiire telemetry doctor says whether "
    "stored events lack one",
)
VALID_CONFIG: Final = "scanner:\n  approve_without_tty: false\ndiscover:\n  servers: []\n"
REFUSED_CONFIG: Final = "scanner:\n  approve_without_tty: yes\n"
NO_CONFIG: Final = "pass core.config: no config.yaml; the defaults apply"
NO_DB: Final = "skip core.db: no yakiire.db yet; a command that records something creates it"
HEADER_OK: Final = "pass core.db: header ok; schema not checked in this version"
CONFIG_HINT: Final = "  hint: fix the file as described, or move it away to use the defaults"
ABSOLUTE_HINT: Final = "  hint: give an absolute path in --home or $YAKIIRE_HOME"
NOT_THERE: Final = "a command that records something creates it"
RUNNER: Final = CliRunner()

# --- a world of four folders and the two ways to run the command --------------------------------


@dataclass(frozen=True, slots=True, eq=False)
class World:
    """HOME, the state folder (`$YAKIIRE_HOME`, not made), the working folder and TMPDIR."""

    home: Path
    state: Path
    cwd: Path
    tmp: Path

    def make_state(self, mode: int = PRIVATE_DIR) -> Path:
        self.state.mkdir()
        self.state.chmod(mode)
        return self.state

    def write_config(self, text: str | bytes, folder: Path | None = None) -> Path:
        path = (folder or self.state) / CONFIG_NAME
        path.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
        path.chmod(PRIVATE_FILE)
        return path

    def watched(self) -> dict[str, Path]:
        return {"home": self.home, "state": self.state, "cwd": self.cwd, "tmp": self.tmp}


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    folders = {name: tmp_path / name for name in ("home", "cwd", "tmp")}
    for folder in folders.values():
        folder.mkdir()
    state = tmp_path / "state"
    monkeypatch.setenv("HOME", str(folders["home"]))
    monkeypatch.setenv("YAKIIRE_HOME", str(state))
    monkeypatch.setenv("TMPDIR", str(folders["tmp"]))
    monkeypatch.chdir(folders["cwd"])
    return World(state=state, **folders)


@pytest.fixture(params=DRIVERS)
def driver(request: pytest.FixtureRequest) -> str:
    assert isinstance(request.param, str)
    return request.param


def _standalone() -> typer.Typer:
    """The command of `core.cli_doctor` as the only command of an application of its own."""
    from yakiire.core.cli_doctor import doctor

    application = typer.Typer(
        add_completion=False, context_settings={"help_option_names": ["-h", "--help"]}
    )
    application.command("doctor")(doctor)
    return application


def _invoke(driver: str, *args: str) -> Run:
    if driver == ROOT:
        result = RUNNER.invoke(root_app, ["doctor", *args], env={"COLUMNS": HELP_COLUMNS})
    else:
        result = RUNNER.invoke(_standalone(), list(args), env={"COLUMNS": HELP_COLUMNS})
    return Run(result.exit_code, result.stdout, result.stderr, result.exception)


def _text(*lines: str) -> str:
    """What standard output holds: the lines and a newline at the end."""
    return "\n".join(lines) + "\n"


def _skips(
    install: tuple[str, ...] = NO_STATE_FILES, telemetry: tuple[str, ...] = NO_DATABASE_LINES
) -> tuple[str, ...]:
    """The lines of every module but core: the three that are not built, install, telemetry."""
    gateway, papercut, scan = (f"skip {name}: {NOT_BUILT}" for name in UNBUILT)
    return (gateway, *install, papercut, scan, *telemetry)


def _summary(passed: int, warned: int, failed: int, skipped: int) -> str:
    return f"doctor: {passed} pass, {warned} warn, {failed} fail, {skipped} skip"


def _listing(folder: Path) -> list[str]:
    return sorted(str(path.relative_to(folder)) for path in folder.rglob("*"))


def _plain_database(path: Path) -> None:
    path.write_bytes(SQLITE_MAGIC + random.Random(3).randbytes(84))
    path.chmod(0o600)  # as yakiire makes it: telemetry.db-modes fails on group or other bits


def _lines(run: Run) -> list[str]:
    return run.stdout.splitlines()


# --- the plain run: a fresh HOME is green and says what is not built ----------------------------


def test_a_fresh_home_is_green_and_every_module_that_is_not_built_says_so(
    driver: str, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("YAKIIRE_HOME")
    default = world.home / ".yakiire"
    run = _invoke(driver)
    assert run.exit_code == 0 and run.stderr == ""
    assert run.stdout == _text(
        NO_CONFIG,
        NO_DB,
        f"skip core.home: no state folder at {default} yet; {NOT_THERE}",
        *_skips(),
        _summary(2, 0, 0, 13),
    )
    assert not default.exists()


def test_a_state_folder_with_a_valid_file_and_a_database_gives_three_passes(
    driver: str, world: World
) -> None:
    state = world.make_state()
    world.write_config(VALID_CONFIG)
    _plain_database(state / DB_NAME)
    run = _invoke(driver)
    assert run.exit_code == 0 and run.stderr == ""
    assert run.stdout == _text(
        f"pass core.config: {state / CONFIG_NAME} is valid",
        HEADER_OK,
        f"pass core.home: {state} is a folder that only its owner can use",
        *_skips(telemetry=DATABASE_LINES),
        _summary(5, 0, 0, 10),
    )


def test_a_warning_is_counted_and_leaves_the_exit_code_at_zero(driver: str, world: World) -> None:
    state = world.make_state(OPEN_DIR)
    run = _invoke(driver)
    assert run.exit_code == 0
    assert f"warn core.home: {state} can be used by group or others (mode 0755)" in _lines(run)
    assert _lines(run)[-1] == _summary(2, 1, 0, 12)


def test_a_broken_config_file_is_a_fail_that_names_the_file_and_the_key(
    driver: str, world: World
) -> None:
    state = world.make_state()
    world.write_config(REFUSED_CONFIG)
    run = _invoke(driver)
    assert run.exit_code == 1 and run.stderr == ""
    failures = [line for line in _lines(run) if line.startswith("fail ")]
    assert len(failures) == 1
    assert failures[0].startswith(
        f"fail core.config: {state / CONFIG_NAME}: scanner.approve_without_tty: "
    )
    assert CONFIG_HINT in _lines(run)
    assert "yes" not in run.stdout  # the value of a refused key is never shown
    assert _lines(run)[-1] == _summary(
        2, 0, 1, 12
    )  # home and otel pass; config fails; the rest skip


def test_a_config_that_group_or_others_can_write_is_a_warning(driver: str, world: World) -> None:
    state = world.make_state()
    path = world.write_config(VALID_CONFIG)
    path.chmod(0o666)
    run = _invoke(driver)
    assert run.exit_code == 0
    assert f"warn core.config: {path} can be changed by group or others (mode 0666)" in _lines(run)
    assert state.is_dir()


def test_a_database_that_is_not_sqlite_is_a_fail_and_exit_one(driver: str, world: World) -> None:
    state = world.make_state()
    (state / DB_NAME).write_bytes(b"not a database, only text\n")
    (state / DB_NAME).chmod(0o600)  # as yakiire makes it: only the header is wrong here
    run = _invoke(driver)
    assert run.exit_code == 1
    failures = [line for line in _lines(run) if line.startswith("fail ")]
    assert failures == [
        f"fail core.db: {state / DB_NAME} is not a SQLite database "
        "(its first 16 bytes are not the SQLite header)"
    ]


# --- --module -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "arguments",
    [("--module", "core"), ("--module", "core", "--module", "core")],
    ids=["once", "repeated"],
)
def test_module_core_runs_only_the_checks_of_core(
    driver: str, world: World, arguments: tuple[str, ...]
) -> None:
    run = _invoke(driver, *arguments)
    assert run.exit_code == 0 and run.stderr == ""
    assert run.stdout == _text(
        NO_CONFIG,
        NO_DB,
        f"skip core.home: no state folder at {world.state} yet; {NOT_THERE}",
        _summary(1, 0, 0, 2),
    )


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (("--module", "bogus"), "unknown module 'bogus' (choose from: core, install, telemetry)"),
        (("--module", ""), "unknown module '' (choose from: core, install, telemetry)"),
        (("--module", "Core"), "unknown module 'Core' (choose from: core, install, telemetry)"),
        (("--module", "install", "--module", "scan"), f"module 'scan' is {NOT_BUILT}"),
        (("--module", "scan"), f"module 'scan' is {NOT_BUILT}"),
        (("--module", "telemetry", "--module", "gateway"), f"module 'gateway' is {NOT_BUILT}"),
        (("--module", "gateway"), f"module 'gateway' is {NOT_BUILT}"),
        (("--module", "papercut"), f"module 'papercut' is {NOT_BUILT}"),
        (("--module", "core", "--module", "scan"), f"module 'scan' is {NOT_BUILT}"),
        (
            ("--json", "--module", "bogus"),
            "unknown module 'bogus' (choose from: core, install, telemetry)",
        ),
    ],
    ids=[
        "unknown",
        "empty",
        "letter-case",
        "install-then-scan",
        "scan",
        "telemetry-then-gateway",
        "gateway",
        "papercut",
        "core-then-scan",
        "json-then-unknown",
    ],
)
def test_a_module_that_is_unknown_or_not_built_is_a_usage_error_and_nothing_runs(
    driver: str, world: World, arguments: tuple[str, ...], message: str
) -> None:
    before = {name: _listing(folder) for name, folder in world.watched().items() if folder.exists()}
    run = _invoke(driver, *arguments)
    assert run.exit_code == 2
    assert run.stdout == ""
    assert run.stderr == f"error: {message}\n"
    after = {name: _listing(folder) for name, folder in world.watched().items() if folder.exists()}
    assert after == before


def test_the_name_of_a_module_is_shown_with_its_control_characters_escaped(
    driver: str, world: World
) -> None:
    run = _invoke(driver, "--module", "x\x1b[31m‮")
    assert run.exit_code == 2
    assert "\x1b" not in run.stderr and "‮" not in run.stderr
    assert (
        run.stderr
        == "error: unknown module 'x\\x1b[31m\\u202e' (choose from: core, install, telemetry)\n"
    )


# --- --json: a flag that takes no value ---------------------------------------------------------


def test_json_is_one_line_of_sorted_keys_and_the_same_bytes_on_two_runs(
    driver: str, world: World
) -> None:
    first = _invoke(driver, "--json")
    second = _invoke(driver, "--json")
    assert first.exit_code == 0 and first.stderr == ""
    assert first.stdout == second.stdout
    assert first.stdout.endswith("}\n") and first.stdout.count("\n") == 1
    document = as_dict(json.loads(first.stdout))
    assert list(document) == ["results", "schema", "summary"]
    assert document["schema"] == SCHEMA
    assert as_dict(document["summary"]) == {"fail": 0, "pass": 2, "skip": 13, "warn": 0}
    rows = [as_dict(row) for row in as_list(document["results"])]
    assert [(row["module"], row["id"], row["status"]) for row in rows] == [
        ("core", "config", "pass"),
        ("core", "db", "skip"),
        ("core", "home", "skip"),
        ("gateway", None, "skip"),
        ("install", "agents-detected", "skip"),
        ("install", "drift", "skip"),
        ("install", "duplicates", "skip"),
        ("install", "listing-budget", "skip"),
        ("install", "lock-consistent", "skip"),
        ("install", "marketplace-fresh", "skip"),
        ("papercut", None, "skip"),
        ("scan", None, "skip"),
        ("telemetry", "db-modes", "skip"),
        ("telemetry", "otel-log-env", "pass"),
        ("telemetry", "pseudonym-key", "skip"),
    ]
    assert rows[0] == {
        "hint": None,
        "id": "config",
        "message": "no config.yaml; the defaults apply",
        "module": "core",
        "status": "pass",
    }
    assert rows[3]["message"] == NOT_BUILT


def test_json_after_a_failure_is_still_the_report_and_the_exit_code_is_one(
    driver: str, world: World
) -> None:
    world.make_state()
    world.write_config(REFUSED_CONFIG)
    run = _invoke(driver, "--json", "--module", "core")
    assert run.exit_code == 1 and run.stderr == ""
    document = as_dict(json.loads(run.stdout))
    assert as_dict(document["summary"]) == {"fail": 1, "pass": 1, "skip": 1, "warn": 0}
    failed = [
        as_dict(row) for row in as_list(document["results"]) if as_dict(row)["status"] == "fail"
    ]
    assert [(row["module"], row["id"]) for row in failed] == [("core", "config")]
    assert str(failed[0]["message"]).startswith(
        f"{world.state / CONFIG_NAME}: scanner.approve_without_tty: "
    )
    assert failed[0]["hint"] == CONFIG_HINT.removeprefix("  hint: ")


@pytest.mark.parametrize(
    "arguments",
    [
        ("--json", "out.json"),
        ("--json=out.json",),
        ("out.json",),
        ("--json", "--module", "core", "out.json"),
        ("--module", "core", "--json", "out.json"),
    ],
    ids=["json-then-name", "json-equals-name", "bare-name", "after-module", "after-json"],
)
def test_json_given_a_value_or_an_extra_argument_is_a_usage_error_and_creates_nothing(
    driver: str, world: World, arguments: tuple[str, ...]
) -> None:
    world.make_state()
    before = {name: _listing(folder) for name, folder in world.watched().items()}
    run = _invoke(driver, *arguments)
    assert run.exit_code == 2
    assert run.stdout == ""
    assert run.stderr != ""
    assert {name: _listing(folder) for name, folder in world.watched().items()} == before
    assert not (world.cwd / "out.json").exists()


# --- --home, $YAKIIRE_HOME and the default folder -----------------------------------------------


def test_home_beats_the_environment_which_beats_the_default_folder(
    driver: str, world: World, tmp_path: Path
) -> None:
    named = tmp_path / "named"
    named.mkdir(mode=PRIVATE_DIR)
    world.write_config(VALID_CONFIG, named)
    world.make_state()
    world.write_config(VALID_CONFIG)
    default = world.home / ".yakiire"
    default.mkdir(mode=PRIVATE_DIR)
    world.write_config(VALID_CONFIG, default)

    through_home = _invoke(driver, "--home", str(named), "--module", "core")
    assert f"pass core.config: {named / CONFIG_NAME} is valid" in _lines(through_home)

    through_environment = _invoke(driver, "--module", "core")
    assert f"pass core.config: {world.state / CONFIG_NAME} is valid" in _lines(through_environment)


def test_without_home_or_environment_the_default_folder_is_dot_yakiire_below_home(
    driver: str, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("YAKIIRE_HOME")
    default = world.home / ".yakiire"
    default.mkdir(mode=PRIVATE_DIR)
    world.write_config(VALID_CONFIG, default)
    run = _invoke(driver, "--module", "core")
    assert f"pass core.config: {default / CONFIG_NAME} is valid" in _lines(run)
    assert f"pass core.home: {default} is a folder that only its owner can use" in _lines(run)


def test_an_empty_environment_variable_is_the_same_as_none(
    driver: str, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YAKIIRE_HOME", "")
    run = _invoke(driver, "--module", "core")
    default = world.home / ".yakiire"
    assert f"skip core.home: no state folder at {default} yet; {NOT_THERE}" in _lines(run)


@pytest.mark.parametrize("relative", ["state", ".", ""], ids=["name", "dot", "empty"])
def test_a_relative_home_is_one_fail_and_exit_one_and_nothing_is_made(
    driver: str, world: World, relative: str
) -> None:
    run = _invoke(driver, "--home", relative)
    assert run.exit_code == 1 and run.stderr == ""
    shown = relative or "."
    assert _lines(run) == [
        "skip core.config: no state folder to look in",
        "skip core.db: no state folder to look in",
        f"fail core.home: the state folder must be an absolute path, got '{shown}'",
        ABSOLUTE_HINT,
        *_skips(
            install=tuple(
                line
                for name in (
                    "agents-detected",
                    "drift",
                    "duplicates",
                    "listing-budget",
                    "lock-consistent",
                    "marketplace-fresh",
                )
                for line in (f"skip install.{name}: no state folder to look in", ABSOLUTE_HINT)
            ),
            telemetry=(
                "skip telemetry.db-modes: no state folder to look in",
                "pass telemetry.otel-log-env: no OTEL_LOG_* variable is set",
                "skip telemetry.pseudonym-key: no state folder to look in",
            ),
        ),
        _summary(1, 0, 1, 13),
    ]
    assert _listing(world.cwd) == []


def test_a_relative_environment_variable_is_one_fail_and_exit_one(
    driver: str, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YAKIIRE_HOME", "relative/state")
    run = _invoke(driver, "--module", "core")
    assert run.exit_code == 1
    assert _lines(run) == [
        "skip core.config: no state folder to look in",
        "skip core.db: no state folder to look in",
        "fail core.home: YAKIIRE_HOME must be an absolute path, got 'relative/state'",
        ABSOLUTE_HINT,
        _summary(0, 0, 1, 2),
    ]
    assert _listing(world.cwd) == []


def test_a_home_that_is_a_file_is_a_fail(driver: str, world: World) -> None:
    world.state.write_text("a file, not a folder\n", encoding="utf-8")
    run = _invoke(driver, "--module", "core")
    assert run.exit_code == 1
    assert f"fail core.home: {world.state} exists and is not a folder" in _lines(run)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can look into a folder with no mode bits")
@pytest.mark.parametrize(
    "kind", ["folder-without-mode-bits", "folder-below-a-closed-folder", "file-without-mode-bits"]
)
def test_a_home_the_user_cannot_read_is_the_same_report_through_home_and_the_environment(
    driver: str, world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """The state of the state folder is what doctor reports: `--home` must not turn it into exit 2.

    Review finding DOCTOR-1: Typer checked the path of `--home` for read access and refused it as a
    usage error (exit 2, nothing on standard output) before the check `core.home` could say that it
    cannot be looked at. The same path in `$YAKIIRE_HOME` gave one fail and exit 1.
    """
    closed = tmp_path / "closed"
    closed.mkdir()
    target = closed / "state"
    target.mkdir()
    locked = closed
    if kind == "file-without-mode-bits":
        target = tmp_path / "state-file"
        target.write_text("a file with no mode bits\n", encoding="utf-8")
        locked = target
    elif kind == "folder-without-mode-bits":
        locked = target
    locked.chmod(0)
    try:
        through_home = _invoke(driver, "--home", str(target), "--module", "core")
        monkeypatch.setenv("YAKIIRE_HOME", str(target))
        through_environment = _invoke(driver, "--module", "core")
    finally:
        locked.chmod(PRIVATE_DIR)
    assert through_environment.exit_code == 1 and through_environment.stderr == ""
    assert through_home.exit_code == 1 and through_home.stderr == ""
    assert through_home.stdout == through_environment.stdout
    expected = {
        "folder-without-mode-bits": (
            f"fail core.config: {target / CONFIG_NAME} cannot be looked at (PermissionError)"
        ),
        "folder-below-a-closed-folder": (
            f"fail core.home: {target} cannot be looked at (PermissionError)"
        ),
        "file-without-mode-bits": f"fail core.home: {target} exists and is not a folder",
    }
    assert expected[kind] in _lines(through_home)


# --- the help ------------------------------------------------------------------------------------


HELP_TEXT: Final = (
    "Check yakiire's own state folder, config.yaml and database. Reads only. "
    "Prints one line for each check, with the status pass, warn, fail or skip. A skip means "
    "that there is nothing to check yet or that the module is not built, and a warn is counted "
    "and is not a failure. Exit status 0 when no check fails, 1 when one does and 2 for a usage "
    "error. The modules core, install and telemetry have checks; gateway, papercut and scan "
    "are listed as not built, and asking for one of them with --module is a usage error. "
    "It reads config.yaml, the first bytes of yakiire.db, the files under state/ and the "
    "folders they record as installed, and looks at permission bits and at the names of the "
    "OTEL_LOG_* variables. It reads no session file and no settings.json. It opens no "
    "database, writes nothing and makes no network connection. The names of the checks, the "
    "status words and the JSON are this project's own proposal. "
    "Options --module NAME Run only the checks of this module; repeat it for more. core, "
    "install and telemetry have checks. --json <bool> Print the report as JSON on one line. "
    "A flag: it takes no value. --home PATH The state folder, an absolute path (default: "
    "$YAKIIRE_HOME, else ~/.yakiire). --help -h <bool> Show this message and exit."
)


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_the_help_says_what_the_command_does_and_does_not_do_word_for_word(
    driver: str, world: World, flag: str
) -> None:
    """The help is documentation: each sentence of it is pinned, so that a change is read."""
    run = _invoke(driver, flag)
    assert run.exit_code == 0 and run.stderr == ""
    assert flat(run.stdout).endswith(HELP_TEXT)
    assert not (world.home / ".yakiire").exists()


# --- what a run never does: written, opened, imported -------------------------------------------

CHILD_PRELUDE: Final = """
import contextlib
import io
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
CHILD_ENTRY: Final[Mapping[str, str]] = {
    STANDALONE: """
import typer
from yakiire.core.cli_doctor import doctor

application = typer.Typer(add_completion=False)
application.command("doctor")(doctor)
sys.argv = ["yakiire", *ARGUMENTS]
entry_point = application
""",
    ROOT: """
from yakiire.cli import main

sys.argv = ["yakiire", "doctor", *ARGUMENTS]
entry_point = main
""",
}
CHILD_RUN: Final = """
shown = io.StringIO()
code = 0
with contextlib.redirect_stdout(shown):
    try:
        entry_point()
    except SystemExit as stop:
        code = stop.code if isinstance(stop.code, int) else 0
print(json.dumps({
    "exit": code,
    "text": shown.getvalue(),
    "opened": opened,
    "network": network,
    "sqlite3": "sqlite3" in sys.modules,
    "yaml": any(name == "ruamel" or name.startswith("ruamel.") for name in sys.modules),
}))
"""


def _empty_state(world: World) -> None:
    world.make_state()


def _healthy_state(world: World) -> None:
    world.make_state()
    world.write_config(VALID_CONFIG)
    _plain_database(world.state / DB_NAME)


def _broken_state(world: World) -> None:
    world.make_state(OPEN_DIR)
    world.write_config(REFUSED_CONFIG).chmod(0o666)
    (world.state / DB_NAME).write_bytes(random.Random(5).randbytes(100))


def _no_state(world: World) -> None:
    """No state folder at all."""


@dataclass(frozen=True, slots=True)
class Scene:
    """A state that a run is audited in: how it is made, the exit code, the files of the state
    folder the run may open and whether the YAML library is loaded."""

    build: Callable[[World], None]
    exit_code: int
    reads: tuple[str, ...]
    yaml_loaded: bool


SCENES: Final[Mapping[str, Scene]] = {
    "no-folder": Scene(_no_state, 0, (), False),
    "empty-folder": Scene(_empty_state, 0, (), False),
    "healthy": Scene(_healthy_state, 0, (CONFIG_NAME, DB_NAME), True),
    "broken": Scene(_broken_state, 1, (CONFIG_NAME, DB_NAME), True),
}


def _audited(driver: str, world: World, probe: Path, arguments: tuple[str, ...]) -> Audited:
    source = CHILD_PRELUDE + f"ARGUMENTS = {list(arguments)!r}\n" + CHILD_ENTRY[driver] + CHILD_RUN
    return run_audited_code(
        source, cwd=world.cwd, home=world.home, state=world.state, tmp=world.tmp, probe=probe
    )


@pytest.mark.parametrize("scene", SCENES.values(), ids=SCENES.keys())
def test_a_run_changes_nothing_reaches_nothing_and_opens_only_the_state_files(
    driver: str, world: World, tmp_path: Path, scene: Scene
) -> None:
    """The four folders are the same before and after (bytes, modes, times, links), the audit
    sees no write, folder, rename, connection or process, no network call and no `sqlite3`, and
    the only files opened below the four folders are those of the state folder."""
    probe = tmp_path / "probe"
    probe.mkdir()
    (world.home / ".claude").mkdir()
    (world.home / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    (world.cwd / CONFIG_NAME).write_text(REFUSED_CONFIG, encoding="utf-8")
    scene.build(world)
    before = {name: snapshot(path) for name, path in world.watched().items() if path.exists()}
    result = _audited(driver, world, probe, ())
    assert result.stderr == "" and result.returncode == 0  # the instrument's own exit code
    after = {name: snapshot(path) for name, path in world.watched().items() if path.exists()}
    assert before.keys() == after.keys()  # not even the state folder was made
    for name in before:
        assert differences(before[name], after[name]) == (), name
    assert result.writes == ()
    report = as_dict(json.loads(result.stdout))
    assert report["exit"] == scene.exit_code
    assert report["network"] == []
    assert report["sqlite3"] is False
    assert report["yaml"] is scene.yaml_loaded
    roots = tuple(str(path) for path in world.watched().values())
    reads = {path for path in map(str, as_list(report["opened"])) if path.startswith(roots)}
    read = (*scene.reads, *INSTALL_STATE_FILES)
    assert reads == {str(world.state / name) for name in read}
    assert str(report["text"]).splitlines()[-1].startswith("doctor: ")


def test_the_instrument_sees_a_read_below_home_and_a_write_it_is_asked_for(
    world: World, tmp_path: Path
) -> None:
    probe = tmp_path / "probe"
    probe.mkdir()
    secret = world.home / ".claude" / "settings.json"
    secret.parent.mkdir()
    secret.write_text("{}", encoding="utf-8")
    source = (
        CHILD_PRELUDE
        + f"open({str(secret)!r}).read()\n"
        + f"open({str(world.cwd / 'made.txt')!r}, 'w').write('x')\n"
        + "print(json.dumps(opened))\n"
    )
    result = run_audited_code(
        source, cwd=world.cwd, home=world.home, state=world.state, tmp=world.tmp, probe=probe
    )
    assert str(secret) in json.loads(result.stdout)
    assert [write.detail for write in result.writes] == [str(world.cwd / "made.txt")]


def test_a_run_through_a_given_home_opens_only_that_folder(
    driver: str, world: World, tmp_path: Path
) -> None:
    probe = tmp_path / "probe"
    probe.mkdir()
    named = tmp_path / "named"
    named.mkdir(mode=PRIVATE_DIR)
    world.write_config(VALID_CONFIG, named)
    world.make_state()
    world.write_config(REFUSED_CONFIG)
    result = _audited(driver, world, probe, ("--home", str(named), "--module", "core"))
    assert result.stderr == "" and result.returncode == 0 and result.writes == ()
    report = as_dict(json.loads(result.stdout))
    roots = (str(world.state), str(named))
    reads = {path for path in map(str, as_list(report["opened"])) if path.startswith(roots)}
    assert reads == {str(named / CONFIG_NAME)}


def test_a_database_with_uncheckpointed_rows_is_left_as_it_is(driver: str, world: World) -> None:
    """The header check opens no connection: no -shm or -wal is made beside a database."""
    import sqlite3
    from contextlib import closing

    state = world.make_state()
    with closing(sqlite3.connect(state / DB_NAME)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.execute("CREATE TABLE t (x INTEGER)")
        conn.execute("INSERT INTO t VALUES (1)")
        conn.commit()
        assert sorted(os.listdir(state)) == [DB_NAME, f"{DB_NAME}-shm", f"{DB_NAME}-wal"]
        before = snapshot(state)
        run = _invoke(driver, "--module", "core")
        assert differences(before, snapshot(state)) == ()
        assert sorted(os.listdir(state)) == [DB_NAME, f"{DB_NAME}-shm", f"{DB_NAME}-wal"]
    assert run.exit_code == 0
    assert HEADER_OK in _lines(run)


# --- what importing and running costs -----------------------------------------------------------

LOADED_BY_THE_RUN: Final = (
    "yakiire.core.doctor",
    "yakiire.core.doctor_core",
    "yakiire.core.settings_file",
    "yakiire.core.strictyaml",
    "sqlite3",
)


@pytest.mark.parametrize("statement", ["import yakiire.core.cli_doctor", "import yakiire.cli"])
def test_declaring_the_command_loads_no_runner_check_database_or_yaml_library(
    tmp_path: Path, statement: str
) -> None:
    loaded = loaded_modules(statement, cwd=tmp_path)
    assert "yakiire.core.cli_doctor" in loaded or statement == "import yakiire.cli"
    assert {name for name in loaded if name == "ruamel" or name.startswith("ruamel.")} == set()
    assert loaded.isdisjoint(LOADED_BY_THE_RUN)


# --- the registered command: the root help, the option objects and the real program -------------


def test_the_root_help_lists_doctor_with_the_words_of_its_own_help() -> None:
    listing = flat(RUNNER.invoke(root_app, ["--help"], env={"COLUMNS": HELP_COLUMNS}).output)
    assert (
        "doctor Check yakiire's own state folder, config.yaml and database. Reads only." in listing
    )


def test_doctor_has_the_options_module_json_and_home_and_no_other() -> None:
    root = typer.main.get_command(root_app)
    assert isinstance(root, typer.core.TyperGroup)
    command = root.commands["doctor"]
    options = {
        name: param
        for param in command.params
        if isinstance(param, typer.core.TyperOption)
        for name in (*param.opts, *param.secondary_opts)
    }
    assert sorted(options) == ["--home", "--json", "--module"]
    assert options["--module"].multiple is True and options["--module"].metavar == "NAME"
    assert options["--json"].is_flag is True and options["--json"].default is False
    assert options["--home"].multiple is False and options["--home"].metavar == "PATH"
    assert options["--home"].type_descriptor.annotation is Path
    assert [p.name for p in command.params if not isinstance(p, typer.core.TyperOption)] == []


def test_the_program_ends_with_the_codes_of_the_specification(world: World) -> None:
    environment = {"YAKIIRE_HOME": str(world.state), "TMPDIR": str(world.tmp)}
    fresh = run_cli(["doctor"], cwd=world.cwd, env=environment)
    assert fresh.returncode == 0 and fresh.stderr == ""
    assert fresh.stdout.splitlines()[-1] == _summary(2, 0, 0, 13)

    world.make_state()
    world.write_config(REFUSED_CONFIG)
    broken = run_cli(["doctor", "--json"], cwd=world.cwd, env=environment)
    assert broken.returncode == 1 and broken.stderr == ""
    assert as_dict(json.loads(broken.stdout))["summary"] == {
        "fail": 1,
        "pass": 2,
        "skip": 12,
        "warn": 0,
    }

    usage = run_cli(["doctor", "--module", "scan"], cwd=world.cwd, env=environment)
    assert usage.returncode == 2 and usage.stdout == ""
    assert usage.stderr == f"error: module 'scan' is {NOT_BUILT}\n"

    flagged = run_cli(["doctor", "--json", "out.json"], cwd=world.cwd, env=environment)
    assert flagged.returncode == 2 and flagged.stdout == ""
    assert _listing(world.cwd) == []


# --- the documents say what the audit above proves ---------------------------------------------

DOCUMENT_CLAIMS: Final = (
    ("README.md", "It writes nothing and creates nothing, not even the state folder"),
    ("README.md", "It reads no session file and no `settings.json`"),
    ("README.md", "it opens no database"),
    ("README.md", "makes no network connection"),
    ("SECURITY.md", "It writes nothing, creates nothing (not even the state folder)"),
    ("SECURITY.md", "makes no network connection"),
    ("SECURITY.md", "It opens no SQLite connection"),
)


@pytest.mark.parametrize(("document", "claim"), DOCUMENT_CLAIMS)
def test_each_claim_of_the_documents_about_doctor_is_the_one_the_audit_proves(
    document: str, claim: str
) -> None:
    """The sentences are checked in the documents by name, and `SCENES`, the audit that proves
    them (no write, no folder made, no network call, no `sqlite3`, only the state files opened,
    never `~/.claude`), is what runs above: change a sentence and this test says to read that
    audit."""
    text = " ".join((REPO_ROOT / document).read_text(encoding="utf-8").split())
    assert claim in text
    assert {"no-folder", "empty-folder", "healthy", "broken"} == set(SCENES)
