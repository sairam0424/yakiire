"""S05 pipeline M3, unit U11a: the exit-code matrix of the eight `pipeline_app` commands (R10).

Every command is driven to each of the three codes (0 ok, 1 runtime failure, 2 usage or
environment refusal) on a temporary state folder, through the real command with a failure injected
only where the world cannot be made to fail by itself (a busy database, an input/output error).
On a non-zero exit stdout is empty and the message is on stderr; `doctor` is the one command whose
report stays on stdout when a check failed. A typed error never leaves a traceback behind, and an
unexpected exception is not mapped by `mapped_errors`: it reaches the caller unchanged. Sockets are
forbidden and the `OTEL_LOG_*` variables of the real environment are removed (the doctor reads
them).
"""

from __future__ import annotations

import errno
import json
import os
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final, NoReturn

import pytest
import typer

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from tests.telemetry.pipeline.otlp_fixtures import t2_body
from yakiire.core.errors import ConfigError
from yakiire.core.exitcodes import ExitCode
from yakiire.core.safeio import UnsafeFile
from yakiire.dash import doctor as dash_doctor
from yakiire.telemetry import cli_pipeline as cp
from yakiire.telemetry import otel_env, otlp
from yakiire.telemetry.pipeline_types import OtlpDecodeError, StoreBusy, TelemetryError

EXIT_OK: Final[int] = 0
EXIT_RUNTIME: Final[int] = 1
EXIT_USAGE: Final[int] = 2
BOOM: Final[str] = "boom-sentinel-5c1e"
BUSY_MESSAGE: Final[str] = "the database is busy: retry in a moment"
COMMANDS: Final[tuple[str, ...]] = (
    "ingest",
    "rollup",
    "measures",
    "leaders",
    "doctor",
    "prune",
    "otel-env",
    "token",
)

Prepare = Callable[[Path, pytest.MonkeyPatch], list[str]]


@dataclass(frozen=True)
class Case:
    """One cell of the matrix: the command, the code it must exit with, how to get there."""

    command: str
    code: int
    prepare: Prepare
    says: str  # a text of stderr (of stdout for the doctor report), empty for exit 0


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)
    for name in [name for name in os.environ if name.startswith("OTEL_LOG_")]:
        monkeypatch.delenv(name)


# --- the worlds and the injected failures ------------------------------------------------------


def _t5(root: Path) -> str:
    """A state folder with the T5 database and a pseudonym key."""
    return str(cs.t5_home(root))


def _nowhere(root: Path) -> str:
    """A state folder that does not exist: nothing collected, nothing configured."""
    return str(root / "no-state-here")


def _body(root: Path, content: bytes) -> str:
    path = root / "body.json"
    path.write_bytes(content)
    return str(path)


def _busy(*_args: object, **_kwargs: object) -> NoReturn:
    raise StoreBusy("held by another writer")


def _io_error(*_args: object, **_kwargs: object) -> NoReturn:
    raise OSError(errno.EIO, "Input/output error", "/disk/x.db")


def _boom(*_args: object, **_kwargs: object) -> NoReturn:
    raise RuntimeError(BOOM)


def _ok_ingest(root: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    valid = _body(root, json.dumps(t2_body()).encode())
    return ["ingest", valid, "--home", str(root / "fresh")]


def _ok_token(root: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    return ["token", "create", "--home", str(root / "token-home")]


def _failed_ingest(root: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    return ["ingest", _body(root, b"not json at all"), "--home", str(root / "fresh")]


def _failed_rollup(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    home = _t5(root)
    patch.setattr(cp, "open_store", _busy)
    return ["rollup", "--home", home]


def _failed_measures(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    home = _t5(root)
    patch.setattr(cp, "open_store_readonly", _io_error)
    return ["measures", "a-skill", "--home", home]


def _failed_leaders(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    home = _t5(root)
    patch.setattr(cp, "open_store_readonly", _io_error)
    return ["leaders", "--home", home]


def _failed_doctor(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    patch.setenv("OTEL_LOG_USER_PROMPTS", "1")  # the one environment check that fails
    return ["doctor", "--home", _nowhere(root)]


def _failed_prune(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    home = _t5(root)
    patch.setattr(cp, "open_store", _busy)
    return ["prune", "--home", home]


def _failed_otel_env(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    patch.setattr(cp, "read_install_identity", _io_error)  # no --user-ref: the identity is read
    return ["otel-env", "--home", _nowhere(root)]


def _failed_token(root: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    absent = root / "missing-folder" / "collector.token"
    return ["token", "create", "--token-file", str(absent), "--home", str(root / "token-home")]


def _refused_token(root: Path, _patch: pytest.MonkeyPatch) -> list[str]:
    existing = root / "existing.token"
    existing.write_text("an earlier token\n")
    return ["token", "create", "--token-file", str(existing), "--home", str(root / "token-home")]


def _refused(*argv: str, nowhere: bool = False, t5: bool = False) -> Prepare:
    """A refusal case: the argument list, with the home that the world asks for appended."""

    def prepare(root: Path, _patch: pytest.MonkeyPatch) -> list[str]:
        home = _nowhere(root) if nowhere else _t5(root) if t5 else None
        return [*argv] if home is None else [*argv, "--home", home]

    return prepare


def _ok(*argv: str, t5: bool = False) -> Prepare:
    def prepare(root: Path, _patch: pytest.MonkeyPatch) -> list[str]:
        return [*argv, "--home", _t5(root) if t5 else _nowhere(root)]

    return prepare


CASES: Final[tuple[Case, ...]] = (
    Case("ingest", EXIT_OK, _ok_ingest, ""),
    Case("rollup", EXIT_OK, _ok("rollup", t5=True), ""),
    Case("measures", EXIT_OK, _ok("measures", "a-skill", t5=True), ""),
    Case("leaders", EXIT_OK, _ok("leaders", t5=True), ""),
    Case("doctor", EXIT_OK, _ok("doctor"), ""),
    Case("prune", EXIT_OK, _ok("prune", "--dry-run", t5=True), ""),
    Case("otel-env", EXIT_OK, _ok("otel-env", "--user-ref", "ur-1"), ""),
    Case("token", EXIT_OK, _ok_token, ""),
    Case("ingest", EXIT_RUNTIME, _failed_ingest, "cannot ingest"),
    Case("rollup", EXIT_RUNTIME, _failed_rollup, BUSY_MESSAGE),
    Case("measures", EXIT_RUNTIME, _failed_measures, "cannot read the telemetry database"),
    Case("leaders", EXIT_RUNTIME, _failed_leaders, "cannot read the stored measures"),
    Case("doctor", EXIT_RUNTIME, _failed_doctor, "fail  otel_log_env"),
    Case("prune", EXIT_RUNTIME, _failed_prune, BUSY_MESSAGE),
    Case("otel-env", EXIT_RUNTIME, _failed_otel_env, "cannot render the telemetry environment"),
    Case("token", EXIT_RUNTIME, _failed_token, "cannot create the token file"),
    Case("ingest", EXIT_USAGE, _refused("ingest", nowhere=True), "give an OTLP/JSON FILE"),
    Case("rollup", EXIT_USAGE, _refused("rollup", nowhere=True), "no telemetry database at"),
    Case(
        "measures",
        EXIT_USAGE,
        _refused("measures", "a-skill", nowhere=True),
        "no telemetry database at",
    ),
    Case(
        "leaders",
        EXIT_USAGE,
        _refused("leaders", "--days", "5", t5=True),
        "stored windows exist for 28 and 7 days",
    ),
    Case("doctor", EXIT_USAGE, _refused("doctor", "--no-such-option"), "--no-such-option"),
    Case("prune", EXIT_USAGE, _refused("prune", nowhere=True), "no telemetry database at"),
    Case(
        "otel-env",
        EXIT_USAGE,
        _refused("otel-env", "--format", "managed", "--user-ref", "ur-1", nowhere=True),
        "is not available yet",
    ),
    Case("token", EXIT_USAGE, _refused_token, "token file exists"),
)


# --- the matrix --------------------------------------------------------------------------------


def test_the_exit_codes_are_the_numbers_of_the_table() -> None:
    assert (int(ExitCode.OK), int(ExitCode.NEGATIVE), int(ExitCode.USAGE)) == (0, 1, 2)
    assert (EXIT_OK, EXIT_RUNTIME, EXIT_USAGE) == (0, 1, 2)


def test_the_matrix_holds_each_command_against_each_code_exactly_once() -> None:
    cells = sorted((case.command, case.code) for case in CASES)
    assert cells == sorted((command, code) for command in COMMANDS for code in (0, 1, 2))


@pytest.mark.parametrize("case", CASES, ids=[f"{case.command}-exit{case.code}" for case in CASES])
def test_each_command_exits_with_the_code_of_its_cell(
    case: Case, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = cs.run(*case.prepare(tmp_path, monkeypatch))
    assert result.exit_code == case.code, (result.stdout, result.stderr)
    assert "Traceback" not in result.stdout + result.stderr
    assert result.exception is None or isinstance(result.exception, SystemExit)
    if case.code == EXIT_OK:
        assert result.stdout != ""
        assert result.stderr == ""
    elif case.command == "doctor" and case.code == EXIT_RUNTIME:
        assert result.stderr == ""  # the report is the output, whatever the exit code says
        assert case.says in result.stdout
    else:
        assert result.stdout == ""
        assert case.says in result.stderr


# --- typed errors are mapped, anything else is not ---------------------------------------------


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (StoreBusy("held"), EXIT_RUNTIME),
        (OtlpDecodeError(400, "bad body"), EXIT_RUNTIME),
        (TelemetryError("some store failure"), EXIT_RUNTIME),
        (OSError(errno.ENOSPC, "No space left on device", "/disk/x"), EXIT_RUNTIME),
        (ConfigError("bad config"), EXIT_USAGE),
        (UnsafeFile("symlink", "/tmp/x"), EXIT_USAGE),
    ],
    ids=["busy", "undecodable", "telemetry", "os-error", "config", "unsafe-file"],
)
def test_each_typed_error_has_its_code_and_leaves_stdout_empty(
    error: BaseException, code: int, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(typer.Exit) as raised, cp.mapped_errors("do the thing"):
        raise error
    captured = capsys.readouterr()
    assert raised.value.exit_code == code
    assert captured.out == ""
    assert captured.err != ""
    assert "Traceback" not in captured.err


@pytest.mark.parametrize("error", [RuntimeError, ValueError, KeyError], ids=lambda e: e.__name__)
def test_mapped_errors_lets_an_unexpected_exception_through(
    error: type[Exception], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(error, match=BOOM), cp.mapped_errors("do the thing"):
        raise error(BOOM)
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")


def _boom_in_decoder(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    patch.setattr(otlp, "decode_logs", _boom)
    return ["ingest", _body(root, json.dumps(t2_body()).encode()), "--home", str(root / "fresh")]


def _boom_in_measures(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    home = _t5(root)
    patch.setattr(cp, "compute_measures", _boom)
    return ["measures", "a-skill", "--home", home]


def _boom_in_leaders(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    home = _t5(root)
    patch.setattr(cp, "read_windows", _boom)
    return ["leaders", "--home", home]


def _boom_in_doctor(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    patch.setattr(dash_doctor, "run_checks", _boom)
    return ["doctor", "--home", _nowhere(root)]


def _boom_in_prune(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    home = _t5(root)
    patch.setattr(cp, "prune_rows", _boom)
    return ["prune", "--home", home]


def _boom_in_otel_env(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    patch.setattr(otel_env, "render", _boom)
    return ["otel-env", "--user-ref", "ur-1", "--home", _nowhere(root)]


def _boom_in_token(root: Path, patch: pytest.MonkeyPatch) -> list[str]:
    patch.setattr(secrets, "token_urlsafe", _boom)
    return ["token", "create", "--home", str(root / "token-home")]


UNEXPECTED: Final[dict[str, Prepare]] = {
    "ingest": _boom_in_decoder,
    "measures": _boom_in_measures,
    "leaders": _boom_in_leaders,
    "doctor": _boom_in_doctor,
    "prune": _boom_in_prune,
    "otel-env": _boom_in_otel_env,
    "token": _boom_in_token,
}


@pytest.mark.parametrize("command", sorted(UNEXPECTED))
def test_an_unexpected_exception_inside_a_command_reaches_the_caller_unmapped(
    command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = cs.run(*UNEXPECTED[command](tmp_path, monkeypatch))
    assert isinstance(result.exception, RuntimeError), (result.stdout, result.stderr)
    assert str(result.exception) == BOOM
    assert (result.stdout, result.stderr) == ("", "")  # nothing mapped, nothing printed


def test_rollup_alone_maps_an_unexpected_failure_to_exit_1_by_class_name_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one deliberate exception (R10): a stored value can ride inside its message."""
    home = _t5(tmp_path)
    monkeypatch.setattr(cp, "run_rollup", _boom)
    result = cs.run("rollup", "--home", home)
    assert result.exit_code == EXIT_RUNTIME
    assert result.stdout == ""
    assert result.stderr == "rollup failed: RuntimeError\n"
    assert BOOM not in result.stderr
