"""IC-09, the internal-error clause (priority High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-09 Exit-code matrix; an exception that is not a YakiireError leaves the CLI as exit 2 with
    'error: internal error' and no traceback (High).

The matrix itself is in test_ic_09_exit_code_matrix.py. This file holds the clause for the
exception that is not a YakiireError, for every command and not only for `scan` (the lead decided
that `main()` maps it, so no command can leave with a traceback).

The seam is a function a command calls. A child process (`python -I -c`, 30 s limit, home and
working folder in a temporary folder) replaces it, in every module that holds it, by one that
raises, then runs the real `main()`. A plain exception (a `RuntimeError` whose text carries a
marker and a path) must leave as exit 2, with the one line `error: internal error (TypeName)` on
standard error, no traceback and none of the text of the exception, in either stream. What Typer
handles by itself (a `typer.Exit`, a click usage error, a Ctrl-C) must still pass `main()`
untouched, and so must the commands that never fail.

`main()` is also run in this process, with the program (`cli.app`) replaced by one that raises
a given error: the exit it raises must keep that error as its cause, for a plain exception and
for a typed one alike, and standard error must hold exactly the one line.
"""

import builtins
import dataclasses
import signal
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import write_plugin, write_skill
from tests.support.adversarial import CLI_TIMEOUT_S, CliResult, cli_environment, run_cli
from tests.support.trees import write_tree
from yakiire import cli
from yakiire.core.errors import ConfigError, YakiireError

SENTINEL: Final = "SENTINEL-boom /home/someone/secret"
TRACEBACK: Final = "Traceback"
INTERNAL_ERROR: Final = "error: internal error"
USAGE_EXIT: Final = 2
INTERRUPT_EXIT: Final = 130
SEAM_EXIT: Final = 3
NO_HASH_MATCH: Final = "0" * 64

DRIVER: Final = """
import builtins
import sys

import typer

module_name, function_name, error_name = sys.argv[1:4]
module = __import__(module_name, fromlist=[function_name])
original = getattr(module, function_name)


def make_error(name):
    if name == "typed":
        from yakiire.core.errors import ConfigError

        return ConfigError("typed failure of the seam")
    if name == "exit-3":
        return typer.Exit(3)
    if name == "bad-parameter":
        return typer.BadParameter("bad value of the seam")
    if name == "local-class":

        class LocalBoom(Exception):
            pass

        return LocalBoom("{sentinel}")
    return getattr(builtins, name)("{sentinel}")


def boom(*args, **kwargs):
    raise make_error(error_name)


for loaded in list(sys.modules.values()):
    if getattr(loaded, "__name__", "").startswith("yakiire"):
        if vars(loaded).get(function_name) is original:
            setattr(loaded, function_name, boom)

from yakiire.cli import main

sys.argv = ["yakiire", *sys.argv[4:]]
main()
""".replace("{sentinel}", SENTINEL)


@dataclass(frozen=True, slots=True)
class Folders:
    """The three inputs the seams need, as the strings a command line takes."""

    clean: str
    plugin_clean: str
    text_clean: str


@dataclass(frozen=True, slots=True)
class Seam:
    """A function a command calls, and the command line that reaches it."""

    id: str
    module: str
    function: str
    command: str


SEAMS: Final = (
    Seam("scan-skill", "yakiire.security.scanner", "scan_skill", "scan skill {clean}"),
    Seam("scan-plugin", "yakiire.security.scanner", "scan_plugin", "scan plugin {plugin_clean}"),
    Seam("scan-text", "yakiire.security.textinput", "scan_text_bytes", "scan text {text_clean}"),
    Seam("lint-check", "yakiire.core.lint.engine", "lint_paths", "lint check {clean}"),
    Seam("lint-stages", "yakiire.core.lint.commands", "skills_under", "lint stages {clean}"),
    Seam("scan-hash", "yakiire.core.folderhash", "tree_manifest", "scan hash {clean}"),
)
SEAM_BY_ID: Final = {seam.id: seam for seam in SEAMS}
UNGUARDED_SEAMS: Final = (SEAM_BY_ID["lint-check"], SEAM_BY_ID["scan-hash"])


@pytest.fixture(scope="module")
def folders(tmp_path_factory: pytest.TempPathFactory) -> Folders:
    root = tmp_path_factory.mktemp("internal-error")
    return Folders(
        clean=str(write_skill(root, "clean")),
        plugin_clean=str(write_plugin(root, "plugclean")),
        text_clean=str(
            write_tree(root / "texts", {"clean.txt": b"A short, harmless note.\n"}) / "clean.txt"
        ),
    )


def run_with_seam(seam: Seam, error: str, folders: Folders) -> CliResult:
    """The real `main()` in a child process in which `seam` raises the error named `error`."""
    command = seam.command.format_map(dataclasses.asdict(folders)).split()
    argv = [sys.executable, "-I", "-c", DRIVER, seam.module, seam.function, error, *command]
    home = Path(folders.clean).parent
    done = subprocess.run(
        argv,
        cwd=home,
        env=cli_environment(None, home=home),
        capture_output=True,
        timeout=CLI_TIMEOUT_S,
        check=False,
    )
    return CliResult(
        done.returncode,
        done.stdout.decode("utf-8", "replace"),
        done.stderr.decode("utf-8", "replace"),
    )


def assert_nothing_of_the_exception_shows(done: CliResult) -> None:
    for stream in (done.stdout, done.stderr):
        assert TRACEBACK not in stream
        assert SENTINEL not in stream
        assert "secret" not in stream
        assert "/home/someone" not in stream


# --- a plain exception --------------------------------------------------------------------------


@pytest.mark.parametrize("seam", SEAMS, ids=[seam.id for seam in SEAMS])
def test_a_plain_exception_leaves_as_exit_2_with_no_traceback_and_none_of_its_text(
    seam: Seam, folders: Folders
) -> None:
    done = run_with_seam(seam, "RuntimeError", folders)
    assert done.returncode == USAGE_EXIT, done.stderr[-2000:]
    assert f"{INTERNAL_ERROR} (RuntimeError)" in done.stderr.splitlines()
    assert INTERNAL_ERROR not in done.stdout
    assert_nothing_of_the_exception_shows(done)


@pytest.mark.parametrize("seam", UNGUARDED_SEAMS, ids=[seam.id for seam in UNGUARDED_SEAMS])
@pytest.mark.parametrize(
    "error_type", [KeyError, PermissionError, RecursionError, MemoryError], ids=lambda e: e.__name__
)
def test_the_message_names_the_type_of_the_exception_and_nothing_else(
    seam: Seam, error_type: type[Exception], folders: Folders
) -> None:
    assert getattr(builtins, error_type.__name__) is error_type
    done = run_with_seam(seam, error_type.__name__, folders)
    assert done.returncode == USAGE_EXIT, done.stderr[-2000:]
    said = [line for line in done.stderr.splitlines() if INTERNAL_ERROR in line]
    assert said == [f"{INTERNAL_ERROR} ({error_type.__name__})"]
    assert_nothing_of_the_exception_shows(done)


@pytest.mark.parametrize("seam", UNGUARDED_SEAMS, ids=[seam.id for seam in UNGUARDED_SEAMS])
def test_a_class_made_inside_a_function_is_named_by_its_own_name_alone(
    seam: Seam, folders: Folders
) -> None:
    done = run_with_seam(seam, "local-class", folders)
    assert done.returncode == USAGE_EXIT, done.stderr[-2000:]
    said = [line for line in done.stderr.splitlines() if INTERNAL_ERROR in line]
    assert said == [f"{INTERNAL_ERROR} (LocalBoom)"]
    assert_nothing_of_the_exception_shows(done)


# --- main() itself, in this process -------------------------------------------------------------


@pytest.fixture
def own_sigpipe() -> Iterator[None]:
    """`main()` gives SIGPIPE its default action; hand this process its own handler back."""
    previous = signal.getsignal(signal.SIGPIPE)
    yield
    signal.signal(signal.SIGPIPE, previous)


def leave_main_with(monkeypatch: pytest.MonkeyPatch, failure: Exception) -> SystemExit:
    """What `main()` raises when the program (Typer's `app`) lets `failure` escape."""

    def broken_app() -> None:
        raise failure

    monkeypatch.setattr(cli, "app", broken_app)
    with pytest.raises(SystemExit) as left:
        cli.main()
    return left.value


@pytest.mark.usefixtures("own_sigpipe")
def test_main_keeps_a_plain_exception_as_the_cause_of_its_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    failure = RuntimeError(SENTINEL)
    left = leave_main_with(monkeypatch, failure)
    assert left.code == USAGE_EXIT
    assert left.__cause__ is failure
    shown = capsys.readouterr()
    assert shown.err == f"{INTERNAL_ERROR} (RuntimeError)\n"
    assert shown.out == ""


@pytest.mark.usefixtures("own_sigpipe")
@pytest.mark.parametrize(
    ("failure", "expected_exit"),
    [(ConfigError("a bad value"), USAGE_EXIT), (YakiireError("a failed command"), 1)],
    ids=["config-error", "base-error"],
)
def test_main_keeps_a_typed_error_with_its_message_its_code_and_its_cause(
    failure: YakiireError,
    expected_exit: int,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    left = leave_main_with(monkeypatch, failure)
    assert left.code == expected_exit
    assert left.__cause__ is failure
    shown = capsys.readouterr()
    assert shown.err == f"error: {failure}\n"
    assert shown.out == ""


# --- what is not a plain exception ---------------------------------------------------------------

type PassRow = tuple[str, str, int, str]
"""(id, the error the seam raises, the exit code, text standard error must hold or "")"""

PASS_ROWS: Final[tuple[PassRow, ...]] = (
    ("typer-exit", "exit-3", SEAM_EXIT, ""),
    ("ctrl-c", "KeyboardInterrupt", INTERRUPT_EXIT, ""),
    ("click-usage-error", "bad-parameter", USAGE_EXIT, "bad value of the seam"),
    ("typed-error", "typed", USAGE_EXIT, "typed failure of the seam"),
)


@pytest.mark.parametrize("seam", UNGUARDED_SEAMS, ids=[seam.id for seam in UNGUARDED_SEAMS])
@pytest.mark.parametrize("row", PASS_ROWS, ids=[row[0] for row in PASS_ROWS])
def test_what_typer_and_the_typed_errors_handle_still_passes_main_untouched(
    row: PassRow, seam: Seam, folders: Folders
) -> None:
    _, error, expected_exit, text = row
    done = run_with_seam(seam, error, folders)
    assert done.returncode == expected_exit, done.stderr[-2000:]
    assert text in done.stderr
    for stream in (done.stdout, done.stderr):
        assert INTERNAL_ERROR not in stream
        assert TRACEBACK not in stream


type RunRow = tuple[str, str, int, str]
"""(id, the command line with {clean}, the exit code, text standard output must hold or "")"""

RUN_ROWS: Final[tuple[RunRow, ...]] = (
    ("version", "--version", 0, "yakiire "),
    ("help", "--help", 0, "scan"),
    ("unknown-command", "nope", USAGE_EXIT, ""),
    ("missing-argument", "lint check", USAGE_EXIT, ""),
    ("clean-hash", "scan hash {clean}", 0, ""),
    ("wrong-hash", f"scan hash {{clean}} --verify {NO_HASH_MATCH}", 1, ""),
)


@pytest.mark.parametrize("row", RUN_ROWS, ids=[row[0] for row in RUN_ROWS])
def test_the_clean_runs_and_the_usage_errors_never_say_internal_error(
    row: RunRow, folders: Folders
) -> None:
    _, template, expected_exit, word = row
    argv = template.format(clean=folders.clean).split()
    done = run_cli(argv, cwd=Path(folders.clean).parent)
    assert done.returncode == expected_exit, done.stderr[-2000:]
    assert word in done.stdout
    for stream in (done.stdout, done.stderr):
        assert INTERNAL_ERROR not in stream
        assert TRACEBACK not in stream
