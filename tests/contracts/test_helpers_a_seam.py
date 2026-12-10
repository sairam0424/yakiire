"""What `helpers_a` promises about raising an exception at a seam of a command.

Not a contract. The two IC-09 files stand on `run_with_seam` and on the table of seams: a helper
that did less than its name says (raised another error, carried none of the marker text the
contract files look for, ran in the wrong folder, took in the environment of the test run or the
import path of the working folder) would let IC-09 pass for the wrong reason.

The probe is the seam `main` itself: `main()` then raises the error before any handler of the
program can catch it, so the error shows in the traceback of the child and its text can be read.
The other probes use a seam that the command never reaches, so the command runs as it would
without any seam.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import (
    OTHER_SEAMS,
    SCAN_SEAMS,
    SEAMS,
    SENTINEL,
    Seam,
    run_with_seam,
    write_skill,
)
from tests.support.adversarial import run_cli

PROBE: Final = Seam("probe", "yakiire.cli", "main", "")
UNREACHED: Final = Seam("unreached", "yakiire.security.scanner", "scan_plugin", "")
SEAM_IDS: Final = (
    "scan-skill",
    "scan-plugin",
    "scan-text",
    "lint-check",
    "lint-stages",
    "scan-hash",
)
SCAN_SEAM_COUNT: Final = 3
COMMAND_WORDS: Final = {
    "scan-skill": ("scan", "skill"),
    "scan-plugin": ("scan", "plugin"),
    "scan-text": ("scan", "text"),
    "lint-check": ("lint", "check"),
    "lint-stages": ("lint", "stages"),
    "scan-hash": ("scan", "hash"),
}
HASH_LENGTH: Final = 64
MARKER_PATH: Final = "/home/someone"
MARKER_WORD: Final = "secret"
ANSI_ESCAPE: Final = "\x1b["
PLANTED_MODULE: Final = 'raise SystemExit("the planted module was imported")\n'
FAILED_EXIT: Final = 1


def test_the_table_of_seams_names_the_six_commands_in_order() -> None:
    assert tuple(seam.id for seam in SEAMS) == SEAM_IDS
    assert SEAMS[:SCAN_SEAM_COUNT] == SCAN_SEAMS
    assert SEAMS[SCAN_SEAM_COUNT:] == OTHER_SEAMS
    for seam in SEAMS:
        assert tuple(seam.command.split()[:2]) == COMMAND_WORDS[seam.id]


def test_the_marker_text_holds_the_path_and_the_word_the_contract_files_look_for() -> None:
    assert MARKER_PATH in SENTINEL
    assert MARKER_WORD in SENTINEL


@pytest.mark.parametrize(
    ("error", "shown"),
    [
        ("RuntimeError", f"RuntimeError: {SENTINEL}"),
        ("ValueError", f"ValueError: {SENTINEL}"),
        ("KeyError", f"KeyError: {SENTINEL!r}"),
        ("local-class", f"LocalBoom: {SENTINEL}"),
        ("typed", "ConfigError: typed failure of the seam"),
        ("bad-parameter", "BadParameter: bad value of the seam"),
        ("exit-3", "Exit: 3"),
    ],
)
def test_the_seam_raises_the_error_it_is_asked_for_with_the_marker_text(
    error: str, shown: str, tmp_path: Path
) -> None:
    done = run_with_seam(PROBE, error, ["--version"], tmp_path)
    assert done.returncode == FAILED_EXIT, done.stderr[-2000:]
    assert done.stderr.strip().splitlines()[-1].endswith(shown)
    assert done.stdout == ""


def test_the_child_works_in_the_folder_it_was_given(tmp_path: Path) -> None:
    write_skill(tmp_path, "demo")
    done = run_with_seam(UNREACHED, "RuntimeError", ["scan", "hash", "demo"], tmp_path)
    assert done.returncode == 0, done.stderr[-2000:]
    assert len(done.stdout.split()[0]) == HASH_LENGTH


def test_a_run_that_is_told_to_colour_its_output_prints_the_escape_the_next_test_looks_for(
    tmp_path: Path,
) -> None:
    done = run_cli(["lint", "check"], cwd=tmp_path, env={"FORCE_COLOR": "1"})
    assert done.returncode == 2, done.stderr[-2000:]
    assert ANSI_ESCAPE in done.stderr


def test_the_child_does_not_take_in_the_environment_of_the_test_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    done = run_with_seam(UNREACHED, "RuntimeError", ["lint", "check"], tmp_path)
    assert done.returncode == 2, done.stderr[-2000:]
    assert done.stderr.strip() != ""
    assert ANSI_ESCAPE not in done.stderr
    assert ANSI_ESCAPE not in done.stdout


def test_the_child_does_not_import_a_module_planted_in_its_working_folder(tmp_path: Path) -> None:
    write_skill(tmp_path, "demo")
    (tmp_path / "typer.py").write_text(PLANTED_MODULE, encoding="utf-8")
    done = run_with_seam(UNREACHED, "RuntimeError", ["scan", "hash", "demo"], tmp_path)
    assert done.returncode == 0, done.stderr[-2000:]
