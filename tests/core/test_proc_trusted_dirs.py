"""core.proc, review finding PROC-1, fix round: a `trusted_dirs` entry that is not an absolute path.

os.path.realpath resolves a relative or empty entry against the working folder of the CALLER, so
["."] or [""] would trust whatever folder the caller stands in. The older case of
test_proc_resolve.py used entries that never equal the folder of the planted program, and was
refused by the other branch ("not in a trusted folder"). Here the caller stands in the folder of the
program, or right above it, the program is given by its absolute path, and the entry names that
folder in a relative way: the entry is the only thing that can be the reason for the refusal. The
message is matched too ("trusted folder number N"), which only the entry check says.
"""

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.core.test_proc import marker_program, pinned_env, wait_until
from tests.core.test_proc_resolve import ENTRIES, GIT_TAIL, start_run
from yakiire.core.proc import ProcRefused

Trusted = Callable[[Path], list[Any]]

INSIDE = "inside"  # the caller stands in the folder of the program
ABOVE = "above"  # the caller stands one folder above it
CASES = [
    pytest.param(INSIDE, lambda home: ["."], id="dot"),
    pytest.param(INSIDE, lambda home: [""], id="empty"),
    pytest.param(INSIDE, lambda home: [Path(".")], id="path-dot"),
    pytest.param(INSIDE, lambda home: [os.path.join("..", "bin")], id="dotdot-and-back"),
    pytest.param(ABOVE, lambda home: ["bin"], id="folder-name"),
    pytest.param(ABOVE, lambda home: [os.path.join(".", "bin")], id="dot-slash-folder-name"),
    pytest.param(ABOVE, lambda home: [Path("bin")], id="path-folder-name"),
    pytest.param(
        INSIDE, lambda home: [str(home / "elsewhere"), "."], id="one-absolute-one-relative"
    ),
    pytest.param(ABOVE, lambda home: ["bin", str(home / "bin")], id="relative-then-absolute"),
]


def standing(stand: str, home: Path) -> Path:
    return home / "bin" if stand == INSIDE else home


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(("stand", "trusted"), CASES)
def test_a_relative_trusted_folder_is_refused_even_when_it_names_the_folder_of_the_program(
    entry: Any, stand: str, trusted: Trusted, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "marker"
    program = marker_program(tmp_path / "bin", "git", marker)
    assert os.path.isabs(program)
    monkeypatch.chdir(standing(stand, tmp_path))
    with pytest.raises(ProcRefused, match="trusted folder number"):
        entry([program, *GIT_TAIL], pinned_env(tmp_path), tmp_path, trusted(tmp_path))
    assert not marker.exists()


@pytest.mark.parametrize("stand", [INSIDE, ABOVE])
def test_the_control_the_same_program_starts_when_its_folder_is_an_absolute_entry(
    stand: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without this, a program that could never start would make every refusal above true."""
    marker = tmp_path / "marker"
    program = marker_program(tmp_path / "bin", "git", marker)
    monkeypatch.chdir(standing(stand, tmp_path))
    result = start_run([program, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [tmp_path / "bin"])
    assert result.stdout == b"ran\n"
    assert marker.exists()


# --- the folder of the program is exactly one of the trusted folders ------------------------------

NEIGHBOURS = [
    pytest.param("bin/sub", "bin", id="program-in-a-subfolder-of-the-trusted-folder"),
    pytest.param("bin-evil", "bin", id="program-in-a-sibling-named-like-the-trusted-folder"),
    pytest.param("bin", "bin/sub", id="program-in-the-folder-above-the-trusted-folder"),
    pytest.param("bin", "bin-evil", id="program-in-a-folder-the-trusted-name-starts-with"),
]


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(("where", "trusted"), NEIGHBOURS)
def test_a_folder_that_only_looks_like_the_trusted_one_is_refused(
    entry: Any, where: str, trusted: str, tmp_path: Path
) -> None:
    """A rule on the prefix of the path ("startswith") would accept every case here; the folder of
    the program must be EXACTLY one of trusted_dirs (PROC-1)."""
    marker = tmp_path / "marker"
    program = marker_program(tmp_path / where, "git", marker)
    (tmp_path / trusted).mkdir(parents=True, exist_ok=True)
    with pytest.raises(ProcRefused, match="trusted"):
        entry([program, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [tmp_path / trusted])
    assert not marker.exists()


@pytest.mark.parametrize("entry", ENTRIES)
def test_the_control_the_program_in_the_trusted_folder_itself_starts_beside_its_neighbours(
    entry: Any, tmp_path: Path
) -> None:
    """Without this, a layout that could never start a program would make every refusal above
    true: the program is in `bin` itself, the neighbours exist and hold programs of their own."""
    marker = tmp_path / "marker"
    marker_program(tmp_path / "bin" / "sub", "git", tmp_path / "other-marker")
    marker_program(tmp_path / "bin-evil", "git", tmp_path / "other-marker")
    program = marker_program(tmp_path / "bin", "git", marker)
    try:
        entry([program, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [tmp_path / "bin"])
    except AssertionError as error:  # exec_replace: handed to never_exec, which says it would start
        assert "about to be started" in str(error)
    else:
        wait_until(marker.exists, "the program of the trusted folder to start")
    assert not (tmp_path / "other-marker").exists()
