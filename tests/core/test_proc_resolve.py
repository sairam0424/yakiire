"""core.proc, review finding PROC-1: a program is started from a folder proc itself vouches for.

A bare name is resolved by proc on the PATH of the given environment (every folder of it absolute)
and the absolute file found is what starts. A name with a separator is started only when it is an
absolute path whose folder is in the caller's `trusted_dirs`. The running Python stays allowed by
its exact path. Each refusal is shown for all three entry points, with a planted program that
writes a marker when it is started, so that a refusal is shown to have started nothing.
"""

import os
import traceback
from pathlib import Path
from typing import Any

import pytest

from tests.core.test_proc import (
    CAP,
    PYTHON,
    Replaced,
    marker_program,
    never_exec,
    pinned_env,
    replacing,
    wait_until,
)
from yakiire.core import proc
from yakiire.core.proc import ProcRefused, ProgramNotFound

GIT_TAIL = ["rev-parse", "--show-toplevel"]


def _trust(trusted: Any) -> dict[str, Any]:
    return {"trusted_dirs": trusted} if trusted is not None else {}


def start_run(argv: Any, env: Any, home: Path, trusted: Any = None) -> Any:
    return proc.run(argv, cwd=home, env=env, timeout_s=5.0, max_output_bytes=CAP, **_trust(trusted))


def start_spawn(argv: Any, env: Any, home: Path, trusted: Any = None) -> Any:
    return proc.spawn_detached(
        argv, cwd=home, env=env, log_path=home / "detached.log", **_trust(trusted)
    )


def start_exec(argv: Any, env: Any, home: Path, trusted: Any = None) -> Any:
    return proc.exec_replace(argv, env, execvpe=never_exec, **_trust(trusted))


ENTRIES = [
    pytest.param(start_run, id="run"),
    pytest.param(start_spawn, id="spawn_detached"),
    pytest.param(start_exec, id="exec_replace"),
]
BAD_PATHS = [".:/usr/bin", ":/usr/bin", "rel:/usr/bin", "/usr/bin:", "/usr/bin::/bin", "/usr/bin:."]


# --- a program given by path --------------------------------------------------------------------


@pytest.mark.parametrize("entry", ENTRIES)
def test_a_planted_program_given_by_absolute_path_is_refused(entry: Any, tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    evil = marker_program(tmp_path / "evil", "git", marker)
    with pytest.raises(ProcRefused, match="absolute"):
        entry([evil, *GIT_TAIL], pinned_env(tmp_path), tmp_path)
    assert not marker.exists()


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("name", ["./git", "evil/git", "../evil/git", "git/"])
def test_a_program_given_by_a_relative_path_is_refused(
    entry: Any, name: str, tmp_path: Path
) -> None:
    marker = tmp_path / "marker"
    marker_program(tmp_path / "evil", "git", marker)
    with pytest.raises(ProcRefused):
        entry([name, *GIT_TAIL], pinned_env(tmp_path), tmp_path / "evil")
    assert not marker.exists()


@pytest.mark.parametrize("entry", ENTRIES)
def test_a_relative_path_is_refused_even_when_the_folder_is_trusted(
    entry: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The probe of PROC-1: the caller stands in a trusted folder that holds a good git, the child
    # is given an untrusted working folder that holds a planted git. `./git` names the good one
    # for a check made in the caller's folder and the planted one for the child that starts it:
    # only the rule that a path must be absolute tells them apart.
    marker, trusted_marker = tmp_path / "marker", tmp_path / "trusted-marker"
    marker_program(tmp_path / "trusted", "git", trusted_marker)
    marker_program(tmp_path / "evil", "git", marker)
    monkeypatch.chdir(tmp_path / "trusted")
    with pytest.raises(ProcRefused, match="absolute"):
        entry(["./git", *GIT_TAIL], pinned_env(tmp_path), tmp_path / "evil", [tmp_path / "trusted"])
    assert not marker.exists()
    assert not trusted_marker.exists()


def test_a_program_in_a_trusted_folder_is_started(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    git = marker_program(tmp_path / "bin", "git", marker)
    result = start_run([git, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [tmp_path / "bin"])
    assert result.stdout == b"ran\n"
    assert marker.exists()


def test_a_detached_program_in_a_trusted_folder_is_started(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    git = marker_program(tmp_path / "bin", "git", marker)
    start_spawn([git, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [str(tmp_path / "bin")])
    wait_until(marker.exists, "the detached program to start")


def test_exec_replace_is_handed_a_program_in_a_trusted_folder(tmp_path: Path) -> None:
    git = marker_program(tmp_path / "bin", "git", tmp_path / "marker")
    with pytest.raises(Replaced) as caught:
        proc.exec_replace(
            [git, *GIT_TAIL],
            pinned_env(tmp_path),
            execvpe=replacing,
            trusted_dirs=[tmp_path / "bin"],
        )
    assert caught.value.file == git


@pytest.mark.parametrize("entry", ENTRIES)
def test_a_program_in_another_folder_than_the_trusted_one_is_refused(
    entry: Any, tmp_path: Path
) -> None:
    marker = tmp_path / "marker"
    marker_program(tmp_path / "bin", "git", tmp_path / "other-marker")
    evil = marker_program(tmp_path / "evil", "git", marker)
    with pytest.raises(ProcRefused, match="trusted"):
        entry([evil, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [tmp_path / "bin"])
    assert not marker.exists()


@pytest.mark.parametrize("entry", ENTRIES)
def test_dot_dot_does_not_lead_out_of_the_trusted_folder(entry: Any, tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    marker_program(tmp_path / "evil", "git", marker)
    (tmp_path / "bin").mkdir()
    sneaky = f"{tmp_path / 'bin'}{os.sep}..{os.sep}evil{os.sep}git"
    with pytest.raises(ProcRefused, match="trusted"):
        entry([sneaky, *GIT_TAIL], pinned_env(tmp_path), tmp_path, [tmp_path / "bin"])
    assert not marker.exists()


def test_a_trusted_folder_is_compared_after_its_symbolic_links_are_resolved(
    tmp_path: Path,
) -> None:
    git = marker_program(tmp_path / "bin", "git", tmp_path / "marker")
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "bin")
    with pytest.raises(Replaced):
        proc.exec_replace(
            [git, *GIT_TAIL], pinned_env(tmp_path), execvpe=replacing, trusted_dirs=[link]
        )


@pytest.mark.parametrize(
    "trusted", [["relative/bin"], [""], ["../bin"], "/usr/bin", Path("/usr/bin"), [3]]
)
def test_a_trusted_folder_list_that_is_not_absolute_folders_is_refused(
    trusted: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    git = marker_program(tmp_path / "bin", "git", tmp_path / "marker")
    monkeypatch.chdir(tmp_path / "bin")  # so that "" and "../bin" name the folder of the program
    with pytest.raises(ProcRefused):
        start_run([git, *GIT_TAIL], pinned_env(tmp_path), tmp_path, trusted)
    assert not (tmp_path / "marker").exists()


def test_a_trusted_path_to_a_file_that_is_not_there_is_a_typed_error(tmp_path: Path) -> None:
    (tmp_path / "bin").mkdir()
    with pytest.raises(ProgramNotFound) as caught:
        start_run(
            [str(tmp_path / "bin" / "git"), *GIT_TAIL],
            pinned_env(tmp_path),
            tmp_path,
            [tmp_path / "bin"],
        )
    assert caught.value.program == "git"


def test_the_running_python_needs_no_trusted_folder(tmp_path: Path) -> None:
    result = start_run([PYTHON, "-I", "-c", "print('py')"], {"PATH": "/usr/bin:/bin"}, tmp_path)
    assert result.stdout == b"py\n"


# --- a bare name: resolved by proc on an absolute PATH -------------------------------------------


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("path", BAD_PATHS)
def test_a_path_with_an_empty_or_relative_folder_is_refused(
    entry: Any, path: str, tmp_path: Path
) -> None:
    marker = tmp_path / "marker"
    evil = tmp_path / "evil"
    marker_program(evil, "git", marker)
    marker_program(evil / "rel", "git", marker)
    with pytest.raises(ProcRefused, match="PATH"):
        entry(["git", *GIT_TAIL], {**pinned_env(tmp_path), "PATH": path}, evil)
    assert not marker.exists()


@pytest.mark.parametrize("entry", ENTRIES)
def test_a_bare_name_needs_a_path_in_the_environment(entry: Any, tmp_path: Path) -> None:
    env = {name: value for name, value in pinned_env(tmp_path).items() if name != "PATH"}
    with pytest.raises(ProcRefused, match="PATH"):
        entry(["git", *GIT_TAIL], env, tmp_path)


def test_a_bare_name_on_an_absolute_path_starts_the_program_found_there(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    marker_program(tmp_path / "bin", "git", marker)
    env = {**pinned_env(tmp_path), "PATH": str(tmp_path / "bin")}
    result = start_run(["git", *GIT_TAIL], env, tmp_path)
    assert result.stdout == b"ran\n"
    assert marker.exists()


def test_a_bare_name_passes_over_a_folder_and_a_file_that_cannot_be_started(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "marker"
    (tmp_path / "first" / "git").mkdir(parents=True)
    plain = tmp_path / "second" / "git"
    plain.parent.mkdir()
    plain.write_text("#!/bin/sh\n", encoding="utf-8")
    plain.chmod(0o644)
    marker_program(tmp_path / "third", "git", marker)
    path = os.pathsep.join(str(tmp_path / name) for name in ("first", "second", "third"))
    start_run(["git", *GIT_TAIL], {**pinned_env(tmp_path), "PATH": path}, tmp_path)
    assert marker.exists()


def test_a_bare_name_that_is_nowhere_on_the_path_is_a_typed_error(tmp_path: Path) -> None:
    env = {**pinned_env(tmp_path), "PATH": str(tmp_path / "empty")}
    with pytest.raises(ProgramNotFound, match="No such file or directory") as caught:
        start_run(["git", *GIT_TAIL], env, tmp_path)
    assert caught.value.program == "git"


def test_exec_replace_is_handed_the_absolute_file_found_on_the_path(tmp_path: Path) -> None:
    gemini = marker_program(tmp_path / "bin", "gemini", tmp_path / "marker")
    with pytest.raises(Replaced) as caught:
        proc.exec_replace(
            ["gemini", "--version"], {"PATH": str(tmp_path / "bin")}, execvpe=replacing
        )
    assert caught.value.file == gemini
    assert caught.value.argv == [gemini, "--version"]


# --- a refusal never shows the path or the PATH it refused -------------------------------------

NEEDLE = "PATH-NEEDLE-5b9a"
PLANTED_KINDS = [
    "absolute-untrusted",
    "absolute-without-trusted-folders",
    "sibling-whose-name-starts-with-the-trusted-name",
    "dot-dot-out-of-the-trusted-folder",
    "relative-from-here",
    "relative-dot-dot",
]


def shown_texts(error: BaseException) -> list[str]:
    """Every text of `error` that a caller, a log or a traceback could show."""
    return [
        str(error),
        repr(error),
        *map(str, error.args),
        "".join(traceback.format_exception(error)),
    ]


def planted_path(kind: str, home: Path) -> tuple[str, Any, Path]:
    """(the program as the caller names it, the trusted folders it gives, the folder to stand in);
    NEEDLE is in the name of the program."""
    evil = marker_program(home / f"evil-{NEEDLE}", "git", home / "marker")
    sibling = marker_program(home / f"bin-{NEEDLE}", "git", home / "marker")
    (home / "bin").mkdir(exist_ok=True)
    trusted = [home / "bin"]
    out_of_it = f"{home / 'bin'}{os.sep}..{os.sep}evil-{NEEDLE}{os.sep}git"
    cases = {
        "absolute-untrusted": (evil, trusted, home),
        "absolute-without-trusted-folders": (evil, None, home),
        "sibling-whose-name-starts-with-the-trusted-name": (sibling, trusted, home),
        "dot-dot-out-of-the-trusted-folder": (out_of_it, trusted, home),
        "relative-from-here": (f"evil-{NEEDLE}{os.sep}git", trusted, home),
        "relative-dot-dot": (f"..{os.sep}evil-{NEEDLE}{os.sep}git", trusted, home / "bin"),
    }
    return cases[kind]


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("kind", PLANTED_KINDS)
def test_a_refusal_of_a_program_path_does_not_show_the_path(
    entry: Any, kind: str, tmp_path: Path
) -> None:
    program, trusted, standing = planted_path(kind, tmp_path)
    with pytest.raises(ProcRefused, match="trusted") as caught:
        entry([program, *GIT_TAIL], pinned_env(tmp_path), standing, trusted)
    assert [text for text in shown_texts(caught.value) if NEEDLE in text] == []
    assert not (tmp_path / "marker").exists()


@pytest.mark.parametrize("entry", ENTRIES)
def test_a_refusal_of_a_bad_path_variable_does_not_show_its_value(
    entry: Any, tmp_path: Path
) -> None:
    env = {**pinned_env(tmp_path), "PATH": f"rel-{NEEDLE}{os.pathsep}/usr/bin"}
    with pytest.raises(ProcRefused, match="PATH") as caught:
        entry(["git", *GIT_TAIL], env, tmp_path)
    assert [text for text in shown_texts(caught.value) if NEEDLE in text] == []
