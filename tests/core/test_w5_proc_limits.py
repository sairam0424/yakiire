"""W5-U14: two limits of `core.proc.run` and the PATH refusal (R-9).

Timeout: only "positive and finite" was checked, so `timeout_s=1e9` reached the poll call and failed
with an OverflowError on Linux, long after the program had started. `run` now refuses a timeout
above `MAX_TIMEOUT_S` (86400 seconds, one day) with a ValueError on every platform, before the
program starts; the cap itself is accepted.

PATH: one empty or relative folder refused the whole PATH without saying which. The refusal now
names the number of the first folder that is not absolute (counted from 1, an empty folder counts,
`PATH=''` is folder 1) and never shows the folder, and an environment without a PATH says so.

Every call goes through the real `proc.run`, `proc.spawn_detached` or `proc.exec_replace`; a refusal
is shown to have started nothing with a planted program that writes a marker.
"""

import math
import os
import sys
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final, NoReturn

import pytest

from yakiire.core import proc
from yakiire.core.proc import ProcRefused

CAP: Final = 1_048_576
DAY_S: Final = 86_400.0
NEEDLE: Final = "PATH-NEEDLE-14c7e"
BARE: Final = "gemini"


def planted(folder: Path, marker: Path) -> Path:
    """An executable called `gemini` in `folder` that writes `marker` when it starts."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / BARE
    body = f"import pathlib\npathlib.Path({str(marker)!r}).write_text('started')"
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def start_run(env: dict[str, str], home: Path) -> Any:
    return proc.run([BARE], cwd=home, env=env, timeout_s=5.0, max_output_bytes=CAP)


def start_spawn(env: dict[str, str], home: Path) -> Any:
    return proc.spawn_detached([BARE], cwd=home, env=env, log_path=home / "detached.log")


def never_exec(file: str, argv: list[str], env: dict[str, str]) -> NoReturn:
    raise AssertionError(f"exec_replace started {file}")


def start_exec(env: dict[str, str], home: Path) -> Any:
    return proc.exec_replace([BARE], env, execvpe=never_exec)


Entry = Callable[[dict[str, str], Path], Any]
ENTRIES = [
    pytest.param(start_run, id="run"),
    pytest.param(start_spawn, id="spawn_detached"),
    pytest.param(start_exec, id="exec_replace"),
]
# (the PATH value, the number of the first folder that is not absolute)
BAD_PATHS = [
    pytest.param("", 1, id="empty-string"),
    pytest.param(":/usr/bin", 1, id="leading-empty"),
    pytest.param("rel:/usr/bin", 1, id="leading-relative"),
    pytest.param(".:/usr/bin", 1, id="leading-dot"),
    pytest.param("/usr/bin::/bin", 2, id="middle-empty"),
    pytest.param("/usr/bin:rel:/bin", 2, id="middle-relative"),
    pytest.param("/usr/bin:", 2, id="trailing-empty"),
    pytest.param("/usr/bin:.", 2, id="trailing-dot"),
    pytest.param("/usr/bin:/bin:rel", 3, id="third-relative"),
    pytest.param("/usr/bin:/bin:", 3, id="third-trailing-empty"),
    pytest.param("/usr/bin:rel:other:", 2, id="several-bad-names-the-first"),
]


# --- the timeout cap -----------------------------------------------------------------------------


def test_the_cap_is_one_day() -> None:
    assert proc.MAX_TIMEOUT_S == DAY_S


@pytest.mark.parametrize(
    "timeout_s",
    [
        pytest.param(1e9, id="a-billion"),
        pytest.param(math.nextafter(DAY_S, math.inf), id="just-over"),
    ],
)
def test_a_timeout_above_the_cap_is_a_value_error_and_nothing_starts(
    timeout_s: float, tmp_path: Path
) -> None:
    marker = tmp_path / "marker"
    planted(tmp_path / "bin", marker)
    with pytest.raises(
        ValueError, match=r"timeout_s must be at most 86400 seconds, got "
    ) as caught:
        proc.run(
            [BARE],
            cwd=tmp_path,
            env={"PATH": str(tmp_path / "bin")},
            timeout_s=timeout_s,
            max_output_bytes=CAP,
        )
    assert str(caught.value) == f"timeout_s must be at most 86400 seconds, got {timeout_s}"
    assert not marker.exists()


def test_a_timeout_equal_to_the_cap_is_accepted(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    planted(tmp_path / "bin", marker)
    result = proc.run(
        [BARE],
        cwd=tmp_path,
        env={"PATH": str(tmp_path / "bin")},
        timeout_s=DAY_S,
        max_output_bytes=CAP,
    )
    assert result.returncode == 0
    assert marker.exists()


@pytest.mark.parametrize("timeout_s", [0.0, -1.0, math.inf, math.nan])
def test_the_older_limit_still_refuses_what_is_not_positive_and_finite(
    timeout_s: float, tmp_path: Path
) -> None:
    with pytest.raises(ValueError, match="positive and finite"):
        proc.run(
            [sys.executable, "-I", "-c", "pass"],
            cwd=tmp_path,
            env={"PATH": "/usr/bin:/bin"},
            timeout_s=timeout_s,
            max_output_bytes=CAP,
        )


# --- the PATH refusal names the folder by its number ---------------------------------------------


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(("path", "number"), BAD_PATHS)
def test_a_bad_path_is_refused_by_the_number_of_its_first_bad_folder(
    entry: Entry, path: str, number: int, tmp_path: Path
) -> None:
    marker = tmp_path / "marker"
    evil = tmp_path / "evil"
    planted(evil, marker)
    planted(evil / "rel", marker)
    with pytest.raises(ProcRefused) as caught:
        entry({"PATH": path}, evil)
    assert (
        str(caught.value)
        == f"{BARE} is refused: PATH entry number {number} is not an absolute folder"
    )
    assert not marker.exists()


@pytest.mark.parametrize("entry", ENTRIES)
def test_a_bare_name_without_a_path_says_the_path_is_not_set(entry: Entry, tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    planted(tmp_path, marker)
    with pytest.raises(ProcRefused) as caught:
        entry({"HOME": str(tmp_path)}, tmp_path)
    assert str(caught.value) == f"{BARE} is refused: PATH is not set"
    assert not marker.exists()


@pytest.mark.parametrize("entry", ENTRIES)
def test_the_refusal_names_the_number_and_never_the_folder(entry: Entry, tmp_path: Path) -> None:
    env = {"PATH": f"/usr/bin{os.pathsep}rel-{NEEDLE}{os.pathsep}/bin"}
    with pytest.raises(ProcRefused) as caught:
        entry(env, tmp_path)
    shown = "".join(traceback.format_exception(caught.value))
    assert "PATH entry number 2 is not" in shown
    assert NEEDLE not in shown
    assert "rel-" not in shown


def test_an_absolute_path_whose_second_folder_holds_the_program_still_starts_it(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "marker"
    planted(tmp_path / "second", marker)
    (tmp_path / "first").mkdir()
    path = os.pathsep.join(str(tmp_path / name) for name in ("first", "second"))
    result = start_run({"PATH": path}, tmp_path)
    assert result.returncode == 0
    assert marker.exists()
