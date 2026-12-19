"""core.proc, review finding PROC-1, fix round: a program given through a link to its folder.

A path program is trusted by the folder it really lives in: `_resolve` compares the real path of
the folder of the program with the real path of every trusted entry. Both directions are pinned.

* The program is given through a link to its folder and the real folder is trusted: it starts.
  On macOS /tmp and /var are links to /private/tmp and /private/var, so a caller that builds a
  path from them passes exactly such a path. The only older test put the link on the trusted side,
  and the pytest tmp_path is already resolved, so a comparison that skips the real path of the
  program folder refused these callers (fail-closed, but a false refusal) and every test stayed
  green.
* A link inside a trusted folder that leads out of it: the program behind it is refused, because
  its real folder is not trusted. The program is the same one that starts once its real folder is
  trusted (the control), so the folder is the only thing that differs.

Each direction is run through `run`, `spawn_detached` and `exec_replace`, with a planted program
that writes a marker when it is started, so that a refusal is shown to have started nothing.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.core.test_proc import Replaced, base_env, marker_program, replacing, wait_until
from tests.core.test_proc_resolve import ENTRIES, start_run, start_spawn
from yakiire.core import proc
from yakiire.core.proc import ProcRefused

ARGS = ["--version"]
Trusted = Callable[[Path], list[Path]]

# The folder of the program is `real`; `link` leads to it. Whatever way the caller spells the
# trusted folder, the folder it names is the same one.
SPELLINGS = [
    pytest.param(lambda root: [root / "real"], id="real-folder"),
    pytest.param(lambda root: [root / "link"], id="the-link"),
    pytest.param(lambda root: [root / "real", root / "link"], id="both"),
]


def through_a_link(root: Path) -> tuple[str, Path]:
    """`root/real/gemini` with a link `root/link` to its folder; returns the program as `link`
    gives it, and the marker it writes."""
    marker = root / "marker"
    marker_program(root / "real", "gemini", marker)
    (root / "link").symlink_to(root / "real", target_is_directory=True)
    return str(root / "link" / "gemini"), marker


def out_through_a_link(root: Path) -> tuple[str, Path, Path, Path]:
    """`root/outside/gemini` and a link `root/trusted/out` to `root/outside`; returns the program as
    the link gives it, the trusted folder, the folder behind the link and the marker."""
    marker = root / "marker"
    marker_program(root / "outside", "gemini", marker)
    (root / "trusted").mkdir()
    (root / "trusted" / "out").symlink_to(root / "outside", target_is_directory=True)
    return str(root / "trusted" / "out" / "gemini"), root / "trusted", root / "outside", marker


# --- the program is given through a link to its (trusted) folder -----------------------------


@pytest.mark.parametrize("trusted", SPELLINGS)
def test_run_starts_a_program_given_through_a_link_to_its_trusted_folder(
    trusted: Trusted, tmp_path: Path
) -> None:
    program, marker = through_a_link(tmp_path)
    result = start_run([program, *ARGS], base_env(tmp_path), tmp_path, trusted(tmp_path))
    assert result.stdout == b"ran\n"
    assert marker.exists()


@pytest.mark.parametrize("trusted", SPELLINGS)
def test_spawn_detached_starts_a_program_given_through_a_link_to_its_trusted_folder(
    trusted: Trusted, tmp_path: Path
) -> None:
    program, marker = through_a_link(tmp_path)
    start_spawn([program, *ARGS], base_env(tmp_path), tmp_path, trusted(tmp_path))
    wait_until(marker.exists, "the detached program to start")


@pytest.mark.parametrize("trusted", SPELLINGS)
def test_exec_replace_is_handed_a_program_given_through_a_link_to_its_trusted_folder(
    trusted: Trusted, tmp_path: Path
) -> None:
    program, _ = through_a_link(tmp_path)
    with pytest.raises(Replaced) as caught:
        proc.exec_replace(
            [program, *ARGS],
            base_env(tmp_path),
            execvpe=replacing,
            trusted_dirs=trusted(tmp_path),
        )
    assert caught.value.file == program


# --- a link inside a trusted folder that leads out of it ----------------------------------------


@pytest.mark.parametrize("entry", ENTRIES)
def test_a_link_inside_a_trusted_folder_that_leads_out_of_it_is_refused(
    entry: Any, tmp_path: Path
) -> None:
    program, trusted, _, marker = out_through_a_link(tmp_path)
    with pytest.raises(ProcRefused, match="trusted"):
        entry([program, *ARGS], base_env(tmp_path), tmp_path, [trusted])
    assert not marker.exists()


def test_the_control_the_program_behind_that_link_starts_once_its_real_folder_is_trusted(
    tmp_path: Path,
) -> None:
    """Without this, a program that could never start would make the refusal above true."""
    program, trusted, outside, marker = out_through_a_link(tmp_path)
    result = start_run([program, *ARGS], base_env(tmp_path), tmp_path, [trusted, outside])
    assert result.stdout == b"ran\n"
    assert marker.exists()
