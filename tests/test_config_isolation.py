"""config.yaml is not needed and cannot get in the way: `lint` and `scan` work without it.

The README says that `lint` and `scan` work without a `config.yaml`. Only `yakiire doctor` reads
that file; this file pins that the four commands below do not look at it, and it fails on the day
one of them starts to and does not survive a bad file. With a deliberately broken `config.yaml` in
`$YAKIIRE_HOME` (a text that is not valid, a value that is refused, bytes that are not UTF-8, a
YAML alias bomb, a file over the size limit, and a folder, a link to `/dev/zero` and a named
pipe called `config.yaml`), `lint check`, `lint rules`, `scan skill` and `scan hash` give the
same exit code, the same standard output and the same standard error as with no file at all. A
`config.yaml` in the working folder (which D-S12-11 says a project file cannot use) changes
nothing either.

This pins behaviour that exists, so it is green before any loader is wired anywhere. What makes
it more than a restatement is the list of variants: each is a way a configuration reader could
fail (raise, hang, exit 2) and the commands must not notice.
"""

import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import write_skill
from tests.support.adversarial import CliResult, run_cli

FILENAME: Final = "config.yaml"
LIMIT_BYTES: Final = 262_144  # 256 KiB: the size above which the loader refuses the file
TEN_SECONDS: Final = 10.0
APPROVAL_ON: Final = "scanner:\n  approve_without_tty: true\n"
ALIAS_BOMB: Final = "a: &a [x, y]\nb: &b [*a, *a]\nc: [*b, *b]\n"
COMMANDS: Final[dict[str, list[str]]] = {
    "lint-check": ["lint", "check", "{skill}"],
    "lint-rules": ["lint", "rules"],
    "scan-skill": ["scan", "skill", "{skill}"],
    "scan-hash": ["scan", "hash", "{skill}"],
}


def _text(content: bytes) -> Callable[[Path], None]:
    def build(config: Path) -> None:
        config.write_bytes(content)

    return build


def _fifo(config: Path) -> None:
    os.mkfifo(config)


def _link_to_zero(config: Path) -> None:
    config.symlink_to("/dev/zero")


def _directory(config: Path) -> None:
    config.mkdir()


VARIANTS: Final[dict[str, Callable[[Path], None]]] = {
    "not-yaml": _text(b"scanner: [unclosed\n  - {\n"),
    "refused-value": _text(b"scanner:\n  approve_without_tty: yes\n"),
    "unknown-key": _text(b"trace: {content: {enabled: true}}\n"),
    "not-utf8-and-a-nul": _text(b"scanner: {}\n\x00\xff\xfe"),
    "alias-bomb": _text(ALIAS_BOMB.encode("utf-8")),
    "over-the-size-limit": _text(b"#" * (LIMIT_BYTES + 1)),
    "directory": _directory,
    "link-to-dev-zero": _link_to_zero,
    "named-pipe": _fifo,
}
NEEDS: Final[dict[str, pytest.MarkDecorator]] = {
    "link-to-dev-zero": pytest.mark.skipif(
        not Path("/dev/zero").exists(), reason="no /dev/zero on this system"
    ),
    "named-pipe": pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here"),
}


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """A skill folder with a clean SKILL.md and an empty working folder."""
    root = tmp_path_factory.mktemp("isolation")
    work = root / "work"
    work.mkdir()
    return write_skill(root / "tree"), work


def _run(
    command: str, skill: Path, work: Path, home: Path, timeout: float = TEN_SECONDS
) -> CliResult:
    argv = [part.format(skill=skill) for part in COMMANDS[command]]
    try:
        return run_cli(argv, cwd=work, env={"YAKIIRE_HOME": str(home)}, timeout=timeout)
    except subprocess.TimeoutExpired:
        pytest.fail(f"{command} did not end within {timeout:.0f} s")


@pytest.fixture(scope="module")
def baselines(
    world: tuple[Path, Path], tmp_path_factory: pytest.TempPathFactory
) -> dict[str, CliResult]:
    """What each command prints with an empty state folder and no `config.yaml` anywhere."""
    skill, work = world
    home = tmp_path_factory.mktemp("home-without-a-file")
    return {name: _run(name, skill, work, home) for name in COMMANDS}


def test_the_commands_run_in_the_baseline_and_say_something(
    baselines: dict[str, CliResult],
) -> None:
    """A baseline of failures would make every comparison below true for the wrong reason."""
    for name, result in baselines.items():
        assert result.returncode == 0, (name, result.stderr)
        assert result.stdout.strip() != "", name
        assert result.stderr == "", name
        assert FILENAME not in result.stdout + result.stderr, name


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize(
    "variant", [pytest.param(name, marks=NEEDS.get(name, [])) for name in VARIANTS]
)
def test_a_broken_config_yaml_in_the_state_folder_changes_nothing(
    world: tuple[Path, Path],
    baselines: dict[str, CliResult],
    tmp_path: Path,
    command: str,
    variant: str,
) -> None:
    skill, work = world
    home = tmp_path / "home"
    home.mkdir()
    VARIANTS[variant](home / FILENAME)
    assert _run(command, skill, work, home) == baselines[command]


@pytest.mark.parametrize("command", COMMANDS)
def test_a_config_yaml_in_the_working_folder_changes_nothing(
    world: tuple[Path, Path],
    baselines: dict[str, CliResult],
    tmp_path: Path,
    command: str,
) -> None:
    """D-S12-11: a project file cannot set what only the state folder's file may set."""
    skill, _ = world
    work = tmp_path / "work"
    work.mkdir()
    (work / FILENAME).write_text(APPROVAL_ON, encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    assert _run(command, skill, work, home) == baselines[command]


@pytest.mark.parametrize("command", COMMANDS)
def test_a_state_folder_that_does_not_exist_changes_nothing(
    world: tuple[Path, Path],
    baselines: dict[str, CliResult],
    tmp_path: Path,
    command: str,
) -> None:
    skill, work = world
    assert _run(command, skill, work, tmp_path / "no" / "such" / "home") == baselines[command]
