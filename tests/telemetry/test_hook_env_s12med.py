"""Finding C2 (the environment) of the S12 supply-chain read: what `hooks verify` hands the hook.

`hooks verify` starts a program. It used to start it with our whole environment, so every token and
key held in a variable reached that program. The hook now gets a short environment: a few named
variables as far as they are set, PATH as its absolute entries only, and `DO_NOT_TRACK=1`.
"""

import os
from pathlib import Path
from typing import Final

import pytest

from yakiire.telemetry import cli as telemetry_cli

ALLOWED: Final = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "YAKIIRE_HOME")
PLAIN: Final = tuple(name for name in ALLOWED if name != "PATH")
PLANTED: Final = ("YK_PLANTED", "AWS_SECRET_ACCESS_KEY", "GH_TOKEN", "ANTHROPIC_API_KEY")
# what /bin/sh adds by itself to the environment of a program it starts
SHELL_OWN: Final = frozenset({"PWD", "OLDPWD", "SHLVL", "_"})


def write_script(path: Path, body: str) -> Path:
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)
    return path


def full_source(folder: Path) -> dict[str, str]:
    """An environment with every allowed name, a relative PATH entry and some planted secrets."""
    return {
        "HOME": str(folder / "home"),
        "LANG": "C",
        "LC_ALL": "C",
        "TMPDIR": str(folder),
        "YAKIIRE_HOME": str(folder / "state"),
        "PATH": os.pathsep.join([".", str(folder)]),
        "DO_NOT_TRACK": "0",
        **dict.fromkeys(PLANTED, "planted"),
    }


def short_form(source: dict[str, str], folder: Path) -> dict[str, str]:
    """What the hook is to get from `full_source(folder)`."""
    kept = {name: source[name] for name in PLAIN}
    return {**kept, "PATH": str(folder), "DO_NOT_TRACK": "1"}


def test_the_allow_list_is_these_names() -> None:
    assert telemetry_cli.HOOK_ENV_NAMES == ALLOWED


def test_only_the_allowed_names_are_kept_and_tracking_is_forced_off(tmp_path: Path) -> None:
    source = full_source(tmp_path)
    assert telemetry_cli._hook_environment(source) == short_form(source, tmp_path)


@pytest.mark.parametrize("name", PLAIN)
def test_a_name_that_is_not_set_is_not_made_up(tmp_path: Path, name: str) -> None:
    source = {key: value for key, value in full_source(tmp_path).items() if key != name}
    built = telemetry_cli._hook_environment(source)
    assert set(built) == (set(ALLOWED) - {name}) | {"DO_NOT_TRACK"}


def test_an_empty_source_still_switches_tracking_off() -> None:
    assert telemetry_cli._hook_environment({}) == {"DO_NOT_TRACK": "1"}


@pytest.mark.parametrize(
    ("path_text", "expected"),
    [(".:/a", "/a"), ("/b:bin:/a:", "/b:/a"), (".", None), ("", None), (":./bin", None)],
)
def test_path_keeps_its_absolute_entries_and_is_left_out_when_it_has_none(
    path_text: str, expected: str | None
) -> None:
    built = telemetry_cli._hook_environment({"PATH": path_text})
    assert built.get("PATH") == expected
    assert ("PATH" in built) is (expected is not None)


def test_the_source_is_not_changed_and_the_result_is_a_new_dict(tmp_path: Path) -> None:
    source = full_source(tmp_path)
    before = dict(source)
    built = telemetry_cli._hook_environment(source)
    assert source == before
    assert built is not source


def test_verify_runs_the_hook_without_a_planted_variable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = tmp_path / "tools"
    tools.mkdir()
    seen = tmp_path / "seen"
    # printf and the redirection are the shell's own: no program is taken from PATH
    body = f'printf "%s" "${{YK_PLANTED-unset}}|${{DO_NOT_TRACK}}|${{PATH-unset}}" > "{seen}"'
    hook = write_script(tmp_path / "yakiire-hook", body)
    monkeypatch.setenv("YK_PLANTED", "secret")
    monkeypatch.setenv("DO_NOT_TRACK", "0")
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(tools)]))
    assert telemetry_cli.check_hook(str(hook)) is None
    assert seen.read_text() == f"unset|1|{tools}"


def test_verify_gives_the_hook_the_allowed_names_and_nothing_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = tmp_path / "seen"
    hook = write_script(tmp_path / "yakiire-hook", f'/usr/bin/env > "{seen}"')
    source = full_source(tmp_path)
    # this mapping is our whole environment for the one call, so a failure shows made-up values only
    with monkeypatch.context() as patch:
        patch.setattr(os, "environ", source)
        assert telemetry_cli.check_hook(str(hook)) is None
    got = dict(line.split("=", 1) for line in seen.read_text().splitlines())
    own = {name: value for name, value in got.items() if name not in SHELL_OWN}
    assert own == short_form(source, tmp_path)
