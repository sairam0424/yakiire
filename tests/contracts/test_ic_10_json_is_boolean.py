"""IC-10, `--json` is a flag everywhere, and only `scan skill` and `scan plugin` have options
that write (priority not marked High in the plan; pinned as strictly as the others).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-10 --json is boolean everywhere (`--json out.json` is exit 2); scan has no
    --output/--record/--baseline/--skillspector/--tier ('No such option').

What is pinned:

- every option named `--json` of every command of the application (found by walking the command
  tree, not from a list) is a flag that takes no value, with no negated spelling, and the walk
  finds the commands the plan names (`lint check`, `lint rules`, `lint stages`, `scan hash`,
  `scan skill`, `scan plugin`, `scan text`, `scan rules`, `scan explain`, `top`, `unused`);
- for each of those commands, `--json out.json` is exit 2 and the file `out.json` is not created
  (where the command takes paths, `out.json` is read as one more path and refused; elsewhere it is
  an extra argument), and `--json=out.json` is exit 2 as well (a flag refuses a value). `install`
  and `persona set` take any number of names, so there `out.json` is one more name. `install`
  refuses the state folder of the test world (`home_mode_open`) before it reads any name, and
  `persona set` looks the name up and refuses it (`E_UNKNOWN_PERSONA`); both are exit 2,
  creating nothing;
- `scan skill` and `scan plugin` have the options `--output`, `--record`, `--home`, `--baseline`,
  `--tier` and `--skillspector`; no other command of `scan` has `--output`, `--record`,
  `--baseline`, `--skillspector` or `--tier`, and asking one of them for one is exit 2 with
  `No such option` and the name of the option: they read and print, so a report is kept by
  redirecting standard output.
"""

from collections.abc import Iterator, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Final

import pytest
import typer.core
import typer.main

from tests.contracts.helpers_a import (
    flat,
    invoke,
    isolate,
    write_plugin,
    write_skill,
)
from yakiire.cli import app

JSON_OPTION: Final = "--json"
OUTPUT_NAME: Final = "out.json"
ABSENT_ON_SCAN: Final = ("--output", "--record", "--baseline", "--skillspector", "--tier")
SCAN_COMMANDS: Final = ("hash", "skill", "plugin", "text", "rules", "explain")
OPTIONS_OF_SKILL: Final = (*ABSENT_ON_SCAN, "--home")
WITH_THESE_OPTIONS: Final = ("skill", "plugin")
WITHOUT_THEM: Final = tuple(name for name in SCAN_COMMANDS if name not in WITH_THESE_OPTIONS)
# A file name after `--json` is one more name here, not an extra argument.
TAKES_ANY_NUMBER: Final = MappingProxyType(
    {
        ("install",): ("home_mode_open",),
        ("persona", "set"): ("E_UNKNOWN_PERSONA", OUTPUT_NAME),
    }
)
PLAN_COMMANDS_WITH_JSON: Final = frozenset(
    {
        ("lint", "check"),
        ("lint", "rules"),
        ("lint", "stages"),
        ("scan", "hash"),
        ("scan", "skill"),
        ("scan", "plugin"),
        ("scan", "text"),
        ("scan", "rules"),
        ("scan", "explain"),
        ("top",),
        ("unused",),
    }
)

type CommandPath = tuple[str, ...]


def walk(
    command: typer.core.TyperGroup | typer.core.TyperCommand, path: CommandPath = ()
) -> Iterator[tuple[CommandPath, typer.core.TyperCommand]]:
    """Every leaf command below `command` with the words that reach it."""
    if isinstance(command, typer.core.TyperGroup):
        for name, child in command.commands.items():
            assert isinstance(child, typer.core.TyperGroup | typer.core.TyperCommand)
            yield from walk(child, (*path, name))
    else:
        yield path, command


def option_names(command: typer.core.TyperCommand) -> frozenset[str]:
    return frozenset(
        name
        for param in command.params
        if isinstance(param, typer.core.TyperOption)
        for name in (*param.opts, *param.secondary_opts)
    )


def tree() -> dict[CommandPath, typer.core.TyperCommand]:
    root = typer.main.get_command(app)
    assert isinstance(root, typer.core.TyperGroup)
    return dict(walk(root))


COMMANDS: Final = tree()
WITH_JSON: Final = tuple(
    sorted(path for path, cmd in COMMANDS.items() if JSON_OPTION in option_names(cmd))
)


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return isolate(monkeypatch, tmp_path / "home", tmp_path / "work")


def listing(folder: Path) -> list[str]:
    """Every path below `folder`, sorted: what a command must leave as it found it."""
    return sorted(str(path.relative_to(folder)) for path in folder.rglob("*"))


def arguments_for(path: CommandPath, work_dir: Path) -> list[str]:
    """What a command needs before its options: one real folder, a rule id, or nothing."""
    clean = str(write_skill(work_dir, "clean"))
    plugin = str(write_plugin(work_dir, "plug"))
    table: Mapping[CommandPath, list[str]] = {
        ("lint", "check"): [clean],
        ("lint", "stages"): [clean],
        ("scan", "hash"): [clean],
        ("scan", "skill"): [clean],
        ("scan", "plugin"): [plugin],
        ("scan", "explain"): ["SCAN-EXEC-001"],
        ("persona", "show"): ["x"],
        ("persona", "unset"): ["x"],
        ("plugin", "add"): ["x"],
        ("plugin", "info"): ["x"],
        ("plugin", "remove"): ["x"],
        ("skill", "add"): ["x"],
        ("skill", "info"): ["x"],
        ("skill", "remove"): ["x"],
    }
    return table.get(path, [])


# --- every --json is a flag -----------------------------------------------------------------------


def test_the_walk_finds_every_command_the_plan_gives_a_json_flag() -> None:
    assert set(WITH_JSON) >= PLAN_COMMANDS_WITH_JSON


@pytest.mark.parametrize("path", WITH_JSON, ids=[" ".join(path) for path in WITH_JSON])
def test_json_takes_no_value_and_has_no_negated_spelling(path: CommandPath) -> None:
    options = [
        param
        for param in COMMANDS[path].params
        if isinstance(param, typer.core.TyperOption) and JSON_OPTION in param.opts
    ]
    (option,) = options
    assert option.is_flag is True
    assert option.default is False
    assert option.secondary_opts == []
    assert not option.multiple


@pytest.mark.parametrize("path", WITH_JSON, ids=[" ".join(path) for path in WITH_JSON])
def test_json_followed_by_a_file_name_is_exit_2_and_creates_nothing(
    path: CommandPath, work: Path
) -> None:
    given = arguments_for(path, work)
    before = listing(work)
    run = invoke(*path, *given, JSON_OPTION, OUTPUT_NAME)
    assert run.exit_code == 2, run.stderr
    for said in TAKES_ANY_NUMBER.get(path, ()):
        assert said in flat(run.stderr)
    assert listing(work) == before


@pytest.mark.parametrize("path", WITH_JSON, ids=[" ".join(path) for path in WITH_JSON])
def test_json_given_a_value_with_an_equals_sign_is_exit_2_and_creates_nothing(
    path: CommandPath, work: Path
) -> None:
    given = arguments_for(path, work)
    before = listing(work)
    run = invoke(*path, *given, f"{JSON_OPTION}={OUTPUT_NAME}")
    assert run.exit_code == 2, run.stderr
    assert listing(work) == before


@pytest.mark.parametrize("path", [("lint", "rules"), ("scan", "rules")], ids=["lint", "scan"])
def test_json_alone_prints_json(path: CommandPath) -> None:
    run = invoke(*path, JSON_OPTION)
    assert run.exit_code == 0
    assert run.stdout.lstrip().startswith(("{", "["))


# --- scan has no option that writes ---------------------------------------------------------------


@pytest.mark.parametrize("name", WITHOUT_THEM)
def test_no_other_scan_command_declares_an_option_that_writes(name: str) -> None:
    names = option_names(COMMANDS[("scan", name)])
    assert names.isdisjoint(ABSENT_ON_SCAN)
    assert JSON_OPTION in names


@pytest.mark.parametrize("name", WITH_THESE_OPTIONS)
def test_scan_skill_and_plugin_declare_the_options_that_write(name: str) -> None:
    names = option_names(COMMANDS[("scan", name)])
    assert set(OPTIONS_OF_SKILL) <= names
    assert JSON_OPTION in names


@pytest.mark.parametrize("option", ABSENT_ON_SCAN)
@pytest.mark.parametrize("name", WITHOUT_THEM)
def test_asking_scan_for_such_an_option_is_exit_2_no_such_option(
    name: str, option: str, work: Path
) -> None:
    given = arguments_for(("scan", name), work)
    before = listing(work)
    run = invoke("scan", name, *given, option, OUTPUT_NAME)
    message = flat(run.stderr)
    assert run.exit_code == 2, run.stderr
    assert "No such option" in message
    assert option in message
    assert listing(work) == before
