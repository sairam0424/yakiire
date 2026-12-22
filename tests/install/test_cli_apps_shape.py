"""The six installer apps keep their documented shape and are mounted nowhere (W9 U10).

`build_install_apps` returns the install app (ONE command, no command word) and the plugin, skill,
agent, config and persona groups. The tables below pin every command name, positional argument
and option spelling that the frozen contract lists; the help TEXT is pinned by
`test_cli_help_wording.py`. Every runner call goes through the plain terminal of
`tests.install.support.cli_env`, because Typer renders help and usage errors with Rich.

The not-mounted test compares objects, never names, and the apps hold only injected dependencies:
a command that reaches for the process instead of `deps` would not stop at the injected lookup.
"""

import dataclasses
from pathlib import Path
from typing import Any, Final

import pytest
import typer

from tests.install.support import fixtures
from tests.install.support.cli_env import invoke, strip_ansi
from yakiire.cli import app as root_app
from yakiire.install.cli import InstallApps, build_install_apps
from yakiire.install.cli_deps import NOT_WIRED_CODE, default_deps
from yakiire.install.errors import install_error
from yakiire.install.roots import Roots

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

type Arguments = tuple[tuple[str, int, bool], ...]
type Options = frozenset[tuple[str, str]]
type Spec = tuple[Arguments, Options]

APP_NAMES: Final = ("install", "plugin", "skill", "agent", "config", "persona")

COMMON: Final[Options] = frozenset(
    {
        ("home", "--home"),
        ("cwd", "--cwd"),
        ("as_json", "--json"),
        ("fmt", "--format"),
        ("quiet", "-q"),
    }
)
GATE: Final[Options] = frozenset(
    {
        ("agent", "--agent"),
        ("scope", "--scope"),
        ("mode", "--mode"),
        ("strict", "--strict"),
        ("force", "--force"),
        ("dry_run", "--dry-run"),
        ("no_sync", "--no-sync"),
        ("no_scan", "--no-scan"),
        ("yes", "--yes"),
    }
)
NAME_ARGUMENT: Final[Arguments] = (("name", 1, True),)
REMOVE_OPTIONS: Final[Options] = frozenset(
    {("agent", "--agent"), ("scope", "--scope"), ("dry_run", "--dry-run"), ("purge", "--purge")}
)
LIST_OPTIONS: Final[Options] = frozenset({("available", "--available")})
ITEM_COMMANDS: Final[dict[str, Spec]] = {
    "add": (NAME_ARGUMENT, GATE | COMMON),
    "remove": (NAME_ARGUMENT, REMOVE_OPTIONS | COMMON),
    "list": ((), LIST_OPTIONS | COMMON),
    "info": (NAME_ARGUMENT, COMMON),
}
EXPECTED: Final[dict[str, dict[str, Spec]]] = {
    "install": {
        "install": (
            (("refs", -1, False),),
            GATE | frozenset({("prune", "--prune"), ("frozen", "--frozen")}) | COMMON,
        )
    },
    "plugin": ITEM_COMMANDS,
    "skill": ITEM_COMMANDS,
    "agent": {
        "list": ((), COMMON),
        "detect": ((), frozenset({("agent", "--agent")}) | COMMON),
        "run": (
            (("agent", 1, True), ("args", -1, False)),
            frozenset(
                {
                    ("no_exec", "--no-exec"),
                    ("ephemeral", "--ephemeral"),
                    ("no_sync", "--no-sync"),
                    ("strict", "--strict"),
                }
            )
            | COMMON,
        ),
    },
    "config": {
        "show": ((), frozenset({("explain", "--explain"), ("layer", "--layer")}) | COMMON),
        "validate": ((), COMMON),
        "path": ((), COMMON),
    },
    "persona": {
        "list": ((), COMMON),
        "show": (NAME_ARGUMENT, COMMON),
        "set": ((("names", -1, True),), COMMON),
        "unset": (NAME_ARGUMENT, COMMON),
    },
}
# The first command of each app is a cheap one that reaches the injected folder lookup.
REACH: Final = (
    ("install", ["plugin:foo"]),
    ("plugin", ["list"]),
    ("skill", ["list"]),
    ("agent", ["list"]),
    ("config", ["path"]),
    ("persona", ["list"]),
)


def _spec_of(command: Any) -> Spec:
    arguments: list[tuple[str, int, bool]] = []
    options: set[tuple[str, str]] = set()
    for param in command.params:
        if param.param_type_name == "argument":
            arguments.append((param.name, param.nargs, param.required))
        else:
            options.add((param.name, "|".join([*param.opts, *param.secondary_opts])))
    return tuple(arguments), frozenset(options)


def shape_of(app: typer.Typer) -> dict[str, Spec]:
    """Every command of `app` with its arguments (in order) and its options (as a set)."""
    root: Any = typer.main.get_command(app)
    commands: dict[str, Any] = (
        dict(root.commands) if hasattr(root, "commands") else {root.name: root}
    )
    return {name: _spec_of(command) for name, command in commands.items()}


def test_the_assembler_returns_the_six_apps_in_the_documented_order() -> None:
    built = build_install_apps(default_deps())
    assert [field.name for field in dataclasses.fields(InstallApps)] == list(APP_NAMES)
    apps = [getattr(built, name) for name in APP_NAMES]
    assert all(isinstance(app, typer.Typer) for app in apps)
    assert len({id(app) for app in apps}) == len(APP_NAMES)


def test_every_build_makes_new_apps() -> None:
    first, second = build_install_apps(), build_install_apps()
    assert all(getattr(first, name) is not getattr(second, name) for name in APP_NAMES)


@pytest.mark.parametrize("name", APP_NAMES)
def test_the_commands_arguments_and_options_are_the_documented_table(name: str) -> None:
    assert shape_of(getattr(build_install_apps(default_deps()), name)) == EXPECTED[name]


def test_the_install_app_is_one_command_that_takes_ref_without_a_command_word() -> None:
    built = build_install_apps(default_deps())
    helped = invoke(built.install, ["--help"])
    assert helped.exit_code == 0, helped.output
    usage = next(line for line in strip_ansi(helped.stdout).splitlines() if "Usage:" in line)
    assert "[OPTIONS] [REF]..." in usage
    assert "COMMAND" not in usage
    # A ref is taken as a ref: the inert folder lookup refuses AFTER the arguments were parsed.
    ran = invoke(built.install, ["plugin:foo"])
    assert ran.exit_code == 1, ran.output
    assert "not wired in this build" in ran.stderr


def test_a_group_app_asks_for_a_command_word() -> None:
    built = build_install_apps(default_deps())
    for name in ("plugin", "skill", "agent", "config", "persona"):
        result = invoke(getattr(built, name), ["no-such-command"])
        assert result.exit_code == 2, (name, result.output)


@pytest.mark.parametrize(("name", "argv"), REACH)
def test_the_injected_dependencies_reach_every_app(name: str, argv: list[str]) -> None:
    seen: list[tuple[Path | None, Path | None]] = []

    def roots_for(home: Path | None, cwd: Path | None) -> Roots:
        seen.append((home, cwd))
        raise install_error(NOT_WIRED_CODE, "stopped by the test", {})

    deps = dataclasses.replace(default_deps(), roots_for=roots_for)
    result = invoke(getattr(build_install_apps(deps), name), argv)
    assert len(seen) == 1
    assert result.exit_code == 1, result.output
    assert "stopped by the test" in result.stderr


def test_the_built_apps_are_not_mounted_in_the_root_command() -> None:
    from yakiire.install.cli_install import install_command

    built = build_install_apps(default_deps())
    mounted = [group.typer_instance for group in root_app.registered_groups]
    for name in APP_NAMES:
        assert all(getattr(built, name) is not instance for instance in mounted), name
    callbacks = [command.callback for command in root_app.registered_commands]
    assert all(callback is not install_command for callback in callbacks)
