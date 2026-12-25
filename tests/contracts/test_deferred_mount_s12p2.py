"""The lazy mount helper of the root CLI (`_DeferredTyper`, S12 section of src/yakiire/cli.py).

`lock` and `scan baseline` are mounted on the root app without importing their modules: the root
holds a `typer.Typer` that stays empty until Typer reads it, and only then builds the real app
(IC-13: `import yakiire.cli` must stay light). These tests use a small fake of the helper whose
`_build` counts its calls and returns a small real app, and pin four things: nothing is built at
construction or at `add_typer`, the tree Typer gets is the tree of the built app, the app is built
once, and a private name is never forwarded to the built app.

Every help page here is read in a plain terminal (no colour, 200 columns), so the result does not
depend on the runner, the width or the clock.
"""

import copy
from collections.abc import Mapping
from typing import Final

import typer
from typer.core import TyperCommand, TyperGroup
from typer.testing import CliRunner

from yakiire.cli import _DeferredTyper

# Copied, not imported, from tests/install/support/adapters_cli.py (PLAIN_HELP_ENV) with the
# runner variables a CI job sets: a runner that forces colour splits `--flag` between escape codes.
PLAIN_HELP_ENV: Final[Mapping[str, str | None]] = {
    "CI": None,
    "GITHUB_ACTIONS": None,
    "FORCE_COLOR": None,
    "PY_COLORS": None,
    "TERMINAL_WIDTH": None,
    "NO_COLOR": "1",
    "TERM": "dumb",
    "COLUMNS": "200",
}

GROUP_NAME: Final = "grp"
SMALL_APP_HELP: Final = "A small app that stands for the lock group."
HELP_PAGES: Final = (
    [GROUP_NAME, "--help"],
    [GROUP_NAME, "inner", "--help"],
    [GROUP_NAME, "greet", "--help"],
)


def _small_app() -> typer.Typer:
    """One command, one sub-group and a callback that has a help text."""
    small = typer.Typer(help=SMALL_APP_HELP, no_args_is_help=True)

    @small.callback()
    def _group() -> None:
        """Callback text of the small app."""

    @small.command("greet")
    def _greet(name: str, shout: bool = False) -> None:
        """Say hello to NAME."""
        typer.echo(name.upper() if shout else name)

    inner = typer.Typer(no_args_is_help=True)

    @inner.command("deep")
    def _deep() -> None:
        """A command one level down."""

    small.add_typer(inner, name="inner")
    return small


class _CountingDeferred(_DeferredTyper):
    """The helper with a `_build` that counts its calls (the fake of these tests)."""

    def __init__(self) -> None:
        self.builds = 0
        super().__init__()

    def _build(self) -> typer.Typer:
        self.builds += 1
        return _small_app()


def _root_with(mounted: typer.Typer) -> typer.Typer:
    root = typer.Typer(no_args_is_help=True, add_completion=False)
    root.add_typer(mounted, name=GROUP_NAME)
    return root


def _describe(command: TyperCommand | TyperGroup) -> dict[str, object]:
    """Name, help text, parameters and (for a group) the described children of a command."""
    children: dict[str, object] = {}
    if isinstance(command, TyperGroup):
        for name, child in sorted(command.commands.items()):
            assert isinstance(child, TyperCommand | TyperGroup)
            children[name] = _describe(child)
    return {
        "name": command.name,
        "help": command.help,
        "params": [
            (param.name, tuple(param.opts), tuple(param.secondary_opts), param.required)
            for param in command.params
        ],
        "children": children,
    }


def _page(root: typer.Typer, argv: list[str]) -> str:
    result = CliRunner().invoke(root, argv, env=dict(PLAIN_HELP_ENV))
    assert result.exit_code == 0, result.output
    return result.output


def test_a_deferred_app_builds_nothing_until_typer_reads_it() -> None:
    deferred = _CountingDeferred()
    root = _root_with(deferred)
    assert deferred.builds == 0
    typer.main.get_command(root)
    assert deferred.builds == 1


def test_a_deferred_app_gives_the_command_tree_of_the_built_app() -> None:
    deferred_root = _root_with(_CountingDeferred())
    built_root = _root_with(_small_app())

    deferred_tree = _describe(typer.main.get_group(deferred_root))
    built_tree = _describe(typer.main.get_group(built_root))

    assert deferred_tree == built_tree
    assert "greet" in str(deferred_tree), "the tree must hold the command of the built app"
    assert "deep" in str(deferred_tree), "the tree must hold the sub-group of the built app"
    for argv in HELP_PAGES:
        assert _page(deferred_root, argv) == _page(built_root, argv)
    group_page = _page(deferred_root, [GROUP_NAME, "--help"])
    assert SMALL_APP_HELP in group_page
    assert "Say hello to NAME." in group_page
    assert "inner" in group_page


def test_a_deferred_app_answers_for_the_four_fields_typer_reads() -> None:
    deferred = _CountingDeferred()
    assert [command.name for command in deferred.registered_commands] == ["greet"]
    assert [group.name for group in deferred.registered_groups] == ["inner"]
    assert deferred.registered_callback is not None
    assert deferred.info.help == SMALL_APP_HELP
    assert deferred.builds == 1


def test_a_deferred_app_is_built_once() -> None:
    deferred = _CountingDeferred()
    root = _root_with(deferred)
    typer.main.get_command(root)
    typer.main.get_command(root)
    _page(root, [GROUP_NAME, "--help"])
    assert deferred.builds == 1


def test_a_private_name_is_not_forwarded_to_the_built_app() -> None:
    deferred = _CountingDeferred()
    assert not hasattr(deferred, "_nothing")
    assert deferred.builds == 0
    clone = copy.copy(deferred)  # a copy asks its empty twin for `__setstate__`: no recursion
    assert isinstance(clone, _CountingDeferred)
    assert deferred.builds == 0
