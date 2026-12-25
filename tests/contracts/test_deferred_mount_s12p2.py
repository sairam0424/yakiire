"""The lazy group of the root CLI (`_DeferredGroup`, S12 section of src/yakiire/cli.py).

`lock` and `scan baseline` are mounted on the root app without importing their modules. Typer
builds every mounted app each time it builds the command tree, so the root mounts a placeholder
group that has only a name and one line of help, and that builds the real app when the group is
run or looked into (IC-13 and the seam test of `tests/test_root_seam_s12w1.py`: no command but
these two loads a `yakiire.supplychain` module). These tests pin it with a small app of their own:
nothing is built to list the group, and everything else is what an eagerly mounted app does.

Every help page here is read in a plain terminal (no colour, 200 columns), so the result does not
depend on the runner, the width or the clock.
"""

import json
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest
import typer
import typer.main
from typer.core import TyperCommand, TyperGroup
from typer.testing import CliRunner, Result

from tests.contracts.test_docs_support import command_at
from tests.support.adversarial import cli_environment
from yakiire.cli import _DeferredGroup
from yakiire.supplychain import lock_help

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
SMALL_APP_SUMMARY: Final = "A small app that stands for the lock group."
# more than one paragraph, so that a group object that carries only the summary is seen
SMALL_APP_HELP: Final = f"{SMALL_APP_SUMMARY}\n\nOnly the own page of the group shows this."
SAME_EVERYWHERE: Final = (
    ["--help"],
    [GROUP_NAME],
    [GROUP_NAME, "--help"],
    [GROUP_NAME, "inner", "--help"],
    [GROUP_NAME, "greet", "--help"],
    [GROUP_NAME, "greet", "ada"],
    [GROUP_NAME, "greet"],
    [GROUP_NAME, "nothing"],
)
PROBE_TIMEOUT_S: Final = 60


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


def _counting_group() -> tuple[type[_DeferredGroup], list[int]]:
    """A placeholder class of its own and the list that grows by one each time it builds."""
    builds: list[int] = []

    class Counting(_DeferredGroup):
        def _build(self) -> typer.Typer:
            builds.append(1)
            return _small_app()

    return Counting, builds


def _root_with(mounted: typer.Typer) -> typer.Typer:
    root = typer.Typer(no_args_is_help=True, add_completion=False)

    @root.command("other")
    def _other() -> None:
        """A command beside the group."""
        typer.echo("other")

    root.add_typer(mounted, name=GROUP_NAME)
    return root


def _deferred_root(group: type[_DeferredGroup]) -> typer.Typer:
    return _root_with(typer.Typer(cls=group, short_help=SMALL_APP_SUMMARY))


def _run(root: typer.Typer, argv: list[str]) -> Result:
    return CliRunner().invoke(root, argv, env=dict(PLAIN_HELP_ENV))


def _describe(command: TyperCommand | TyperGroup) -> dict[str, object]:
    """What a walker of the tree can read of a command and, for a group, of its children."""
    children: dict[str, object] = {}
    if isinstance(command, TyperGroup):
        for name, child in sorted(command.commands.items()):
            assert isinstance(child, TyperCommand | TyperGroup)
            children[name] = _describe(child)
    return {
        "name": command.name,
        "help": command.help,
        "callback": getattr(command.callback, "__name__", None),
        "context_settings": dict(command.context_settings),
        "no_args_is_help": command.no_args_is_help,
        "invoke_without_command": getattr(command, "invoke_without_command", None),
        "hidden": command.hidden,
        "deprecated": command.deprecated,
        "params": [
            (param.name, tuple(param.opts), tuple(param.secondary_opts), param.required)
            for param in command.params
        ],
        "children": children,
    }


@pytest.mark.parametrize("argv", (["--help"], ["other"]), ids=("root-help", "another-command"))
def test_listing_the_group_and_running_another_command_build_nothing(argv: list[str]) -> None:
    group, builds = _counting_group()
    result = _run(_deferred_root(group), argv)
    assert result.exit_code == 0, result.output
    assert builds == []


def test_building_the_command_tree_builds_nothing() -> None:
    group, builds = _counting_group()
    typer.main.get_command(_deferred_root(group))
    assert builds == []


@pytest.mark.parametrize("argv", SAME_EVERYWHERE, ids=" ".join)
def test_every_call_answers_as_an_eagerly_mounted_app_does(argv: list[str]) -> None:
    group, _ = _counting_group()
    deferred = _run(_deferred_root(group), argv)
    eager = _run(_root_with(_small_app()), argv)
    assert (deferred.exit_code, deferred.output) == (eager.exit_code, eager.output)


def test_looking_into_the_group_gives_the_command_tree_of_the_built_app() -> None:
    group, builds = _counting_group()
    deferred = typer.main.get_group(_deferred_root(group))
    eager = typer.main.get_group(_root_with(_small_app()))
    assert _describe(deferred) == _describe(eager)
    assert "deep" in str(_describe(deferred)), "the tree must hold the sub-group of the built app"
    assert builds == [1]


@pytest.mark.parametrize(
    ("words", "summary"),
    ((("lock",), lock_help.GROUP_HELP), (("scan", "baseline"), lock_help.BASELINE_GROUP_HELP)),
    ids=("lock", "scan-baseline"),
)
def test_the_summary_of_each_real_group_is_the_one_of_lock_help(
    words: tuple[str, ...], summary: str
) -> None:
    group = command_at(*words)
    assert group.short_help == summary
    assert group.help is not None and group.help.split("\n\n")[0] == summary
    assert not group.hidden and not group.deprecated


def test_the_short_line_of_the_group_is_cut_as_an_eager_group_cuts_it() -> None:
    group, builds = _counting_group()
    deferred = typer.main.get_group(_deferred_root(group)).commands[GROUP_NAME]
    eager = typer.main.get_group(_root_with(_small_app())).commands[GROUP_NAME]
    for limit in (20, 45, 200):
        assert deferred.get_short_help_str(limit) == eager.get_short_help_str(limit), limit
    assert builds == []


def test_the_flags_a_caller_passes_reach_the_built_group() -> None:
    """Shell completion reads a command line with `resilient_parsing`, past a missing argument."""
    group, _ = _counting_group()
    mounted = typer.main.get_group(_deferred_root(group)).commands[GROUP_NAME]
    context = mounted.make_context(GROUP_NAME, ["greet"], resilient_parsing=True)
    assert context.resilient_parsing


def _supplychain_modules(argv: list[str], tmp_path: Path) -> list[str]:
    """The `yakiire.supplychain` modules a fresh interpreter holds after `yakiire ARGV`."""
    script = (
        "import json, sys\n"
        "from typer.testing import CliRunner\n"
        "from yakiire.cli import app\n"
        f"CliRunner().invoke(app, {argv!r})\n"
        "print(json.dumps(sorted(m for m in sys.modules if m.startswith('yakiire.supplychain'))))\n"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", script],
        cwd=tmp_path,
        env=cli_environment(None, home=tmp_path),
        capture_output=True,
        text=True,
        timeout=PROBE_TIMEOUT_S,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    loaded: list[str] = json.loads(done.stdout.splitlines()[-1])
    return loaded


@pytest.mark.parametrize("argv", (["--help"], ["nothing-of-this-name"]), ids=" ".join)
def test_listing_the_real_commands_loads_no_supplychain_module(
    argv: list[str], tmp_path: Path
) -> None:
    assert _supplychain_modules(argv, tmp_path) == []


def test_listing_the_scan_group_loads_no_more_than_a_scan_command_does(tmp_path: Path) -> None:
    """`scan --help` shows the baseline line; the root callback loads the bridge for any `scan`."""
    listing = _supplychain_modules(["scan", "--help"], tmp_path)
    assert listing == _supplychain_modules(["scan", "hash", "--help"], tmp_path)
    assert "yakiire.supplychain.cli_baseline" not in listing
