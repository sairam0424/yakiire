"""CT-03: what is registered on the command line, what its help costs to print, and the README.

The groups of the install lane are not on the root command line yet; their apps are asked for
help through `build_install_apps`, which is what there is of them.
"""

import importlib.util
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.w2_ct_cli import (
    NEW_GROUPS,
    command_at,
    loaded_after,
    paths_below,
    readme_rows,
)
from yakiire.telemetry.cli import app as shipped_telemetry

# a name stands for itself and what is below it; one that ends in a dot for what is below only
HEAVY: Final = (
    "ruamel",
    "yakiire.core.lint.engine",
    "yakiire.core.skillfmt.parser",
    "yakiire.security.scanner",
    *[
        f"yakiire.supplychain.{name}"
        for name in (
            "policy",
            "gate",
            "ledger",
            "lockfile",
            "store",
            "revocation",
            "skillspector",
            "verify",
        )
    ],
    *[f"yakiire.market.{n}" for n in ("ci", "sync", "release", "github", "gitrunner")],
    "yakiire.install.apply",
    "yakiire.install.store",
    "yakiire.install.sync.",
    "yakiire.install.skillstore.",
    *[f"yakiire.telemetry.{name}" for name in ("store", "drain", "rollup", "receiver")],
    "yakiire.dash.",
)
# the most modules of `yakiire.telemetry` and `yakiire.dash` that printing each help may load:
# one import more raises the count
MOST_OWN_MODULES: Final = {"dash": 45, "pipeline": 43}
# a module that shows the help of that side was printed
HELP_MARKS: Final = {"dash": "yakiire.dash.cli", "pipeline": "yakiire.telemetry.cli_pipeline"}
RUN_HELP: Final = """
import contextlib
import yakiire.cli
for words in {calls!r}:
    with contextlib.suppress(SystemExit):
        yakiire.cli.app(list(words), prog_name="yakiire")
"""


def help_calls(paths: list[list[str]]) -> list[list[str]]:
    """`--help` of every path, and the bare words of a group (which shows help, runs nothing)."""
    groups = [p for p in paths if getattr(command_at(" ".join(p)), "commands", None) is not None]
    return [[*path, "--help"] for path in paths] + groups


def heavy(loaded: frozenset[str]) -> list[str]:
    def matches(name: str, entry: str) -> bool:
        if entry.endswith("."):
            return name.startswith(entry)
        return name == entry or name.startswith(f"{entry}.")

    return sorted(name for name in loaded if any(matches(name, entry) for entry in HEAVY))


def registered() -> list[str]:
    return [name for name in NEW_GROUPS if command_at(name) is not None]


def test_every_listed_engine_module_exists() -> None:
    absent = [n for n in HEAVY if importlib.util.find_spec(n.rstrip(".")) is None]

    assert absent == []


def test_importing_the_command_line_loads_no_engine_module(tmp_path: Path) -> None:
    loaded = loaded_after("import yakiire.cli", tmp_path)

    assert "yakiire.cli" in loaded
    assert heavy(loaded) == []


def test_the_probe_sees_an_engine_module(tmp_path: Path) -> None:
    loaded = loaded_after("import yakiire.supplychain.gate, yakiire.dash.build", tmp_path)

    assert {"yakiire.supplychain.gate", "yakiire.dash.build"} <= set(heavy(loaded))


@pytest.mark.parametrize("group", ["lock", "market", "scan baseline"])
def test_the_help_of_a_group_loads_no_engine_module(group: str, tmp_path: Path) -> None:
    calls = help_calls(paths_below(group))

    loaded = loaded_after(RUN_HELP.format(calls=calls), tmp_path)

    assert len(calls) > 1, "the group has no command: the check sees nothing"
    assert heavy(loaded) == []


def pipeline_paths() -> list[list[str]]:
    """The words of every telemetry command that the pipeline added beside the shipped ones."""
    shipped = {
        info.name or getattr(info.callback, "__name__", "")
        for info in shipped_telemetry.registered_commands
    }
    added = [name for name in command_at("telemetry").commands if name not in shipped]
    return [p for name in added for p in paths_below(f"telemetry {name}")]


@pytest.mark.parametrize("side", sorted(MOST_OWN_MODULES))
def test_what_the_help_of_pipeline_and_dash_imports(side: str, tmp_path: Path) -> None:
    paths = paths_below("dash") if side == "dash" else pipeline_paths()

    loaded = loaded_after(RUN_HELP.format(calls=help_calls(paths)), tmp_path)

    own = ("yakiire.telemetry.", "yakiire.dash.")
    assert paths and HELP_MARKS[side] in loaded, "the help was not printed"
    assert [name for name in heavy(loaded) if not name.startswith(own)] == []
    mine = sorted(name for name in loaded if name.startswith(own))
    assert len(mine) <= MOST_OWN_MODULES[side], mine


def test_the_help_of_the_unmounted_install_apps_loads_no_engine_module(tmp_path: Path) -> None:
    code = """
import contextlib
from typer.testing import CliRunner
from yakiire.install.cli import build_install_apps
apps = build_install_apps()
for app in (apps.install, apps.plugin, apps.skill, apps.agent, apps.config, apps.persona):
    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0, result.output
    for command in app.registered_commands:
        result = CliRunner().invoke(app, [command.name, "--help"])
        assert result.exit_code == 0, result.output
"""
    loaded = loaded_after(code, tmp_path)

    assert "yakiire.install.cli_items" in loaded
    assert heavy(loaded) == []


def test_the_readme_rows_are_the_registered_commands() -> None:
    rows = readme_rows()
    root = [name for name in command_at("").commands]

    assert sorted(name for name in rows if " " not in name) == sorted(root)
    assert sorted(name for name in NEW_GROUPS if name in rows) == sorted(registered())
