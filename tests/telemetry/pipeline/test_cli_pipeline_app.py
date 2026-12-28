"""S05 pipeline M3, unit U11a: the frozen shape of the unregistered `pipeline_app`.

The command table, the option table, the `--json` flag, the names that must not exist (no `serve`,
no `flush`, no shipped telemetry name), the help of every command, the collision guard of
`register_pipeline_commands` and the promise that the wave is additive: the shipped `telemetry`
app and the root app keep their commands. The tables below are the frozen contract of the wave
(section 3), written out here on purpose: a command or option that appears or disappears must
turn this module red. Typer introspection only; the commands themselves run in the other U8-U10
modules and in the exit-code matrix.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Final

import pytest
import typer
import typer.core
import typer.main
import typer.rich_utils
from typer.testing import CliRunner

from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import support
from yakiire import cli as root_cli
from yakiire.dash import cli as dash_cli
from yakiire.telemetry import cli as shipped_cli
from yakiire.telemetry import cli_pipeline as cp

EXIT_OK: Final[int] = 0
EXIT_USAGE: Final[int] = 2
ANSI_SEQUENCE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
)
HELP_ENV: Final[dict[str, str]] = {"COLUMNS": "200", "NO_COLOR": "1", "TERM": "dumb"}

#: command path -> the arguments (bare names) and options it declares: the frozen table.
OPTION_TABLE: Final[dict[tuple[str, ...], tuple[str, ...]]] = {
    ("ingest",): ("file", "--spool", "--spool-dir", "--max-batch", "--home", "--json"),
    ("rollup",): ("--since", "--full", "--home", "--json"),
    ("measures",): ("skill", "--days", "--as-of", "--agent", "--team", "--home", "--json"),
    ("leaders",): ("--by", "--days", "--limit", "--agent", "--home", "--json"),
    ("doctor",): ("--home", "--json"),
    ("prune",): ("--dry-run", "--home", "--json"),
    ("otel-env",): ("--format", "--endpoint", "--headless", "--user-ref", "--team", "--home"),
    ("token", "create"): ("--token-file", "--rotate", "--home"),
}
TOP_LEVEL_NAMES: Final[frozenset[str]] = frozenset(
    {"ingest", "rollup", "measures", "leaders", "doctor", "prune", "otel-env", "token"}
)
#: names that must not be commands of `pipeline_app` (held by OD-W2-4, or shipped elsewhere).
ABSENT_NAMES: Final[tuple[str, ...]] = (
    "serve",
    "flush",
    "dash",
    "init",
    "enable",
    "disable",
    "hooks",
    "status",
    "top",
    "unused",
)
SHIPPED_TELEMETRY_NAMES: Final[frozenset[str]] = frozenset(
    {"init", "enable", "disable", "hooks", "status", "top", "unused"}
)
SHIPPED_ROOT_NAMES: Final[frozenset[str]] = frozenset(
    {"doctor", "lint", "scan", "telemetry", "top", "unused"}
)
#: the one argument a command needs before it reaches its option parsing.
POSITIONAL: Final[dict[tuple[str, ...], tuple[str, ...]]] = {("measures",): ("a-skill",)}
JSON_PATHS: Final[list[tuple[str, ...]]] = [
    path for path, declared in sorted(OPTION_TABLE.items()) if "--json" in declared
]
PATH_IDS: Final[list[str]] = [" ".join(path) for path in sorted(OPTION_TABLE)]


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)


# --- introspection helpers ----------------------------------------------------------------------


def _group_of(app: typer.Typer) -> typer.core.TyperGroup:
    command = typer.main.get_command(app)
    assert isinstance(command, typer.core.TyperGroup)
    return command


def _node(
    app: typer.Typer, path: tuple[str, ...]
) -> typer.core.TyperGroup | typer.core.TyperCommand:
    node: typer.core.TyperGroup | typer.core.TyperCommand = _group_of(app)
    for name in path:
        assert isinstance(node, typer.core.TyperGroup), f"{name!r} sits under a plain command"
        child = node.commands.get(name)
        assert child is not None, f"{' '.join(path)} is not a command"
        assert isinstance(child, typer.core.TyperGroup | typer.core.TyperCommand)
        node = child
    return node


def _params(app: typer.Typer, path: tuple[str, ...]) -> list[Any]:
    """The declared arguments and options of the command at `path` (the help option left out)."""
    return [param for param in _node(app, path).params if param.name != "help"]


def _declared(app: typer.Typer, path: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(param.opts[0] for param in _params(app, path))


def _leaf_paths(
    group: typer.core.TyperGroup, prefix: tuple[str, ...] = ()
) -> list[tuple[str, ...]]:
    leaves: list[tuple[str, ...]] = []
    for name, child in group.commands.items():
        if isinstance(child, typer.core.TyperGroup):
            leaves.extend(_leaf_paths(child, (*prefix, name)))
        else:
            leaves.append((*prefix, name))
    return leaves


def _every_word(app: typer.Typer) -> set[str]:
    """Every command name and every option name anywhere in the tree of `app`."""
    words: set[str] = set()

    def visit(group: typer.core.TyperGroup, path: tuple[str, ...]) -> None:
        for name, child in group.commands.items():
            words.add(name)
            if isinstance(child, typer.core.TyperGroup):
                visit(child, (*path, name))
            else:
                words.update(opt for param in child.params for opt in param.opts)

    visit(_group_of(app), ())
    return words


def _snapshot(target: typer.Typer) -> tuple[list[tuple[Any, Any]], list[tuple[Any, Any]]]:
    """What `target` holds: (name, callback) of each command and (name, app) of each group."""
    return (
        [(command.name, command.callback) for command in target.registered_commands],
        [(group.name, group.typer_instance) for group in target.registered_groups],
    )


# --- the command table and the option table -------------------------------------------------


def test_the_top_level_names_are_exactly_the_eight() -> None:
    assert set(_group_of(cp.pipeline_app).commands) == TOP_LEVEL_NAMES
    assert set(cp.PIPELINE_COMMAND_NAMES) == TOP_LEVEL_NAMES
    assert len(cp.PIPELINE_COMMAND_NAMES) == len(TOP_LEVEL_NAMES)


def test_the_leaf_commands_are_the_table_and_token_create() -> None:
    leaves = _leaf_paths(_group_of(cp.pipeline_app))
    assert sorted(leaves) == sorted(OPTION_TABLE)


def test_token_is_a_group_whose_only_command_is_create() -> None:
    token = _node(cp.pipeline_app, ("token",))
    assert isinstance(token, typer.core.TyperGroup)
    assert set(token.commands) == {"create"}


@pytest.mark.parametrize("path", sorted(OPTION_TABLE), ids=PATH_IDS)
def test_each_command_declares_exactly_the_frozen_arguments_and_options(
    path: tuple[str, ...],
) -> None:
    declared = _declared(cp.pipeline_app, path)
    assert len(declared) == len(set(declared)), declared
    assert set(declared) == set(OPTION_TABLE[path])


def test_the_one_argument_of_ingest_is_optional_and_the_one_of_measures_is_required() -> None:
    (ingest_file,) = [p for p in _params(cp.pipeline_app, ("ingest",)) if p.opts == ["file"]]
    (measures_skill,) = [p for p in _params(cp.pipeline_app, ("measures",)) if p.opts == ["skill"]]
    assert (ingest_file.param_type_name, ingest_file.required) == ("argument", False)
    assert (measures_skill.param_type_name, measures_skill.required) == ("argument", True)


def test_dash_app_has_exactly_one_command_build_with_out_and_home() -> None:
    assert set(_group_of(dash_cli.dash_app).commands) == {"build"}
    assert set(_declared(dash_cli.dash_app, ("build",))) == {"--out", "--home"}


def test_leaders_has_no_team_option() -> None:
    assert "--team" not in _declared(cp.pipeline_app, ("leaders",))
    refused = cs.run("leaders", "--team", "a-team")
    assert refused.exit_code == EXIT_USAGE
    assert refused.stdout == ""


@pytest.mark.parametrize("name", ABSENT_NAMES)
def test_no_serve_flush_or_shipped_name_is_a_pipeline_command(name: str) -> None:
    assert name not in _group_of(cp.pipeline_app).commands
    refused = cs.run(name)
    assert refused.exit_code == EXIT_USAGE
    assert refused.stdout == ""


@pytest.mark.parametrize("app", [cp.pipeline_app, dash_cli.dash_app], ids=["pipeline", "dash"])
def test_no_serve_or_flush_appears_anywhere_in_the_tree(app: typer.Typer) -> None:
    for word in _every_word(app):
        assert "serve" not in word, word
        assert "flush" not in word, word


# --- --json is a boolean flag ---------------------------------------------------------------------


def test_the_json_commands_are_the_six_of_the_table() -> None:
    assert JSON_PATHS == [
        ("doctor",),
        ("ingest",),
        ("leaders",),
        ("measures",),
        ("prune",),
        ("rollup",),
    ]


@pytest.mark.parametrize("path", JSON_PATHS, ids=[" ".join(path) for path in JSON_PATHS])
def test_json_is_declared_as_a_boolean_flag(path: tuple[str, ...]) -> None:
    (option,) = [param for param in _params(cp.pipeline_app, path) if param.opts == ["--json"]]
    assert option.param_type_name == "option"
    assert option.is_flag is True
    assert option.secondary_opts == []
    assert option.required is False
    assert option.default is False


@pytest.mark.parametrize("path", JSON_PATHS, ids=[" ".join(path) for path in JSON_PATHS])
@pytest.mark.parametrize("value", ["true", "false", "1"])
def test_json_with_a_value_is_a_usage_error(path: tuple[str, ...], value: str) -> None:
    result = cs.run(*path, *POSITIONAL.get(path, ()), f"--json={value}")
    assert result.exit_code == EXIT_USAGE
    assert result.stdout == ""
    assert result.stderr != ""


@pytest.mark.parametrize("path", [("otel-env",), ("token", "create")], ids=["otel-env", "token"])
def test_the_commands_that_print_no_document_have_no_json_option(path: tuple[str, ...]) -> None:
    assert "--json" not in _declared(cp.pipeline_app, path)
    refused = cs.run(*path, "--json")
    assert refused.exit_code == EXIT_USAGE
    assert refused.stdout == ""


# --- help -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [(), ("token",), *sorted(OPTION_TABLE)],
    ids=["pipeline", "token", *PATH_IDS],
)
def test_help_renders_and_names_every_option_of_the_command(
    path: tuple[str, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(typer.rich_utils, "MAX_WIDTH", None, raising=False)
    result = cs.run(*path, "--help", env=HELP_ENV)
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stderr == ""
    text = ANSI_SEQUENCE_PATTERN.sub("", result.stdout)
    assert "Usage:" in text
    for declared in OPTION_TABLE.get(path, ()):
        assert declared in text
    if path == ():
        assert all(name in text for name in TOP_LEVEL_NAMES)
    if path == ("token",):
        assert "create" in text


# --- the collision guard of register_pipeline_commands ------------------------------------------


def _holding_command(name: str) -> typer.Typer:
    target = typer.Typer()

    @target.command(name)
    def existing() -> None:
        return None

    return target


def _holding_group(name: str) -> typer.Typer:
    inner = typer.Typer()

    @inner.command("child")
    def child() -> None:
        return None

    target = typer.Typer()
    target.add_typer(inner, name=name)
    return target


def _holding_unnamed(name: str) -> typer.Typer:
    """A command that has no explicit name: Typer derives it from the callback name."""
    target = typer.Typer()

    def existing() -> None:
        return None

    existing.__name__ = name.replace("-", "_")
    target.command()(existing)
    return target


HOLDERS: Final[dict[str, Any]] = {
    "command": _holding_command,
    "group": _holding_group,
    "unnamed-command": _holding_unnamed,
}


def test_registering_on_a_fresh_typer_binds_the_eight_commands() -> None:
    target = typer.Typer()
    cp.register_pipeline_commands(target)
    assert set(_group_of(target).commands) == TOP_LEVEL_NAMES
    for path in OPTION_TABLE:
        assert set(_declared(target, path)) == set(OPTION_TABLE[path])


def test_a_registered_command_runs(tmp_path: Path) -> None:
    target = typer.Typer()
    cp.register_pipeline_commands(target)
    home = tmp_path / "no-state-here"
    result = CliRunner().invoke(target, ["otel-env", "--user-ref", "ur-1", "--home", str(home)])
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout != ""
    assert not home.exists()


@pytest.mark.parametrize("kind", sorted(HOLDERS))
@pytest.mark.parametrize("name", sorted(TOP_LEVEL_NAMES))
def test_a_clash_on_any_one_name_refuses_the_call_and_registers_nothing(
    name: str, kind: str
) -> None:
    target = HOLDERS[kind](name)
    before = _snapshot(target)
    with pytest.raises(ValueError, match=re.escape(name)):
        cp.register_pipeline_commands(target)
    assert _snapshot(target) == before


def test_the_name_checked_last_and_the_name_checked_first_both_clash() -> None:
    first, last = cp.PIPELINE_COMMAND_NAMES[0], cp.PIPELINE_COMMAND_NAMES[-1]
    assert first != last
    for name in (first, last):
        target = _holding_command(name)
        before = _snapshot(target)
        with pytest.raises(ValueError):
            cp.register_pipeline_commands(target)
        assert _snapshot(target) == before


def test_an_existing_command_is_never_replaced() -> None:
    target = _holding_command("rollup")
    (original,) = [command.callback for command in target.registered_commands]
    with pytest.raises(ValueError):
        cp.register_pipeline_commands(target)
    assert [command.callback for command in target.registered_commands] == [original]
    assert original is not cp.rollup_command


def test_every_clashing_name_is_listed_in_sorted_order() -> None:
    target = _holding_command("rollup")

    @target.command("ingest")
    def ingest_again() -> None:
        return None

    with pytest.raises(ValueError, match=r"already has: ingest, rollup$"):
        cp.register_pipeline_commands(target)


def test_commands_that_do_not_clash_stay_after_a_registration() -> None:
    target = _holding_command("status")
    (original,) = [command.callback for command in target.registered_commands]
    cp.register_pipeline_commands(target)
    assert set(_group_of(target).commands) == TOP_LEVEL_NAMES | {"status"}
    assert original in [command.callback for command in target.registered_commands]


def test_a_second_registration_on_the_same_target_is_refused() -> None:
    target = typer.Typer()
    cp.register_pipeline_commands(target)
    before = _snapshot(target)
    with pytest.raises(ValueError) as refused:
        cp.register_pipeline_commands(target)
    assert str(refused.value).endswith(", ".join(sorted(TOP_LEVEL_NAMES)))
    assert _snapshot(target) == before


# --- the wave is additive -----------------------------------------------------------------------


def test_the_shipped_telemetry_app_keeps_its_seven_commands_and_gains_no_foreign_one() -> None:
    names = set(_group_of(shipped_cli.app).commands)
    assert names >= SHIPPED_TELEMETRY_NAMES
    assert names - TOP_LEVEL_NAMES == SHIPPED_TELEMETRY_NAMES
    for command in shipped_cli.app.registered_commands:
        assert command.callback is not None
        assert command.callback.__module__ not in {cp.__name__, dash_cli.__name__}


def test_the_root_app_keeps_its_commands_and_gains_no_pipeline_command() -> None:
    names = set(_group_of(root_cli.app).commands)
    assert names >= SHIPPED_ROOT_NAMES
    assert not names & (TOP_LEVEL_NAMES - {"doctor"})
    assert "dash" in names
    assert not names & {"serve", "flush"}
    root_doctor = [c for c in root_cli.app.registered_commands if c.name == "doctor"]
    assert [command.callback for command in root_doctor] != [cp.doctor_command]
    assert len(root_doctor) == 1
