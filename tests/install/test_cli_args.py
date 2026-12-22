"""The shared parsers of the installer apps: agent, scope, mode, reference shape, bare names.

A bad value is a usage error (exit 2) whose text is fixed and never repeats what was typed. A bare
name is resolved in ONE place: a plugin, a skill, both (ambiguous) or neither (unknown), and both
refusals exit 2. A project scope without a project root is the very error `mcp register` gives.
Mutation check: dropping the `claude` alias, or taking the plugin silently when a skill has the
same name, turns the tests named after them red.
"""

from collections.abc import Callable
from typing import Final

import pytest
import typer

from tests.install.support import fixtures
from tests.install.support import pure_reconcile as pr
from tests.install.support.cli_env import invoke, render_help
from tests.install.support.env import TempWorld
from yakiire.cli_common import OutputFormat
from yakiire.install import cli_exit
from yakiire.install.catalog_model import Catalog
from yakiire.install.cli_args import (
    CwdOption,
    HomeOption,
    InstallFormatOption,
    InstallJsonOption,
    ParsedRef,
    QuietOption,
    parse_agent,
    parse_mode,
    parse_ref,
    parse_scope,
    require_project_root,
    resolve_bare_ref,
    resolve_format,
)
from yakiire.install.cli_help import OPTION_HELP
from yakiire.install.cli_out import say
from yakiire.install.errors import InstallError
from yakiire.install.mcp.cli_mcp import _scope_ref
from yakiire.install.roots import Roots
from yakiire.install.seam import AGENT_IDS, ItemRequest

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

JUNK: Final = "zz-not-a-valid-value-qq"
CATALOG_PLUGINS: Final = {"alpha": ("beta",), "gamma": ("alpha",)}
GOOD_REFS: Final = {
    "plugin:data-analyst": ParsedRef("plugin", "data-analyst"),
    "plugin:data-analyst@acme": ParsedRef("plugin", "data-analyst", "acme"),
    "plugin:data-analyst==1.2.3": ParsedRef("plugin", "data-analyst", None, "1.2.3"),
    "plugin:data-analyst@acme==1.2.3-rc.1": ParsedRef(
        "plugin", "data-analyst", "acme", "1.2.3-rc.1"
    ),
    "skill:analyze": ParsedRef("skill", "analyze"),
    "analyze": ParsedRef("bare", "analyze"),
}
BAD_REFS: Final = (
    "",
    "plugin:",
    "plugin:@acme",
    "plugin:x@",
    "plugin:x==",
    "plugin:x@acme@acme",
    "plugin:x==1@acme",
    "plugin:UPPER",
    "plugin:x y",
    "plugin:../x",
    "skill:",
    "skill:x@acme",
    "skill:x==1",
    "skill:A",
    "other:thing",
    "a:b",
    "a b",
    "../x",
    "-x",
    "x\x1b[31m",
    "x\n",
)


def probe_app(catalog: Catalog) -> typer.Typer:
    """One command per parser, each run under `guarded` like the commands of the real apps."""
    app = typer.Typer(add_completion=False)

    @app.command("agent")
    def agent_command(value: str) -> None:
        cli_exit.guarded(lambda: say(parse_agent(value)))

    @app.command("scope")
    def scope_command(value: str) -> None:
        cli_exit.guarded(lambda: say(parse_scope(value)))

    @app.command("mode")
    def mode_command(value: str) -> None:
        cli_exit.guarded(lambda: say(parse_mode(value)))

    @app.command("ref")
    def ref_command(value: str) -> None:
        cli_exit.guarded(lambda: say(repr(parse_ref(value))))

    @app.command("bare")
    def bare_command(value: str) -> None:
        def run() -> None:
            request = resolve_bare_ref(value, catalog)
            say(f"{request.kind} {request.name}")

        cli_exit.guarded(run)

    return app


def options_app() -> typer.Typer:
    app = typer.Typer(add_completion=False)

    @app.command("show")
    def show_command(
        home: HomeOption = None,
        cwd: CwdOption = None,
        fmt: InstallFormatOption = None,
        as_json: InstallJsonOption = False,
        quiet: QuietOption = False,
    ) -> None:
        chosen = resolve_format(fmt, as_json)
        cli_exit.guarded(lambda: say(f"{home}|{cwd}|{chosen.value}|{quiet}"))

    @app.command("other")
    def other_command() -> None:
        cli_exit.guarded(lambda: say("other"))

    return app


@pytest.fixture
def catalog(world: TempWorld) -> Catalog:
    return pr.build_catalog(world.root / "market", CATALOG_PLUGINS)


@pytest.fixture
def probe(catalog: Catalog) -> typer.Typer:
    return probe_app(catalog)


@pytest.mark.parametrize("agent", AGENT_IDS)
def test_every_agent_id_parses_to_itself(agent: str) -> None:
    assert parse_agent(agent) == agent


def test_claude_is_an_alias_of_claude_code() -> None:
    assert parse_agent("claude") == "claude-code"


@pytest.mark.parametrize(
    ("parse", "good"),
    [(parse_scope, ("user", "project")), (parse_mode, ("auto", "native", "skills-dir"))],
)
def test_scopes_and_modes_parse_to_themselves(
    parse: Callable[[str], object], good: tuple[str, ...]
) -> None:
    assert [parse(value) for value in good] == list(good)


@pytest.mark.parametrize(
    ("parse", "bad"),
    [
        (parse_agent, ("", "Claude", "cursor-agent", "gpt", "claude\x1b[31m", JUNK)),
        (parse_scope, ("", "User", "global", "both", JUNK)),
        (parse_mode, ("", "Auto", "symlink", "native ", JUNK)),
    ],
)
def test_a_bad_value_is_a_usage_error_that_never_repeats_what_was_typed(
    parse: Callable[[str], object], bad: tuple[str, ...]
) -> None:
    for value in bad:
        with pytest.raises(typer.BadParameter) as caught:
            parse(value)
        shown = str(caught.value)
        assert JUNK not in shown
        assert "\x1b" not in shown


@pytest.mark.parametrize(
    ("command", "value"),
    [
        ("agent", JUNK),
        ("scope", JUNK),
        ("mode", JUNK),
        ("ref", "zz:not a valid ref qq"),
    ],
)
def test_a_bad_value_exits_2_with_no_echo_and_no_traceback(
    probe: typer.Typer, command: str, value: str
) -> None:
    result = invoke(probe, [command, value])
    assert result.exit_code == 2
    assert value not in result.stdout + result.stderr
    assert "Traceback" not in result.stdout + result.stderr


@pytest.mark.parametrize(("text", "expected"), list(GOOD_REFS.items()))
def test_a_reference_of_the_right_shape_parses(text: str, expected: ParsedRef) -> None:
    assert parse_ref(text) == expected


@pytest.mark.parametrize("text", BAD_REFS)
def test_a_reference_of_the_wrong_shape_is_a_usage_error(text: str) -> None:
    with pytest.raises(typer.BadParameter):
        parse_ref(text)


def test_a_bare_name_that_is_a_plugin_resolves_to_the_plugin(catalog: Catalog) -> None:
    assert resolve_bare_ref("gamma", catalog) == ItemRequest("plugin", "gamma")


def test_a_bare_name_that_is_a_skill_resolves_to_the_skill(catalog: Catalog) -> None:
    assert resolve_bare_ref("beta", catalog) == ItemRequest("skill", "beta")


def test_a_bare_name_that_is_both_is_ambiguous_and_nothing_is_taken_silently(
    catalog: Catalog,
) -> None:
    assert catalog.plugin("alpha") is not None
    assert catalog.skills_named("alpha")
    with pytest.raises(InstallError) as caught:
        resolve_bare_ref("alpha", catalog)
    assert caught.value.code == "E_AMBIGUOUS_REF"
    assert cli_exit.status_of(caught.value) == 2


def test_a_bare_name_that_is_neither_is_an_unknown_plugin_and_is_scrubbed(
    catalog: Catalog,
) -> None:
    with pytest.raises(InstallError) as caught:
        resolve_bare_ref("no\x1b[31mpe", catalog)
    assert caught.value.code == "E_UNKNOWN_PLUGIN"
    assert cli_exit.status_of(caught.value) == 2
    assert "\x1b" not in str(caught.value)


@pytest.mark.parametrize(
    ("name", "code"), [("alpha", "E_AMBIGUOUS_REF"), ("nothing", "E_UNKNOWN_PLUGIN")]
)
def test_both_bare_refusals_exit_2_with_one_error_line(
    probe: typer.Typer, name: str, code: str
) -> None:
    result = invoke(probe, ["bare", name])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr.startswith(f"error: {code}: ")
    assert len(result.stderr.splitlines()) == 1


def test_a_project_scope_without_a_project_root_is_the_error_mcp_register_gives(
    world: TempWorld,
) -> None:
    roots = Roots(home=world.home)
    with pytest.raises(InstallError) as ours:
        require_project_root("project", roots)
    with pytest.raises(InstallError) as theirs:
        _scope_ref(roots, "project")
    assert (ours.value.code, ours.value.message, dict(ours.value.details)) == (
        theirs.value.code,
        theirs.value.message,
        dict(theirs.value.details),
    )
    assert ours.value.code == "E_PATH_ESCAPE"
    assert cli_exit.status_of(ours.value) == 1


def test_a_user_scope_and_a_project_scope_with_a_root_are_accepted(world: TempWorld) -> None:
    require_project_root("user", Roots(home=world.home))
    require_project_root("project", Roots(home=world.home, project=world.root / "project"))


def test_the_option_types_carry_home_cwd_format_json_and_quiet() -> None:
    app = options_app()
    shown = invoke(app, ["show", "--home", "/h", "--cwd", "/c", "--json", "-q"])
    assert shown.exit_code == 0, shown.output
    assert shown.stdout.strip() == "/h|/c|json|True"
    bare = invoke(app, ["show"])
    assert bare.stdout.strip() == f"None|None|{OutputFormat.TEXT.value}|False"
    spelled = invoke(app, ["show", "--format", "json"])
    assert spelled.stdout.strip() == "None|None|json|False"
    assert invoke(app, ["show", "--json", "--format", "text"]).exit_code == 2


def test_the_option_help_is_the_frozen_text_of_cli_help() -> None:
    flat = " ".join(render_help(options_app(), ["show"]).replace("│", " ").split())
    for flag in ("--home", "--cwd", "--json", "--format", "-q"):
        assert " ".join(OPTION_HELP[flag].split()) in flat, flag
