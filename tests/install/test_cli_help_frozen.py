"""The help of the six installer apps, frozen (W9 U11; the CT-22 twin of `test_lock_cli_help.py`).

Four things are pinned.

1. The rendered `--help` of the install command and of each group and command of the plugin, skill,
   agent, config and persona apps, byte for byte against `cli_help_golden.GOLDEN`. A one-word change
   of `cli_help.py`, or an option added, removed or moved, fails the comparison of that page.
2. The option and argument tables of the frozen contract against the options and arguments the
   commands really have, in the order the help shows them; every option and argument carries a
   help text that is on the page; and the closed table `cli_help.HELP_TEXTS` is exactly the set of
   texts the apps show (the one text that no page shows is named and pinned).
3. The gate switches: `--yes` and `--no-scan` exist on install, plugin add and skill add only,
   neither has a short form, the help says what each one does and what it does not do, and no
   command has a switch that answers the override question or hides the gate.
4. The wording rule of S12G-1 on the rendered pages: no page calls a terminal or an approval prompt
   a limit of the tool, and none says that the scan is skipped.

Every page is rendered through `tests.install.support.cli_env.invoke`, which merges the plain
terminal `HELP_ENV` (no colour, a dumb terminal, the CI variables unset) under the width of the
golden, so a runner that forces colour or a width cannot change the text; one test also renders
through `render_help` at the 200 columns of the plain terminal and compares the words. No
`conftest.py` and no guard module: the temp world is bound here.
"""

import re
from functools import cache
from typing import Any, Final

import pytest
import typer.main

from tests.install.cli_help_golden import ARGUMENT_TABLE, FORBIDDEN_OPTIONS, GOLDEN, OPTION_TABLE
from tests.install.support import fixtures
from tests.install.support.cli_env import invoke, render_help, strip_ansi
from yakiire.install import cli_help
from yakiire.install.cli import InstallApps, build_install_apps
from yakiire.install.cli_deps import default_deps

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

WIDTH: Final = 80
PAGE_COUNT: Final = 24
MIN_WORDS: Final = 3
APP_NAMES: Final = ("install", "plugin", "skill", "agent", "config", "persona")
GATE_COMMANDS: Final = frozenset({"install", "plugin add", "skill add"})
# The install app has one command, so Typer shows that command's text on its page; the text of the
# app itself is on no page. The test below pins that, so a later change shows up as a red test.
NOT_SHOWN: Final = frozenset({"app:install"})
BOX: Final = str.maketrans(dict.fromkeys("\u2502\u256d\u2570\u2500\u256e\u256f", " "))
NO_SCAN_SENTENCE: Final = (
    "This asks for an extra override approval from a prompt, and the security gate still runs."
)
YES_SENTENCE: Final = (
    "Answer yes to an ordinary question. "
    "It never gives the extra override approval that --no-scan asks for."
)

HELP_FROZEN_SECTION_PATTERN: Final = re.compile(
    r"\u256d\u2500 (Arguments|Options) .*?\u2570", re.DOTALL
)
HELP_FROZEN_OPTION_ROW_PATTERN: Final = re.compile(
    r"^\u2502 +(-{1,2}[a-z][a-z-]*) +<", re.MULTILINE
)
HELP_FROZEN_ARGUMENT_ROW_PATTERN: Final = re.compile(
    r"^\u2502 [* ] +([A-Z][A-Z.]*) +<", re.MULTILINE
)
HELP_FROZEN_LIMIT_PATTERN: Final = re.compile(
    r"boundar|safeguard|barrier|sandbox|unbypass", re.IGNORECASE
)
HELP_FROZEN_SKIP_PATTERN: Final = re.compile(
    r"\b(skip\w*|bypass\w*|disabl\w*|turn\w* off)\b", re.IGNORECASE
)


@cache
def built() -> InstallApps:
    return build_install_apps(default_deps())


@cache
def commands_by_key() -> dict[str, Any]:
    """Every command and group of the six apps, by the words of its path."""
    found: dict[str, Any] = {}
    for name in APP_NAMES:
        root: Any = typer.main.get_command(getattr(built(), name))
        found[name] = root
        for child_name, child in getattr(root, "commands", {}).items():
            found[f"{name} {child_name}"] = child
    return found


def command_keys() -> list[str]:
    return [key for key, command in commands_by_key().items() if not hasattr(command, "commands")]


def argv_of(key: str) -> list[str]:
    return key.split()[1:]


@cache
def render_page(key: str) -> str:
    """The `--help` page of `key` at the width of the golden, without colour codes."""
    result = invoke(
        getattr(built(), key.split()[0]), [*argv_of(key), "--help"], env={"COLUMNS": str(WIDTH)}
    )
    assert result.exit_code == 0, result.output
    assert result.stderr == ""
    return strip_ansi(result.stdout)


def flat(text: str) -> str:
    """A page, or a text, as one line of single blanks with the table borders taken out."""
    return " ".join(strip_ansi(text).translate(BOX).split())


def real_options(command: Any) -> list[Any]:
    return [
        param
        for param in command.params
        if param.param_type_name == "option" and "--help" not in param.opts
    ]


def real_option_names(command: Any) -> tuple[str, ...]:
    return tuple(
        name for param in real_options(command) for name in (*param.opts, *param.secondary_opts)
    )


def real_argument_names(command: Any) -> tuple[str, ...]:
    return tuple(str(p.metavar) for p in command.params if p.param_type_name == "argument")


def section(page: str, title: str) -> str:
    found = {match.group(1): match.group(0) for match in HELP_FROZEN_SECTION_PATTERN.finditer(page)}
    return found.get(title, "")


# --- 1. the pages, byte for byte ----------------------------------------------------------------


def test_the_golden_holds_exactly_the_pages_of_the_six_apps() -> None:
    assert set(GOLDEN) == set(commands_by_key())
    assert len(GOLDEN) == PAGE_COUNT
    assert set(OPTION_TABLE) == set(command_keys())
    assert set(ARGUMENT_TABLE) <= set(command_keys())


@pytest.mark.parametrize("key", list(GOLDEN))
def test_the_help_of_each_app_and_command_is_frozen_byte_for_byte(key: str) -> None:
    assert render_page(key).split("\n") == list(GOLDEN[key])


@pytest.mark.parametrize("key", list(GOLDEN))
def test_a_page_is_rendered_at_the_fixed_width_and_holds_no_colour(key: str) -> None:
    page = render_page(key)

    assert "\x1b" not in page
    assert max(len(line) for line in page.split("\n")) == WIDTH


@pytest.mark.parametrize("key", list(GOLDEN))
def test_the_words_of_a_page_do_not_depend_on_the_terminal_width(key: str) -> None:
    wide = render_help(getattr(built(), key.split()[0]), argv_of(key))

    assert flat(wide) == flat(render_page(key))


# --- 2. the tables of the contract, and the texts the pages show --------------------------------


@pytest.mark.parametrize("key", list(OPTION_TABLE))
def test_the_options_of_a_command_are_the_contract_table_in_the_order_of_its_help(key: str) -> None:
    assert real_option_names(commands_by_key()[key]) == OPTION_TABLE[key]
    rows = HELP_FROZEN_OPTION_ROW_PATTERN.findall(section(render_page(key), "Options"))
    assert tuple(rows) == (*OPTION_TABLE[key], "--help")


@pytest.mark.parametrize("key", list(OPTION_TABLE))
def test_the_arguments_of_a_command_are_the_contract_table_in_the_order_of_its_help(
    key: str,
) -> None:
    expected = ARGUMENT_TABLE.get(key, ())

    assert real_argument_names(commands_by_key()[key]) == expected
    rows = HELP_FROZEN_ARGUMENT_ROW_PATTERN.findall(section(render_page(key), "Arguments"))
    assert tuple(rows) == expected


@pytest.mark.parametrize("key", list(OPTION_TABLE))
def test_every_option_and_argument_has_a_text_and_the_text_is_on_the_page(key: str) -> None:
    command = commands_by_key()[key]
    shown = flat(render_page(key))
    texts = [
        str(param.help)
        for param in command.params
        if param.param_type_name == "argument" or "--help" not in param.opts
    ]

    assert len(texts) == len(OPTION_TABLE[key]) + len(ARGUMENT_TABLE.get(key, ()))
    for text in texts:
        assert len(text.split()) >= MIN_WORDS, text
        assert flat(text) in shown, text
    assert flat(str(command.help)) in shown


def test_the_words_of_the_help_table_are_the_words_of_the_pages() -> None:
    from_apps: set[str] = set()
    for command in commands_by_key().values():
        from_apps.add(str(command.help))
        for param in command.params:
            if "--help" not in getattr(param, "opts", ()) and param.help:
                from_apps.add(str(param.help))
    wanted = {text for key, text in cli_help.HELP_TEXTS.items() if key not in NOT_SHOWN}
    everything = flat("\n".join("\n".join(lines) for lines in GOLDEN.values()))

    assert from_apps == wanted
    assert all(flat(text) in everything for text in wanted)


def test_the_one_text_that_no_page_shows_is_the_help_of_the_one_command_app() -> None:
    everything = flat("\n".join("\n".join(lines) for lines in GOLDEN.values()))

    assert {"app:install"} == NOT_SHOWN
    assert cli_help.HELP_TEXTS["app:install"] == cli_help.INSTALL_HELP
    assert flat(cli_help.INSTALL_HELP) not in everything
    assert not hasattr(commands_by_key()["install"], "commands")


# --- 3. the gate switches -----------------------------------------------------------------------


def test_yes_and_no_scan_exist_on_the_three_gate_commands_only() -> None:
    for switch in ("--yes", "--no-scan"):
        in_table = {key for key, names in OPTION_TABLE.items() if switch in names}
        really = {
            key for key in command_keys() if switch in real_option_names(commands_by_key()[key])
        }

        assert in_table == GATE_COMMANDS, switch
        assert really == GATE_COMMANDS, switch


@pytest.mark.parametrize("key", sorted(GATE_COMMANDS))
def test_neither_gate_switch_has_a_short_form(key: str) -> None:
    spellings = {
        tuple(param.opts) + tuple(param.secondary_opts)
        for param in real_options(commands_by_key()[key])
        if {"--yes", "--no-scan"} & set(param.opts)
    }

    assert spellings == {("--yes",), ("--no-scan",)}


@pytest.mark.parametrize("key", command_keys())
def test_no_command_has_a_switch_that_answers_the_override_or_hides_the_gate(key: str) -> None:
    flags = set(real_option_names(commands_by_key()[key]))

    assert flags & set(FORBIDDEN_OPTIONS) == set()
    assert "--yes" not in FORBIDDEN_OPTIONS
    assert "--no-scan" not in FORBIDDEN_OPTIONS


@pytest.mark.parametrize("key", sorted(GATE_COMMANDS))
def test_the_page_of_a_gate_command_says_what_yes_and_no_scan_do_and_do_not_do(key: str) -> None:
    shown = flat(render_page(key))

    assert flat(NO_SCAN_SENTENCE) in shown
    assert flat(YES_SENTENCE) in shown
    assert flat(cli_help.OPTION_HELP["--no-scan"]) in shown
    assert flat(cli_help.OPTION_HELP["--yes"]) in shown


def test_the_help_of_the_two_switches_is_the_pair_of_sentences_and_nothing_else() -> None:
    assert cli_help.OPTION_HELP["--yes"] == YES_SENTENCE
    assert cli_help.OPTION_HELP["--no-scan"].endswith(NO_SCAN_SENTENCE)
    assert cli_help.OPTION_HELP["--no-scan"].startswith("Ask to install without the security scan.")


# --- 4. the wording rule of S12G-1 on the pages -------------------------------------------------


@pytest.mark.parametrize("key", list(GOLDEN))
def test_no_page_calls_a_terminal_or_an_approval_prompt_a_limit_of_the_tool(key: str) -> None:
    assert HELP_FROZEN_LIMIT_PATTERN.search(flat(render_page(key))) is None


@pytest.mark.parametrize("key", list(GOLDEN))
def test_no_page_says_that_the_scan_is_skipped_or_bypassed(key: str) -> None:
    assert HELP_FROZEN_SKIP_PATTERN.search(flat(render_page(key))) is None
