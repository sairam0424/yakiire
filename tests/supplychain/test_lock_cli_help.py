"""Wave 2 S12-C, unit U15 (CT-22): the help of the lock and baseline commands, frozen.

Four things are pinned here.

1. The rendered `--help` of the `lock` group, of each of its commands (the `ledger` and `policy`
   sub-apps and their commands included) and of the `baseline` app and its `add` command, at 80
   columns without colour, byte for byte against `lock_help_golden.GOLDEN`. A one-word change of
   `lock_help.py`, an option added, removed or moved, fails the comparison of that page.
2. The option table of contract section 1 against the options and arguments the commands really
   have, in the order the help shows them; every option and argument carries a help text that is on
   the page; no lock command has `--yes`, `--force`, `--output` or a way around the challenge.
3. The sentences that must be said plainly, each as a test of its own: the terminal rule prevents
   accidents and a program that drives a pseudo-terminal passes it (S12G-1); the typed per-call
   challenge; the configuration key that is accepted and inert; the home check and the callers it
   does not cover (S12G-2); a remove withdraws an earlier approval and a revoke withdraws none
   (S12G-10); the write order, what a failed write leaves behind and the file modes (S12G-12); the
   exit codes.
4. The closed table of reasons (`lock_cli_support.REASONS`) against the words of `lock_help.py`,
   and the R-INERT rule over every new module, which only holds once the help is final.

The page is rendered through Typer's `CliRunner` with the width and colour variables set, and the
colour codes are cut out, so a runner that forces colour does not change the text. The code under
test is imported inside the helpers. No `conftest.py`, no guard module.
"""

import ast
import re
from functools import cache
from typing import TYPE_CHECKING, Final

import pytest

from tests.supplychain.lock_cli_support import (
    REASONS,
    SRC_PACKAGE,
    inert_rule_violations,
    new_module_paths,
)
from tests.supplychain.lock_help_golden import (
    ARGUMENT_TABLE,
    FORBIDDEN_OPTIONS,
    GOLDEN,
    OPTION_TABLE,
)

if TYPE_CHECKING:
    import typer
    import typer.core

    Node = typer.core.TyperCommand | typer.core.TyperGroup

WIDTH: Final = 80
HELP_ENV: Final[dict[str, str | None]] = {
    "COLUMNS": str(WIDTH),
    "NO_COLOR": "1",
    "TERM": "dumb",
    "CI": None,
    "GITHUB_ACTIONS": None,
    "FORCE_COLOR": None,
    "PY_COLORS": None,
    "TERMINAL_WIDTH": None,
}
ANSI_CODES: Final = re.compile(r"\x1b\[[0-9;]*m")
BOX: Final = str.maketrans(dict.fromkeys("\u2502\u256d\u2570\u2500\u256e\u256f", " "))
SLUG: Final = re.compile(r"[a-z]+(?:_[a-z]+)+")
REASONS_MARKER: Final = "The reasons of exit 2 are "
BASELINE_ONLY_REASON: Final = "baseline_invalid"
LOCK_NAME_ONLY: Final = frozenset({"lock", "ledger", "policy", "baseline"})


def build_app(group: str) -> "typer.Typer":
    from yakiire.supplychain.cli_baseline import build_baseline_app
    from yakiire.supplychain.cli_lock import build_lock_app

    return build_baseline_app() if group == "baseline" else build_lock_app()


@cache
def render_help(key: str) -> str:
    """The help page of `key` (the words of its path, `lock status`, `baseline add`)."""
    from typer.testing import CliRunner

    words = key.split()
    result = CliRunner().invoke(build_app(words[0]), [*words[1:], "--help"], env=HELP_ENV)
    assert result.exit_code == 0, result.output
    assert result.stderr == ""
    return ANSI_CODES.sub("", result.stdout)


def flat(text: str) -> str:
    """A page, or a text, as one line of single blanks with the table borders taken out."""
    return " ".join(ANSI_CODES.sub("", text).translate(BOX).split())


@cache
def commands_by_path() -> "dict[str, Node]":
    """Every group and command of both apps, by the words of its path."""
    import typer.core
    from typer.main import get_command

    found: dict[str, Node] = {}

    def walk(command: "Node", path: str) -> None:
        found[path] = command
        if isinstance(command, typer.core.TyperGroup):
            for name, child in command.commands.items():
                assert isinstance(child, typer.core.TyperGroup | typer.core.TyperCommand)
                walk(child, f"{path} {name}")

    for group in ("lock", "baseline"):
        root = get_command(build_app(group))
        assert isinstance(root, typer.core.TyperGroup | typer.core.TyperCommand)
        walk(root, group)
    return found


def real_options(command: "Node") -> "list[typer.core.TyperOption]":
    import typer.core

    return [
        param
        for param in command.params
        if isinstance(param, typer.core.TyperOption) and "--help" not in param.opts
    ]


def real_option_names(command: "Node") -> tuple[str, ...]:
    return tuple(
        name
        for option in real_options(command)
        for name in (*option.opts, *option.secondary_opts)
        if name.startswith("--")
    )


def real_argument_names(command: "Node") -> tuple[str, ...]:
    import typer.core

    return tuple(
        (param.name or "").upper()
        for param in command.params
        if isinstance(param, typer.core.TyperArgument)
    )


def command_keys() -> list[str]:
    import typer.core

    return [
        key
        for key, command in commands_by_path().items()
        if not isinstance(command, typer.core.TyperGroup)
    ]


# --- 1. the pages, byte for byte ----------------------------------------------------------------


def test_the_golden_holds_exactly_the_groups_and_commands_the_two_apps_have() -> None:
    assert set(GOLDEN) == set(commands_by_path())
    assert set(OPTION_TABLE) == set(command_keys())
    assert len(GOLDEN) == 17


@pytest.mark.parametrize("key", list(GOLDEN))
def test_the_help_of_each_group_and_command_is_frozen_byte_for_byte(key: str) -> None:
    assert render_help(key).split("\n") == list(GOLDEN[key])


@pytest.mark.parametrize("key", list(GOLDEN))
def test_a_page_is_rendered_at_the_fixed_width_and_holds_no_colour(key: str) -> None:
    page = render_help(key)
    assert "\x1b" not in page
    assert max(len(line) for line in page.split("\n")) == WIDTH


@pytest.mark.parametrize("key", list(GOLDEN))
def test_no_page_points_at_text_that_is_not_on_it(key: str) -> None:
    """The notes are in the help of the group; a command names that page, not 'above'."""
    assert not re.search(r"\babove\b", flat(render_help(key)))


@pytest.mark.parametrize("key", [k for k in GOLDEN if k not in LOCK_NAME_ONLY])
def test_a_command_that_points_at_a_group_page_names_the_command_that_shows_it(key: str) -> None:
    text = flat(render_help(key))
    for pointer in re.findall(r"in (lock|baseline) --help", text):
        assert key.split()[0] == pointer


# --- 2. the option table of the contract, and the options that must not exist -------------------


@pytest.mark.parametrize("key", list(OPTION_TABLE))
def test_the_options_of_a_command_are_the_contract_table_in_the_order_of_its_help(
    key: str,
) -> None:
    assert real_option_names(commands_by_path()[key]) == OPTION_TABLE[key]
    rows = re.findall(r"^\u2502 (--[a-z-]+)", render_help(key), re.MULTILINE)
    assert rows == [*OPTION_TABLE[key], "--help"]


@pytest.mark.parametrize("key", command_keys())
def test_the_arguments_of_a_command_are_the_contract_table(key: str) -> None:
    assert real_argument_names(commands_by_path()[key]) == ARGUMENT_TABLE.get(key, ())


@pytest.mark.parametrize("key", command_keys())
def test_every_option_and_argument_has_a_text_and_the_text_is_on_the_page(key: str) -> None:
    import typer.core

    command = commands_by_path()[key]
    shown = flat(render_help(key))
    texts = [str(option.help) for option in real_options(command)]
    texts += [
        str(getattr(param, "help", ""))
        for param in command.params
        if isinstance(param, typer.core.TyperArgument)
    ]
    assert len(texts) == len(OPTION_TABLE[key]) + len(ARGUMENT_TABLE.get(key, ()))
    for text in texts:
        assert len(text.split()) >= 4, text
        assert flat(text) in shown, text
    assert flat(command.help or "") in shown


@pytest.mark.parametrize("key", list(GOLDEN))
def test_no_command_has_a_switch_that_skips_or_hides_the_challenge(key: str) -> None:
    command = commands_by_path()[key]
    flags = {
        flag for option in real_options(command) for flag in (*option.opts, *option.secondary_opts)
    }
    assert flags & set(FORBIDDEN_OPTIONS) == set()


def test_the_only_approval_switch_of_the_lock_group_is_approve_of_lock_add() -> None:
    switches = {
        key: sorted(n for n in real_option_names(command) if "approv" in n)
        for key, command in commands_by_path().items()
    }
    assert {key: names for key, names in switches.items() if names} == {"lock add": ["--approve"]}


# --- 3. the sentences that must be said plainly -------------------------------------------------

TERMINAL_RULE: Final = (
    "The terminal rule prevents accidents; it is not a security boundary. An approval needs both "
    "standard input and standard output on a terminal, and the challenge printed in the prompt "
    "typed back: it is new at each call, so a pipe, a redirect, a CI job or a script that does "
    "not read the prompt cannot approve by mistake. A program that opens a pseudo-terminal and "
    "reads the prompt (python pty, expect, a driver around script) passes both checks. That is "
    "a known limit, not a defense: script with input from /dev/null passes the terminal check "
    "and fails the challenge. Approve at your own terminal."
)
INERT_KEY: Final = (
    "The configuration key scanner.approve_without_tty is still accepted and does nothing here: "
    "these commands never read it, and no config.yaml, in a project or in the home, can turn the "
    "approval off."
)
HOME_CHECK: Final = (
    "Each command checks the yakiire home before it reads or writes anything: a real folder "
    "owned by you with no group or other permission bits. Otherwise it stops with reason "
    "unsafe_home and the cause as detail."
)
HOME_LIMIT: Final = (
    "Other callers of the home (scan --record, the installer, doctor) are not changed here, "
    "which is a known limit."
)
EARLIER_APPROVAL: Final = (
    "lock remove, and removing an installed item, withdraw the approvals of the same kind and "
    "name at the same folder hash, from any origin and at any tier: their rows stay in the ledger "
    "and are no longer honoured, so the next time that folder needs an approval it is asked for "
    "again. The gate reads an approval by folder hash and tier only, so an approval under another "
    "name still counts for the same folder. lock revoke withdraws no approval: a revoked hash, "
    "name, publisher or signer is denied before any approval is read."
)
REMOVE_WITHDRAWS: Final = (
    "The remove row withdraws the approvals of the same kind and name at the hash of the entry: "
    "see the notes in lock --help."
)
KEPT_FOR_LATER: Final = (
    "The ruleset version and the report hash that an approval also stores are kept for a later "
    "gate and are not read today (a known limit)."
)
WRITE_ORDER_ADD: Final = (
    "Write order. lock add and lock remove write the ledger rows and skills.lock under one lock, "
    "and the change is announced only after both succeeded. When skills.lock cannot be written "
    "after the ledger rows were, the rows stay, a fail row follows them and the command exits 2 "
    "with lock_write_failed: an approval that lock add wrote stands even then (a known limit), "
    "and so does a withdrawal that lock remove wrote."
)
WRITE_ORDER_REVOKE: Final = (
    "lock revoke writes the revocation store first and the ledger row second; if the row fails "
    "the revocation stays."
)
WRITE_ORDER_BASELINE: Final = (
    "scan baseline add writes the baseline file first and its ledger event second; a file "
    "without a verified event approves nothing."
)
MODES: Final = (
    "created with mode 0666 minus your umask: 0644 under umask 022, 0664 under 002, 0666 under "
    "000. The ledger copy is mode 0600 in a folder of mode 0700."
)
EXIT_CODES: Final = (
    "Exit status: 0 for success, an allow, a valid file or a clean result; 1 for a negative "
    "result: a denied check, a verify --frozen with any finding, a ledger that does not verify, "
    "an invalid policy file, an add that is denied or a diff with differences; 3 when a check or "
    "an add needs an approval that nobody gave (reason security_refusal); 2 for a usage error, "
    "any refusal and an internal error."
)
BASELINE_EXIT_CODES: Final = (
    "Exit status: 0 for a baseline file that was written and approved; 2 for every refusal and "
    "every error."
)
SENTENCES: Final[tuple[tuple[str, str, str], ...]] = (
    ("S12G-1 terminal rule", "lock", TERMINAL_RULE),
    ("S12G-1 terminal rule", "baseline", TERMINAL_RULE),
    ("typed challenge", "lock approve", "the challenge typed back"),
    ("typed challenge", "lock add", "you type the challenge back"),
    ("typed challenge", "baseline add", "you type the challenge back"),
    ("typed challenge", "lock add", "It needs standard input and standard output on a terminal."),
    ("inert key", "lock", INERT_KEY),
    ("inert key", "baseline", INERT_KEY),
    ("S12G-2 home check", "lock", HOME_CHECK),
    ("S12G-2 home check", "baseline", HOME_CHECK),
    ("S12G-2 other callers", "lock", HOME_LIMIT),
    ("S12G-2 other callers", "baseline", HOME_LIMIT),
    ("S12G-2 missing home", "lock", "a read of a home that does not exist yet"),
    ("S12G-10 earlier approval", "lock", EARLIER_APPROVAL),
    ("S12G-10 earlier approval", "lock remove", REMOVE_WITHDRAWS),
    ("S12G-10 kept for later", "lock", KEPT_FOR_LATER),
    ("write order add", "lock", WRITE_ORDER_ADD),
    ("write order revoke", "lock", WRITE_ORDER_REVOKE),
    ("write order baseline", "lock", WRITE_ORDER_BASELINE),
    ("write order baseline", "baseline", WRITE_ORDER_BASELINE),
    ("write order revoke", "lock revoke", "the revocation stays: it is never rolled back"),
    ("S12G-12 modes", "lock", MODES),
    ("S12G-12 modes", "baseline", MODES),
    ("S12G-12 modes", "lock add", "The lock file mode is 0666 minus the umask"),
    ("exit codes", "lock", EXIT_CODES),
    ("exit codes", "baseline", BASELINE_EXIT_CODES),
    (
        "exit of check",
        "lock check",
        "Exit status: 0 for allow, 1 for deny, 3 for an ask that nobody answered (reason "
        "security_refusal, with the decision still on standard output), 2 for a usage error or "
        "a refusal.",
    ),
    ("exit of add", "lock add", "Exit status: 0 locked; 1 deny; 3 ask; 2 for a bad option,"),
    ("exit of approve", "lock approve", "Exit status: 0 approved; 2 for a bad option,"),
    ("exit of remove", "lock remove", "Exit status: 0 removed; 2 for a bad option,"),
    ("exit of verify", "lock verify", "Exit status: 0; 1 with --frozen and a finding; 2 for a bad"),
    ("exit of diff", "lock diff", "1 when they differ; 2 for an unknown key, a bad option,"),
    ("exit of revoke", "lock revoke", "Exit status: 0 revoked; 2 for no selector or two,"),
    ("exit of ledger show", "lock ledger show", "The exit status is 0 even when the chain is"),
    ("exit of ledger verify", "lock ledger verify", "Exit 0 when the chain holds, 1 when it is"),
    ("exit of policy check", "lock policy check", "Exit 0 when it is, 1 when it is not"),
    ("exit of baseline add", "baseline add", "Exit status: 0 written and approved; 2 for a bad"),
)


@pytest.mark.parametrize(
    ("page", "sentence"),
    [pytest.param(page, text, id=f"{label}-{page}") for label, page, text in SENTENCES],
)
def test_the_help_says_plainly_what_the_commands_do_and_do_not_do(page: str, sentence: str) -> None:
    assert flat(sentence) in flat(render_help(page))


def test_the_notes_say_which_commands_ask_for_a_terminal_and_which_do_not() -> None:
    assert "It needs no terminal, because it only tightens." in flat(render_help("lock remove"))
    assert "It needs no terminal, because it only tightens." in flat(render_help("lock revoke"))


# --- 4. the reason table and the R-INERT rule ---------------------------------------------------


def reasons_named_by(paragraph: str) -> list[str]:
    assert paragraph.count(REASONS_MARKER) == 1
    return SLUG.findall(paragraph.split(REASONS_MARKER, 1)[1])


def test_the_reasons_of_exit_2_in_the_lock_group_help_are_the_contract_table_in_order() -> None:
    from yakiire.supplychain import lock_help

    assert reasons_named_by(lock_help.EXIT_CODE_PARAGRAPH) == list(REASONS)
    assert flat(lock_help.EXIT_CODE_PARAGRAPH) in flat(render_help("lock"))


def test_the_baseline_help_names_only_reasons_of_the_table_and_its_own_baseline_invalid() -> None:
    from yakiire.supplychain import lock_help

    named = reasons_named_by(lock_help.BASELINE_EXIT_PARAGRAPH)
    assert BASELINE_ONLY_REASON in named
    assert set(named) <= set(REASONS) | {BASELINE_ONLY_REASON}
    assert flat(lock_help.BASELINE_EXIT_PARAGRAPH) in flat(render_help("baseline"))


@pytest.mark.parametrize("reason", REASONS)
def test_every_reason_slug_of_the_contract_is_named_in_the_help_of_some_command(
    reason: str,
) -> None:
    pattern = re.compile(rf"(?<![a-z_]){reason}(?![a-z_])")
    assert any(pattern.search(flat(render_help(key))) for key in GOLDEN)


def test_no_reason_slug_is_in_the_table_twice() -> None:
    assert len(set(REASONS)) == len(REASONS) == 21


def test_lock_help_holds_module_level_final_strings_and_nothing_else() -> None:
    tree = ast.parse((SRC_PACKAGE / "lock_help.py").read_text(encoding="utf-8"))
    first, *rest = tree.body
    assert isinstance(first, ast.Expr)
    for statement in rest:
        if isinstance(statement, ast.ImportFrom):
            assert statement.module == "typing"
            assert [alias.name for alias in statement.names] == ["Final"]
            continue
        assert isinstance(statement, ast.AnnAssign)
        assert isinstance(statement.annotation, ast.Name)
        assert statement.annotation.id == "Final"
        assert isinstance(statement.value, ast.Constant)
        assert isinstance(statement.value.value, str)


def test_every_help_text_of_lock_help_is_on_a_frozen_page() -> None:
    """A string of `lock_help` that no page shows would be a word nothing pins."""
    from yakiire.supplychain import lock_help

    pages = " ".join(flat(render_help(key)) for key in GOLDEN)
    texts = {
        name: value
        for name, value in vars(lock_help).items()
        if name.isupper() and isinstance(value, str) and " " in value
    }
    assert len(texts) > 40
    assert [name for name, value in texts.items() if flat(value) not in pages] == []


def test_the_inert_rule_holds_over_every_new_module_with_the_final_help() -> None:
    paths = new_module_paths()
    names = {path.name for path in paths}
    assert {
        "cli_lock.py",
        "cli_baseline.py",
        "lock_help.py",
        "render.py",
        "terminal_gate.py",
    } <= names
    found = {path.name: inert_rule_violations(path) for path in paths}
    assert {name: lines for name, lines in found.items() if lines} == {}
