"""The root registers `lock` and `scan baseline` (S12 part 2, docs step): what a user can reach.

`lock` and `scan baseline` are mounted lazily (see `_DeferredTyper` in `src/yakiire/cli.py`), so
the tree Typer builds is the only place where the registration can be seen. Pinned here:

- the root holds `lock` once, and `scan` holds `baseline` once, each as a group with the
  commands the design names (no more, no fewer);
- the help of each of the two groups opens with the sentence its README row carries (CT-22), so
  a changed help string or a changed row is one failing comparison;
- the help pages render in a plain terminal, and the terminal-rule paragraph is on the page;
- a call through the root that stops at a usage error creates nothing in a clean home;
- building the whole command tree loads the two command modules (so this is not vacuous) and
  neither the database library nor the YAML library.

Every call that reads Typer or Rich help runs in a plain terminal (no colour, 200 columns, no CI
marker), so the result does not depend on the runner, the width or the clock; HOME is a folder of
the test, never the real one.
"""

import json
import re
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest
import typer.core
import typer.main
from typer.testing import CliRunner

from tests.contracts.test_docs_support import read_doc, section, squash
from tests.support.adversarial import cli_environment
from yakiire.cli import app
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

README: Final = "README.md"
PROBE_TIMEOUT_S: Final = 60.0
LOCK_COMMANDS: Final = frozenset(
    {"status", "ledger", "policy", "check", "approve", "remove", "add", "verify", "diff", "revoke"}
)
LEDGER_COMMANDS: Final = frozenset({"show", "verify"})
POLICY_COMMANDS: Final = frozenset({"show", "check"})
HEAVY_PREFIXES: Final = ("sqlite3", "_sqlite3", "ruamel")
NEW_COMMAND_MODULES: Final = ("yakiire.supplychain.cli_lock", "yakiire.supplychain.cli_baseline")


def _group_at(*words: str) -> typer.core.TyperGroup:
    """The group the words name, from the root of the command tree Typer builds."""
    current = typer.main.get_command(app)
    for word in words:
        assert isinstance(current, typer.core.TyperGroup), word
        current = current.commands[word]
    assert isinstance(current, typer.core.TyperGroup), words
    return current


def _readme_row(words: str) -> str:
    """The text of the README table row whose first cell is the command `yakiire <words>`."""
    pattern = re.compile(rf"^\| `yakiire {re.escape(words)}` \| (.+?) \|$", re.MULTILINE)
    found = pattern.findall(read_doc(README))
    assert len(found) == 1, f"{words}: {len(found)} rows"
    return squash(found[0])


def _first_paragraph(text: str | None) -> str:
    assert text, "the group has no help"
    return squash(text.split("\n\n")[0])


def _invoke(arguments: list[str], env: Mapping[str, str | None] | None = None) -> tuple[int, str]:
    result = CliRunner().invoke(app, arguments, env=dict(env or PLAIN_HELP_ENV))
    return result.exit_code, result.output


def test_the_root_registers_lock_once() -> None:
    names = [group.name for group in app.registered_groups]
    assert names.count("lock") == 1
    assert "lock" in _group_at().commands


def test_scan_registers_baseline_with_add() -> None:
    scan = _group_at("scan")
    assert list(scan.commands).count("baseline") == 1
    assert set(_group_at("scan", "baseline").commands) == {"add"}


def test_the_lock_group_has_exactly_these_commands() -> None:
    assert set(_group_at("lock").commands) == LOCK_COMMANDS
    assert set(_group_at("lock", "ledger").commands) == LEDGER_COMMANDS
    assert set(_group_at("lock", "policy").commands) == POLICY_COMMANDS


@pytest.mark.parametrize(
    ("words", "sentence"),
    [
        ("lock", lock_help.GROUP_HELP),
        ("scan baseline", lock_help.BASELINE_GROUP_HELP),
    ],
)
def test_each_group_help_equals_its_readme_row(words: str, sentence: str) -> None:
    assert _readme_row(words) == squash(sentence)
    group = _group_at(*words.split())
    assert _first_paragraph(group.help) == squash(sentence)


def test_lock_and_baseline_help_pages_render_in_a_plain_terminal() -> None:
    code, page = _invoke(["lock", "--help"])
    assert code == 0
    assert "Usage" in page
    assert squash(lock_help.TERMINAL_RULE_NOTE) in squash(page)
    code, page = _invoke(["scan", "baseline", "--help"])
    assert code == 0
    assert "Usage" in page
    assert squash(lock_help.BASELINE_GROUP_HELP) in squash(page)


def test_baseline_commands_through_the_root_touch_nothing_in_a_clean_home(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    env = {**PLAIN_HELP_ENV, "HOME": str(home)}
    for arguments, expected in (
        (["scan", "baseline", "--help"], 0),
        (["scan", "baseline", "add", "--help"], 0),
        (["scan", "baseline", "add"], 2),
    ):
        code, _ = _invoke(arguments, env)
        assert code == expected, arguments
    assert list(home.iterdir()) == []
    assert [path.name for path in tmp_path.iterdir()] == ["home"]


def test_building_the_command_tree_adds_no_database_or_yaml_module(tmp_path: Path) -> None:
    script = (
        "import json, sys\n"
        "import yakiire.cli as cli\n"
        "import typer.main\n"
        "before = set(sys.modules)\n"
        "typer.main.get_command(cli.app)\n"
        "print(json.dumps(sorted(set(sys.modules) - before)))\n"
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
    added = set(json.loads(done.stdout))
    for module in NEW_COMMAND_MODULES:
        assert module in added, f"{module} was not loaded, so the check proves nothing"
    heavy = sorted(name for name in added if name.startswith(HEAVY_PREFIXES))
    assert heavy == []


LOCK_SECTION: Final = "Lock the skills you reviewed"
LOCK_ROW: Final = re.compile(r"^\| `((?:lock|scan baseline)[^`]*)` \| (.+) \|$", re.MULTILINE)
YAKIIRE_ROW: Final = re.compile(r"^\| `yakiire", re.MULTILINE)
DOCUMENTS: Final = ("README.md", "SECURITY.md", "CHANGELOG.md")
# What the build plan calls its parts (a wave, a queue, a tranche, a finding or decision id): a
# reader of the documents has no use for them. Words are matched in any case, ids as written.
BUILD_PLAN_LABEL: Final = re.compile(
    r"(?i:wave \d|docs? queue|tranche)"
    r"|\bDQ\d|\bS12G-\d|\bPROC-\d|\bOD-W2|\bJ\d\b|\bD-(?:6|7a|9|10)\b"
)


def _registered_leaves() -> dict[tuple[str, ...], str]:
    """Each leaf command of `lock` and `scan baseline`, with the summary its group page shows."""
    found: dict[tuple[str, ...], str] = {}
    pending = [
        (("lock",), _group_at("lock")),
        (("scan", "baseline"), _group_at("scan", "baseline")),
    ]
    while pending:
        words, group = pending.pop()
        for name, command in group.commands.items():
            if isinstance(command, typer.core.TyperGroup):
                pending.append(((*words, name), command))
            else:
                found[(*words, name)] = squash(command.short_help or "")
    return found


def test_the_lock_table_ties_to_the_registered_commands_both_ways() -> None:
    """The table lists every leaf command of the two groups once, with the summary of its help."""
    body = section(read_doc(README), LOCK_SECTION)
    assert YAKIIRE_ROW.search(body) is None, "a row of this table must not start with yakiire"
    shown: dict[tuple[str, ...], str] = {}
    for first_cell, text in LOCK_ROW.findall(body):
        words = tuple(word for word in first_cell.split() if not word.isupper())
        assert words not in shown, f"{first_cell}: two rows"
        shown[words] = squash(text)
    registered = _registered_leaves()
    assert len(registered) == 13
    assert sorted(shown) == sorted(registered)
    assert shown == registered


def test_no_new_text_names_a_build_plan_label() -> None:
    """No document names a part of the build plan (green on the base, so a mutant shows it)."""
    hits = [
        f"{name}: {found.group(0)!r}"
        for name in DOCUMENTS
        for found in BUILD_PLAN_LABEL.finditer(read_doc(name))
    ]
    assert hits == []
