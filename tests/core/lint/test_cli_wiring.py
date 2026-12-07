"""How `lint` is wired into the command line: the group, the choices, the help and the imports.

The group is the one the base declared (`lint_app`, registered by `cli.py`, which this step does
not edit); its four commands exist; the choices of `--tier`, `--target` and `--fail-on` are the
ones of the ruleset constants; and `import yakiire.cli` still loads none of the heavy modules, nor
the modules this step added, until a command runs.
"""

import re
import subprocess
import sys

import pytest

from tests.core.lint.cli_helpers import lint, plain
from tests.support.paths import SRC
from yakiire.core.lint.cli_lint import FailOnChoice, TargetChoice, TierChoice, lint_app
from yakiire.core.lint.gate import FAIL_ON_VALUES
from yakiire.core.skillfmt.constants import TARGETS, TIERS

LAZY_MODULES = (
    "yakiire.core.lint.commands",
    "yakiire.core.lint.render",
    "yakiire.core.lint.report",
    "yakiire.core.lint.config",
    "yakiire.core.lint.engine",
    "yakiire.core.lint.store",
    "yakiire.core.lint.claude_validate",
    "ruamel",
)


def test_the_four_commands_are_registered_in_the_group() -> None:
    names = sorted(str(command.name) for command in lint_app.registered_commands)
    assert names == ["check", "explain", "rules", "stages"]


def test_the_choices_are_the_values_of_the_ruleset() -> None:
    assert [choice.value for choice in TierChoice] == list(TIERS)
    assert [choice.value for choice in TargetChoice] == list(TARGETS)
    assert [choice.value for choice in FailOnChoice] == list(FAIL_ON_VALUES)


def test_the_group_help_lists_the_four_commands() -> None:
    shown = plain(lint("--help").stdout)
    for name in ("check", "rules", "explain", "stages"):
        assert re.search(rf"\b{name}\b", shown), name


@pytest.mark.parametrize(
    "flag",
    [
        "--tier",
        "--target",
        "--select",
        "--ignore",
        "--format",
        "--json",
        "--output",
        "--fail-on",
        "--claude-validate",
        "--no-claude-validate",
        "--record",
        "--no-record",
        "--home",
        "--config",
        "--max-findings",
    ],
)
def test_the_check_help_names_every_flag_of_the_spec(flag: str) -> None:
    assert flag in plain(lint("check", "--help").stdout)


def test_the_check_help_shows_the_choices_and_the_defaults() -> None:
    shown = plain(lint("check", "--help").stdout)
    for word in ("domain", "core", "always-on", "claude-code", "opencode", "blocking", "warn"):
        assert word in shown, word
    assert "200" in shown


def test_the_help_of_the_other_commands_names_their_flags() -> None:
    assert "--tag" in plain(lint("rules", "--help").stdout)
    assert "--json" in plain(lint("stages", "--help").stdout)
    assert "RULE_ID" in plain(lint("explain", "--help").stdout)


def test_the_check_help_says_what_it_reads_and_what_it_runs() -> None:
    shown = plain(lint("check", "--help").stdout)
    assert "never run" in shown and "only" in shown


def test_importing_the_command_line_loads_none_of_the_lazy_modules() -> None:
    probe = (
        "import sys\n"
        "import yakiire.cli\n"
        f"loaded = [m for m in {LAZY_MODULES!r} if m in sys.modules]\n"
        "print(','.join(loaded))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_the_help_of_a_command_loads_none_of_the_lazy_modules() -> None:
    probe = (
        "import sys\n"
        "from typer.testing import CliRunner\n"
        "from yakiire.cli import app\n"
        "CliRunner().invoke(app, ['lint', 'check', '--help'])\n"
        f"loaded = [m for m in {LAZY_MODULES!r} if m in sys.modules]\n"
        "print(','.join(loaded))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_a_bare_lint_shows_the_help_with_the_four_commands_and_exits_two() -> None:
    result = lint()
    shown = plain(result.stdout + result.stderr)
    assert result.exit_code == 2
    for name in ("check", "rules", "explain", "stages"):
        assert re.search(rf"\b{name}\b", shown), name
    assert "Missing command" not in shown
