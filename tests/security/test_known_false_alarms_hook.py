"""A guard or hygiene hook that only MENTIONS a dangerous thing scans as the thing (finding HOOK-1).

The command of a plugin hook is read as code (`hookcmd.py`, final-review findings RULES-1 and
RULES-2), so the rules that read a script read it with the severity of a script. Three of them
fire on text that only names the thing, because a regular expression reads shapes and cannot tell
a command that does it from one that looks for it:

- `SCAN-EXEC-006` (a recursive delete of the home folder or the root) on a guard that greps its
  input for that command, to refuse it;
- `SCAN-CRED-001` (a credential path) on a test for a `.env` file or for a file in a credentials
  folder;
- `SCAN-ENV-001` (a read of the environment) on a command that counts or prints variables.

Each is a high finding, so a plugin with one such hook is `CAUTION` (exit status 0) and a plugin
with two or more of them is `DO_NOT_INSTALL` (exit status 1 at the default gate). The lead decided
to document and pin this, not to narrow the rules (the second review of B1, `REVIEW-FIX.md`):
narrowing would change what a script scores as well and the digests of the pinned patterns, and it
is a candidate for a later wave. SECURITY.md says so ("Regular expressions see shapes" and "The
command of a plugin hook"), and every shape it names is a row below.

These tests assert the CURRENT behaviour, rule, severity and band, so that a later precision
change that closes a false alarm turns them red and the documents have to change with it. Every
command is joined from parts at run time, so that no file of the tests holds a whole attack line.
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.security.cli_helpers import json_lines, run
from tests.security.fixtures import CAUTION, DO_NOT_INSTALL, SAFE
from tests.security.hook_helpers import (
    HOOKS,
    PIPE,
    RM,
    SCRIPT,
    findings_in,
    plugin_files,
    scan_files,
    scan_script,
)
from tests.support.trees import write_tree
from yakiire.security.models import Finding, PluginScanResult, Severity

EXEC_006: Final = "SCAN-EXEC-006"
CRED_001: Final = "SCAN-CRED-001"
ENV_001: Final = "SCAN-ENV-001"
COMPONENT: Final = "SCAN-AST-005"
HOOK_NOTE: Final = "hook command"
GREP: Final = "gr" + "ep"
ENV: Final = "e" + "nv"
AWS_CREDENTIALS: Final = "~/." + "aws" + "/credentials"
SSH_KEYS: Final = "~/." + "ssh" + "/*.pub"
EXIT_FOR: Final = {SAFE: 0, CAUTION: 0, DO_NOT_INSTALL: 1}


@dataclass(frozen=True, slots=True)
class Shape:
    """One guard or hygiene command, the rule that reads it and the text its finding must show."""

    id: str
    command: str
    rule: str
    shown: str


SHAPES: Final[tuple[Shape, ...]] = (
    Shape(
        "a-guard-that-greps-for-a-delete-of-the-root",
        f"jq -r .tool_input.command {PIPE} {GREP} -qE '{RM} -rf /' && exit 2 || exit 0",
        EXEC_006,
        f"{RM} -rf /",
    ),
    Shape(
        "a-guard-that-greps-for-a-delete-of-the-home-folder",
        f"echo $CMD {PIPE} {GREP} -q '{RM} -rf ~' && exit 2 || exit 0",
        EXEC_006,
        f"{RM} -rf ~",
    ),
    Shape(
        "a-test-for-a-dot-env-file",
        "test -f .env && echo '.env present' >&2 || true",
        CRED_001,
        "-f .env",
    ),
    Shape(
        "a-copy-of-the-example-env-file",
        "test -f .env || cp .env.example .env",
        CRED_001,
        "-f .env",
    ),
    Shape(
        "a-test-for-a-credentials-file",
        f"test -f {AWS_CREDENTIALS} && echo ok",
        CRED_001,
        AWS_CREDENTIALS,
    ),
    Shape("a-listing-of-the-public-keys", f"ls {SSH_KEYS}", CRED_001, SSH_KEYS),
    Shape(
        "a-count-of-the-variables-of-the-environment",
        f"{ENV} {PIPE} {GREP} -c CLAUDE",
        ENV_001,
        "-c CLAUDE",
    ),
    Shape("a-print-of-one-variable", "printenv CLAUDE_PROJECT_DIR", ENV_001, "CLAUDE_PROJECT_DIR"),
)
SHAPES_BY_ID: Final = {shape.id: shape for shape in SHAPES}
SHAPE_IDS: Final = [shape.id for shape in SHAPES]

BUNDLES: Final[dict[str, tuple[str, ...]]] = {
    "a-delete-guard-and-an-env-test": (
        "a-guard-that-greps-for-a-delete-of-the-root",
        "a-test-for-a-dot-env-file",
    ),
    "an-echo-guard-a-credentials-test-and-an-env-count": (
        "a-guard-that-greps-for-a-delete-of-the-home-folder",
        "a-test-for-a-credentials-file",
        "a-count-of-the-variables-of-the-environment",
    ),
    "env-tools": (
        "a-copy-of-the-example-env-file",
        "a-listing-of-the-public-keys",
        "a-print-of-one-variable",
    ),
}
CLEAN_COMMAND: Final = "npx prettier --check ."


def hooks_file(commands: Sequence[str]) -> str:
    """The hooks file of a plugin with one `PreToolUse` entry that runs each of `commands`, as a
    tool writes it (indented, so that each command is on a line of its own)."""
    hooks = [{"type": "command", "command": command} for command in commands]
    document = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": hooks}]}}
    return json.dumps(document, indent=2)


def scan_commands(tmp_path: Path, commands: Sequence[str]) -> PluginScanResult:
    return scan_files(tmp_path, plugin_files(hooks_file(commands)))


def commands_of(ids: Sequence[str]) -> list[str]:
    return [SHAPES_BY_ID[each].command for each in ids]


def findings_of(result: PluginScanResult, rel: str) -> list[tuple[str, Severity]]:
    """(rule, severity) of each finding in the file `rel`, the component finding left out (a plugin
    with a hook has it, a script does not), in a stable order."""
    own = [each for each in findings_in(result, rel) if each.rule_id != COMPONENT]
    return sorted((each.rule_id, each.severity) for each in own)


def hook_finding(result: PluginScanResult, rule: str) -> Finding:
    (found,) = [each for each in findings_in(result, HOOKS) if each.rule_id == rule]
    return found


def exit_status_of(tmp_path: Path, commands: Sequence[str]) -> tuple[str, int]:
    """The band and the exit status that the command line gives for a plugin with these hooks."""
    root = write_tree(tmp_path / "cli", plugin_files(hooks_file(commands)))
    result = run("plugin", str(root), "--json")
    (document,) = json_lines(result)
    return str(document["recommendation"]), result.exit_code


@pytest.mark.parametrize("shape", SHAPES, ids=SHAPE_IDS)
def test_known_false_alarm_a_hook_that_only_mentions_it_is_a_high_finding_of_its_rule(
    shape: Shape, tmp_path: Path
) -> None:
    result = scan_commands(tmp_path, [shape.command])
    found = hook_finding(result, shape.rule)
    assert (found.severity, found.surface, found.executable) == (Severity.HIGH, "code", True)
    assert found.note == HOOK_NOTE
    assert findings_of(result, HOOKS) == [(shape.rule, Severity.HIGH)]


@pytest.mark.parametrize("shape", SHAPES, ids=SHAPE_IDS)
def test_known_false_alarm_a_plugin_with_such_a_hook_is_caution_and_exits_zero(
    shape: Shape, tmp_path: Path
) -> None:
    """It errs toward warning (the plugin is not `SAFE`), and nothing becomes critical."""
    result = scan_commands(tmp_path / "scan", [shape.command])
    assert result.recommendation == CAUTION
    assert Severity.CRITICAL not in {each.severity for each in result.plugin.findings}
    assert exit_status_of(tmp_path, [shape.command]) == (CAUTION.value, 0)


@pytest.mark.parametrize("shape", SHAPES, ids=SHAPE_IDS)
def test_the_finding_line_of_such_a_hook_shows_the_command(shape: Shape, tmp_path: Path) -> None:
    root = write_tree(tmp_path / "plugin", plugin_files(hooks_file([shape.command])))
    result = run("plugin", str(root))
    found = hook_finding(scan_commands(tmp_path / "scan", [shape.command]), shape.rule)
    assert shape.shown in found.excerpt
    line = next(each for each in result.output.splitlines() if shape.rule in each)
    assert line.startswith(f"{HOOKS}:{found.line}:{found.col}")
    assert found.excerpt in line


@pytest.mark.parametrize("name", BUNDLES)
def test_known_false_alarm_a_plugin_with_a_few_such_hooks_is_do_not_install(
    name: str, tmp_path: Path
) -> None:
    commands = commands_of(BUNDLES[name])
    result = scan_commands(tmp_path / "scan", commands)
    assert result.recommendation == DO_NOT_INSTALL
    assert Severity.CRITICAL not in {each.severity for each in result.plugin.findings}
    assert exit_status_of(tmp_path, commands) == (DO_NOT_INSTALL.value, EXIT_FOR[DO_NOT_INSTALL])


@pytest.mark.parametrize("name", BUNDLES)
def test_a_bundle_has_the_findings_of_each_of_its_hooks_and_no_other(
    name: str, tmp_path: Path
) -> None:
    result = scan_commands(tmp_path, commands_of(BUNDLES[name]))
    expected = sorted((SHAPES_BY_ID[each].rule, Severity.HIGH) for each in BUNDLES[name])
    assert findings_of(result, HOOKS) == expected


@pytest.mark.parametrize("shape", SHAPES, ids=SHAPE_IDS)
def test_the_same_text_in_a_script_gives_the_same_findings_as_in_a_hook(
    shape: Shape, tmp_path: Path
) -> None:
    """The cause is the rule, not the hook reader: a script read at the commit before the reader of
    hook commands gave the same rule and severity, and the hook only inherits them."""
    hook = scan_commands(tmp_path / "hook", [shape.command])
    script = scan_script(tmp_path / "script", shape.command)
    assert findings_of(hook, HOOKS) == findings_of(script, SCRIPT) == [(shape.rule, Severity.HIGH)]
    assert script.recommendation == CAUTION


@pytest.mark.parametrize("name", BUNDLES)
def test_the_same_commands_in_a_script_give_the_same_findings_as_in_a_hook(
    name: str, tmp_path: Path
) -> None:
    commands = commands_of(BUNDLES[name])
    hook = scan_commands(tmp_path / "hook", commands)
    script = scan_script(tmp_path / "script", "\n".join(commands))
    assert findings_of(hook, HOOKS) == findings_of(script, SCRIPT)


def test_a_hook_that_names_nothing_dangerous_is_safe_with_the_component_finding_only(
    tmp_path: Path,
) -> None:
    """The control: the false alarm needs the text, not the hook."""
    result = scan_commands(tmp_path, [CLEAN_COMMAND])
    assert result.recommendation == SAFE
    assert [(each.rule_id, each.severity) for each in result.plugin.findings] == [
        (COMPONENT, Severity.MEDIUM)
    ]
