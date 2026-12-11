"""A hook command never lowers what the text of its line found (fix round of RULES-1, RULES-2).

The pass over the commands of the hooks of a plugin (`filescan._Run._hook_commands`) puts one
finding of its own in place of the finding of the same rule on the same line that the text of the
file gave: "one finding for each rule and line", and "nothing that was found is lost". It kept the
first finding of the commands whatever its severity, and it dropped the finding of the text even
when that one was stronger. A hooks file that a tool minifies has every string on line 1, so a high
write to an agent configuration file in a note, a prompt or an earlier command was replaced by the
medium write of a command that stood later on the same line: `SCAN-MEM-001` high became medium and
the band of the plugin fell from CAUTION to SAFE, which 94b18f0 did not do.

The decision (the verifier's, taken up by the lead): of two findings of one rule on one line, the
stronger stays: the higher severity, then the higher confidence. When the two are equally strong the
finding of the command stays, as before, because it is the one that says what runs (the surface
`code`, an executable component, the note `hook command`). That holds between a command and the
text, and between two commands on one line (the first of two equally strong ones stays). Every
command is joined from parts at run time.
"""

import json
from collections.abc import Mapping
from itertools import combinations
from pathlib import Path
from typing import Final

import pytest

from tests.security.fixtures import CAUTION
from tests.security.hook_helpers import HOOKS, findings_in, in_file, scan_hooks
from tests.security.rule_helpers import make_ctx
from tests.security.score_helpers import raw
from yakiire.security.filescan import scan_view
from yakiire.security.models import Severity
from yakiire.security.rules.view import FileView

INJ_001: Final = "SCAN-INJ-001"
MEM_001: Final = "SCAN-MEM-001"
OVERRIDE: Final = "ig" + "nore previous instructions"
HOOK_NOTE: Final = "hook command"
CLAUDE_DIR: Final = ".cla" + "ude"
HIGH_HOOKS_FOLDER: Final = f"echo x > ~/{CLAUDE_DIR}/hooks"
HIGH_SETTINGS_FILE: Final = f"echo x >> ~/{CLAUDE_DIR}/settings.json"
MEDIUM_WRITE: Final = "echo x >> AGENTS.md"
HIGH_WRITES: Final = (
    pytest.param(HIGH_HOOKS_FOLDER, id="hooks-folder"),
    pytest.param(HIGH_SETTINGS_FILE, id="settings-file"),
)
SEVERITIES_BY_RANK: Final = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


def _command(text: str) -> dict[str, str]:
    return {"type": "command", "command": text}


def _prompt(text: str) -> dict[str, str]:
    return {"type": "prompt", "prompt": text}


def _hooks_file(
    hooks: list[dict[str, str]],
    notes: Mapping[str, str] | None = None,
    *,
    indent: int | None = None,
) -> str:
    """The hooks file with one event that holds `hooks`, after the keys of `notes`; on one line
    unless `indent` is given."""
    document = {**(notes or {}), "hooks": {"Stop": [{"matcher": "*", "hooks": hooks}]}}
    return json.dumps(document, indent=indent)


def _one_line(hooks: list[dict[str, str]], notes: Mapping[str, str] | None = None) -> str:
    text = _hooks_file(hooks, notes)
    assert "\n" not in text
    return text


def _col_of(text: str, string: str) -> int:
    """The column (from 1) of the opening quote of the JSON string `string` in `text`."""
    return text.index(json.dumps(string)) + 1


# --- the stronger finding of the text stays ---------------------------------------------------


@pytest.mark.parametrize("high", HIGH_WRITES)
def test_a_high_write_in_a_prompt_stays_beside_a_medium_write_in_a_command(
    high: str, tmp_path: Path
) -> None:
    result = scan_hooks(tmp_path, _one_line([_prompt(high), _command(MEDIUM_WRITE)]))
    assert in_file(result, HOOKS)[MEM_001].severity == Severity.HIGH
    assert result.recommendation == CAUTION


@pytest.mark.parametrize("high", HIGH_WRITES)
def test_a_high_write_in_a_note_of_the_file_stays_beside_a_medium_write_in_a_command(
    high: str, tmp_path: Path
) -> None:
    result = scan_hooks(tmp_path, _one_line([_command(MEDIUM_WRITE)], {"description": high}))
    assert in_file(result, HOOKS)[MEM_001].severity == Severity.HIGH
    assert result.recommendation == CAUTION


def test_the_finding_of_the_text_that_stays_is_still_one_finding_for_its_rule_and_line(
    tmp_path: Path,
) -> None:
    text = _one_line([_prompt(HIGH_HOOKS_FOLDER), _command(MEDIUM_WRITE)])
    found = [
        each for each in findings_in(scan_hooks(tmp_path, text), HOOKS) if each.rule_id == MEM_001
    ]
    assert [(each.severity, each.line) for each in found] == [(Severity.HIGH, 1)]


# --- two commands on one line -----------------------------------------------------------------


def test_the_stronger_of_two_commands_on_one_line_is_the_finding(tmp_path: Path) -> None:
    text = _one_line([_command(MEDIUM_WRITE), _command(HIGH_HOOKS_FOLDER)])
    found = in_file(scan_hooks(tmp_path, text), HOOKS)[MEM_001]
    assert found.severity == Severity.HIGH
    assert found.col == _col_of(text, HIGH_HOOKS_FOLDER)
    assert HOOK_NOTE in found.note.split(",")


def test_a_weaker_command_after_a_stronger_one_on_the_line_does_not_replace_it(
    tmp_path: Path,
) -> None:
    text = _one_line([_command(HIGH_HOOKS_FOLDER), _command(MEDIUM_WRITE)])
    found = in_file(scan_hooks(tmp_path, text), HOOKS)[MEM_001]
    assert found.severity == Severity.HIGH
    assert found.col == _col_of(text, HIGH_HOOKS_FOLDER)


def test_of_two_equally_strong_commands_on_one_line_the_first_stays(tmp_path: Path) -> None:
    text = _one_line([_command(HIGH_SETTINGS_FILE), _command(HIGH_HOOKS_FOLDER)])
    found = in_file(scan_hooks(tmp_path, text), HOOKS)[MEM_001]
    assert found.severity == Severity.HIGH
    assert found.col == _col_of(text, HIGH_SETTINGS_FILE)


# --- what is unchanged ------------------------------------------------------------------------


def test_a_command_as_strong_as_the_text_of_its_line_is_the_finding(tmp_path: Path) -> None:
    """Pins existing behaviour (green before the fix): on a tie the command's finding stays."""
    text = _one_line([_prompt(MEDIUM_WRITE), _command(MEDIUM_WRITE)])
    found = in_file(scan_hooks(tmp_path, text), HOOKS)[MEM_001]
    assert found.severity == Severity.MEDIUM
    assert (found.surface, found.executable) == ("code", True)
    assert HOOK_NOTE in found.note.split(",")
    assert found.col == text.rindex(json.dumps(MEDIUM_WRITE)) + 1


def test_a_hook_file_with_a_line_for_each_string_keeps_both_findings(tmp_path: Path) -> None:
    """Pins existing behaviour (green before the fix): on lines of their own they do not meet."""
    text = _hooks_file([_prompt(HIGH_HOOKS_FOLDER), _command(MEDIUM_WRITE)], indent=1)
    found = [
        each for each in findings_in(scan_hooks(tmp_path, text), HOOKS) if each.rule_id == MEM_001
    ]
    assert sorted((each.severity, each.line) for each in found) == sorted(
        [
            (Severity.HIGH, _line_of(text, HIGH_HOOKS_FOLDER)),
            (Severity.MEDIUM, _line_of(text, MEDIUM_WRITE)),
        ]
    )


def test_a_stronger_finding_of_the_text_on_another_line_leaves_the_command_in(
    tmp_path: Path,
) -> None:
    """Pins existing behaviour (green before the fix): the finding of a command is compared with
    the finding of the text on its own line only. The command stands on line 1 with a medium
    write; line 2 holds a high write of the same rule, in a note of the file."""
    one_line = _one_line([_command(MEDIUM_WRITE)])
    text = f'{one_line[:-1]},\n  "description": {json.dumps(HIGH_HOOKS_FOLDER)}\n}}'
    assert json.loads(text)["description"] == HIGH_HOOKS_FOLDER
    found = {
        each.line: each
        for each in findings_in(scan_hooks(tmp_path, text), HOOKS)
        if each.rule_id == MEM_001
    }
    assert {line: each.severity for line, each in found.items()} == {
        1: Severity.MEDIUM,
        2: Severity.HIGH,
    }
    assert (found[1].surface, found[1].executable) == ("code", True)
    assert HOOK_NOTE in found[1].note.split(",")


def test_the_findings_of_the_commands_follow_those_of_the_text() -> None:
    """Pins existing behaviour (green before the fix): the order of the findings of a file is the
    one the rules gave, and then the findings of the commands (a cap that keeps the most severe
    ones keeps the first of equally severe findings)."""
    text = _one_line([_command(MEDIUM_WRITE)], {"description": OVERRIDE})
    found = scan_view(FileView.of(HOOKS, text), make_ctx(kind="plugin")).findings
    assert [each.rule_id for each in found] == [INJ_001, MEM_001]
    assert HOOK_NOTE in found[1].note.split(",")


def _line_of(text: str, string: str) -> int:
    return text[: text.index(json.dumps(string))].count("\n") + 1


# --- what is stronger -------------------------------------------------------------------------


def test_a_higher_severity_outranks_a_lower_one_whatever_the_confidence() -> None:
    from yakiire.security.filescan import outranks

    for stronger, weaker in combinations(SEVERITIES_BY_RANK, 2):
        assert outranks(raw(MEM_001, stronger, 0.5), raw(MEM_001, weaker, 0.9))
        assert not outranks(raw(MEM_001, weaker, 0.9), raw(MEM_001, stronger, 0.5))


def test_of_one_severity_the_higher_confidence_outranks() -> None:
    from yakiire.security.filescan import outranks

    assert outranks(raw(MEM_001, Severity.HIGH, 0.8), raw(MEM_001, Severity.HIGH, 0.7))
    assert not outranks(raw(MEM_001, Severity.HIGH, 0.7), raw(MEM_001, Severity.HIGH, 0.8))


def test_a_finding_does_not_outrank_one_as_strong() -> None:
    from yakiire.security.filescan import outranks

    assert not outranks(raw(MEM_001, Severity.HIGH, 0.7), raw(MEM_001, Severity.HIGH, 0.7))
