"""What reading the commands of a plugin hook costs, and the limits that hold for them.

SECURITY.md says that a hook command costs what the same text costs as a script and is held to the
limits of the scan: a hooks file over the size limit is not read at all (`file_too_large`,
`test_hook_commands_scan.py`), and the commands are read under the deadline of the scan, so that
when it runs out the scan stops where it is and says `time_budget`. No test sleeps: a clock that
reads "far past the budget" from its (k+1)th read on makes the scan run out at the check that
reads it (`test_scan_plugin_deadline.py`). The wall-clock bounds of the reader itself are in
`test_hook_commands_cost.py`, a slow module.

The commands below are `echo` and a number: no rule finds anything in them, so what each one adds
to the reads of the clock is the cost of reading it.
"""

import json
from dataclasses import replace
from pathlib import Path
from typing import Final

from tests.security.hook_helpers import HOOKS, plugin_files
from tests.security.scan_helpers import CountingClock, ExpiringClock
from tests.support.trees import write_tree
from yakiire.security.filescan import HOOK_RULE_IDS
from yakiire.security.models import PluginScanResult
from yakiire.security.scanner import DEFAULT_OPTIONS, scan_plugin

MANY: Final = 40
RULE_AST_004: Final = "SCAN-AST-004"
TIME_BUDGET: Final = "time_budget"


def _hooks_of(count: int) -> str:
    hooks = [{"type": "command", "command": f"echo {number}"} for number in range(count)]
    return json.dumps({"hooks": {"Stop": [{"matcher": "*", "hooks": hooks}]}})


def _plugin(tmp_path: Path, count: int) -> Path:
    return write_tree(tmp_path / f"plugin-{count}", plugin_files(_hooks_of(count)))


def _scan(root: Path, clock: CountingClock | ExpiringClock) -> PluginScanResult:
    return scan_plugin(root, replace(DEFAULT_OPTIONS, clock=clock))


def _timed_out_files(result: PluginScanResult) -> list[str]:
    return [
        each.file
        for each in result.plugin.findings
        if each.rule_id == RULE_AST_004 and each.note == TIME_BUDGET
    ]


def test_each_rule_that_reads_a_command_checks_the_deadline_before_it_reads_it(
    tmp_path: Path,
) -> None:
    few, many = CountingClock(), CountingClock()
    _scan(_plugin(tmp_path, 1), few)
    _scan(_plugin(tmp_path, MANY), many)
    assert many.reads - few.reads >= (MANY - 1) * len(HOOK_RULE_IDS)


def test_a_scan_that_runs_out_of_time_among_the_commands_stops_there_and_says_time_budget(
    tmp_path: Path,
) -> None:
    few = CountingClock()
    _scan(_plugin(tmp_path, 1), few)
    result = _scan(_plugin(tmp_path, MANY), ExpiringClock(few.reads))
    assert not result.is_complete
    assert _timed_out_files(result) == [HOOKS]


def test_a_scan_with_time_to_spare_reads_every_command_and_says_nothing_of_time(
    tmp_path: Path,
) -> None:
    result = _scan(_plugin(tmp_path, MANY), CountingClock())
    assert result.is_complete
    assert _timed_out_files(result) == []
