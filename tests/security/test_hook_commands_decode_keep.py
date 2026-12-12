"""A plugin scan keeps the decode calls that the text of a hooks file gives (fix round of RULES-1).

The pass over the commands of the hooks adds the decode calls of each command to the ones the file
already has. A hooks file is a `config` file, which has none of its own, unless it is an executable
component (an execute bit makes it `code`): then the rules read its text as a script, as they did
before the pass existed, and what they found there is never lost. The same file read as a skill
(no hook command read) is the baseline: a plugin scan finds all of it and the commands besides.
"""

from tests.security.hook_helpers import ATOB, EVAL, HOOKS, hooks_text
from tests.security.rule_helpers import make_ctx
from yakiire.security.filescan import scan_view
from yakiire.security.rules.view import FileView

HOOK_NOTE = "hook command"


def test_a_plugin_scan_keeps_every_decode_call_that_a_skill_scan_of_the_file_finds() -> None:
    command = f"node -e '{EVAL}({ATOB}(process.argv[1]))' X"
    view = FileView.of(HOOKS, hooks_text(command, indent=2), surface="code", executable=True)
    as_skill = scan_view(view, make_ctx(kind="skill")).decode_calls
    as_plugin = scan_view(view, make_ctx(kind="plugin")).decode_calls
    assert as_skill
    assert all(each in as_plugin for each in as_skill)
    assert [each.note for each in as_plugin if each not in as_skill] == [HOOK_NOTE]
