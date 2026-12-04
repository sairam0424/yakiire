"""What a mutation sweep of the per-file runner left alive, pinned.

Each test names the change that no other test noticed: the syntax tree is read when only one of the
two Python rules is wanted and gives the findings of that rule alone; the decode calls are kept
only when the rule that uses them is wanted; the scan of a file has no `__dict__`.
"""

from typing import Final

from tests.security.code_helpers import code_view
from tests.security.rule_helpers import make_ctx
from yakiire.security.filescan import FileScan, scan_view
from yakiire.security.models import Severity

LITERAL: Final = "A" * 200
SOURCE: Final = f"import base64\neval(x)\npayload = '{LITERAL}'\nbase64.b64decode(y)\n"
EXEC_002: Final = "SCAN-EXEC-002"
EXEC_003: Final = "SCAN-EXEC-003"


def only(rules: set[str]) -> FileScan:
    return scan_view(code_view(SOURCE, "scripts/a.py"), make_ctx(), rules=frozenset(rules))


def test_the_scan_of_a_file_is_slotted() -> None:
    assert not hasattr(FileScan((), (), (), ()), "__dict__")


def test_with_both_python_rules_the_tree_gives_the_calls_and_the_literals() -> None:
    found = only({EXEC_002, EXEC_003})
    assert [(each.rule_id, each.line) for each in found.findings] == [
        (EXEC_002, 2),
        (EXEC_003, 3),
    ]


def test_with_only_the_rule_of_calls_the_tree_is_read_and_gives_the_calls_alone() -> None:
    found = only({EXEC_002})
    assert [(each.rule_id, each.line, each.confidence) for each in found.findings] == [
        (EXEC_002, 2, 0.8)
    ]
    assert found.decode_calls == ()


def test_with_only_the_rule_of_literals_the_tree_is_read_and_gives_the_literals_alone() -> None:
    found = only({EXEC_003})
    assert [(each.rule_id, each.line, each.severity) for each in found.findings] == [
        (EXEC_003, 3, Severity.MEDIUM)
    ]


def test_the_decode_calls_are_kept_only_when_their_rule_is_wanted() -> None:
    assert [each.line for each in only({EXEC_003}).decode_calls] == [4]
    assert only({EXEC_002}).decode_calls == ()
    assert only(set()).decode_calls == ()
