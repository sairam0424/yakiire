"""A failure of the decode-call reader inside a hook command names its rule (fix round of RULES-1).

The pass over the commands of the hooks of a plugin reads each command with the decode calls of
SCAN-EXEC-003 (the derived step keeps them). A failure of that reader is never swallowed: it is a
`ScanInternalError` that names SCAN-EXEC-003 and the file, with the cause chained to it, as for the
reader of the commands themselves (`test_hook_commands_view.py`) and the reader of the blobs
(`test_filescan_blob_failure.py`). The failure is injected into the decode-call reader for the
command of a hook alone: the file as a whole is read by the real one.
"""

from typing import Final

import pytest

from tests.security.hook_helpers import DOWNLOAD, HOOKS, hooks_text
from tests.security.rule_helpers import make_ctx
from yakiire.security import filescan
from yakiire.security.errors import ScanInternalError
from yakiire.security.filescan import scan_view
from yakiire.security.hookcmd import HOOK_COMMAND_NOTE
from yakiire.security.models import RawFinding
from yakiire.security.rules.code import decode_calls
from yakiire.security.rules.view import FileView, ScanContext

DECODE_RULE: Final = "SCAN-EXEC-003"


def test_a_failure_of_the_decode_call_reader_in_a_hook_names_its_rule_and_the_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
        if view.note == HOOK_COMMAND_NOTE:
            raise RuntimeError("the reader failed")
        return decode_calls(view, ctx)

    monkeypatch.setattr(filescan, "decode_calls", failing)
    view = FileView.of(HOOKS, hooks_text(DOWNLOAD))
    with pytest.raises(ScanInternalError) as caught:
        scan_view(view, make_ctx(kind="plugin"))
    assert (caught.value.rule_id, caught.value.file) == (DECODE_RULE, HOOKS)
    assert isinstance(caught.value.__cause__, RuntimeError)
