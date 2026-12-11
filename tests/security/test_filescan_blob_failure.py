"""A failure of the reader of base64 blobs names its rule (sweep of the fix round of RULES-1).

The pass over the blobs of a file (SCAN-INJ-006) runs for every file and, since the commands of a
hook are read the same way, for each of them too. A failure of its reader is never swallowed: it is
a `ScanInternalError` that names the rule of the pass and the file, with the cause chained to it,
as for the reader of the commands of a hook (`test_hook_commands_view.py`). The failure is injected
into the reader of blobs alone; nothing else of the run is replaced.
"""

from typing import Final

import pytest

from tests.security.rule_helpers import make_ctx
from yakiire.security import filescan
from yakiire.security.errors import ScanInternalError
from yakiire.security.filescan import scan_view
from yakiire.security.rules.instruction import Blob
from yakiire.security.rules.view import FileView, ScanContext

BLOB_RULE: Final = "SCAN-INJ-006"
NOTES: Final = "notes/plain.md"


def test_a_failure_of_the_blob_reader_is_an_internal_error_that_names_its_rule_and_the_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing(view: FileView, ctx: ScanContext) -> tuple[Blob, ...]:
        raise RuntimeError("the reader failed")

    monkeypatch.setattr(filescan, "blobs", failing)
    with pytest.raises(ScanInternalError) as caught:
        scan_view(FileView.of(NOTES, "plain text\n"), make_ctx())
    assert (caught.value.rule_id, caught.value.file) == (BLOB_RULE, NOTES)
    assert isinstance(caught.value.__cause__, RuntimeError)
