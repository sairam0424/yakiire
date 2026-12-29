"""`scan baseline add` writes no token into the baseline file, which is meant to be committed.

The reason and the person's name are typed by hand and go into every entry of the file. They are
redacted before the file text is made, so the file, its recorded hash and the approval challenge are
all about the redacted text. The token is assembled at run time.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.lock_write_support import detail_of
from tests.supplychain.test_baseline_cli_add import Harness

MARKER: Final = "<redacted>"
MAX_TEXT: Final = 200


def _token(tail: str = "a1B2") -> str:
    return "gh" + "p_" + tail * 9


def _files_holding(folder: Path, token: str) -> list[str]:
    return sorted(
        path.name
        for path in folder.rglob("*")
        if path.is_file() and token.encode() in path.read_bytes()
    )


def _approved_entry(harness: Harness) -> dict[str, str]:
    """The one entry of the written file, which the one ledger row names by its hash."""
    import hashlib

    from yakiire.security.baseline import load_baseline

    (row,) = harness.rows()
    written = harness.baseline_file.read_bytes()
    assert detail_of(row)["baseline_sha256"] == hashlib.sha256(written).hexdigest()
    (entry,) = load_baseline(harness.baseline_file).entries
    return {"reason": entry.reason, "approved_by": entry.approved_by}


@pytest.mark.parametrize("source", ["--as", "YAKIIRE_ACTOR"])
def test_a_token_in_the_reason_or_the_name_reaches_no_file_and_no_screen(
    tmp_path: Path, source: str
) -> None:
    in_reason, as_name = _token(), _token("Zz9Y")
    named = ("--as", as_name) if source == "--as" else ()
    harness = Harness(tmp_path, environ={} if named else {source: as_name})

    result = harness.add(*named, reason=f"accepted {in_reason}")

    assert result.exit_code == 0, result.stderr
    assert _approved_entry(harness) == {"reason": f"accepted {MARKER}", "approved_by": MARKER}
    screen = result.output + "".join(harness.terminal.writes)
    for token in (in_reason, as_name):
        assert _files_holding(tmp_path, token) == []
        assert token not in screen


def test_a_text_that_grows_when_redacted_is_cut_and_the_file_still_loads(tmp_path: Path) -> None:
    grows = ("pwd=abcd " * 22).strip()
    assert len(grows) <= MAX_TEXT
    harness = Harness(tmp_path)

    result = harness.add("--as", grows, reason=grows)

    assert result.exit_code == 0, result.stderr
    entry = _approved_entry(harness)
    assert all(len(text) <= MAX_TEXT and "abcd" not in text for text in entry.values())
