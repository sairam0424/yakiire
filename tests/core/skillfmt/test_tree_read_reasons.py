"""The error of a failed read of an optional file says why it failed (S01 7).

`read_text` answers None for a file that is not for reading, and raises SkillIOError when the
system refuses the read or the file changes under it. The error carries the reason in words: the
system's own text for a refusal, and a fixed sentence for a file that changed.
"""

import os
from pathlib import Path

import pytest

from tests.core.skillfmt.parser_helpers import IS_ROOT, ROOT_REASON
from tests.support.adversarial import fake_os
from tests.support.trees import write_tree
from yakiire.core import safeio
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.tree import read_text

GROWN = b"x" * 5000


@pytest.mark.skipif(IS_ROOT, reason=ROOT_REASON)
def test_a_file_the_system_refuses_is_a_read_error_that_gives_the_system_reason(
    tmp_path: Path,
) -> None:
    skill = write_tree(tmp_path / "skill", {"locked.txt": b"x"})
    (skill / "locked.txt").chmod(0o000)
    try:
        with pytest.raises(SkillIOError, match="Permission denied"):
            read_text(skill, "locked.txt")
    finally:
        (skill / "locked.txt").chmod(0o644)


def test_a_file_that_changes_while_it_is_read_is_a_read_error_that_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = write_tree(tmp_path / "skill", {"moving.txt": b"four"})
    real_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        (skill / "moving.txt").write_bytes(GROWN)
        return info

    monkeypatch.setattr(safeio, "os", fake_os(fstat=fstat))
    with pytest.raises(SkillIOError, match="changed while it was being read"):
        read_text(skill, "moving.txt")
