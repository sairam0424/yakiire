"""A path whose parent is a file is a missing folder, not a read failure (S01 5.2).

The system answers "not a directory" for it, where it answers "no such file" for a path below a
missing folder. Both mean there is no such folder to lint: the person gets the usage error with the
words "no such folder", and not the error for a file the system refused to read. The other tests
pass the file itself, which takes the "not a folder" road.
"""

from pathlib import Path

import pytest

from tests.support.trees import write_tree
from yakiire.core.skillfmt.discovery import discover_skills
from yakiire.core.skillfmt.errors import UsageError


def test_a_path_below_a_file_is_a_usage_error_with_the_words_no_such_folder(
    tmp_path: Path,
) -> None:
    write_tree(tmp_path, {"file.txt": b"x"})
    with pytest.raises(UsageError, match="no such folder: .*file.txt.sub"):
        discover_skills(tmp_path / "file.txt" / "sub")


def test_a_path_below_a_missing_folder_says_the_same(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="no such folder: .*missing.sub"):
        discover_skills(tmp_path / "missing" / "sub")
