"""Two things discovery says that a person reads, and one question it does not ask (S01 5.2).

A path that is a file is refused with `not a folder: <path>`, and the path is printed with its
control characters escaped, like every name that comes from the scanned tree. A link whose target,
as it is written, leaves the repository is an escape whether or not anything is there: the system
is not asked about the target, so a missing target is not called dangling.
"""

import sys
from pathlib import Path

import pytest

from tests.core.skillfmt.link_graph_helpers import make_repo
from tests.core.skillfmt.walk_helpers import link
from yakiire.core.skillfmt.discovery import discover_skills
from yakiire.core.skillfmt.errors import UsageError

HOSTILE_NAME = "bad\x1b[2Jname"
ESCAPED_NAME = "bad\\x1b[2Jname"


@pytest.mark.skipif(
    sys.platform == "win32", reason="a Windows file name cannot hold a control character"
)
def test_a_file_given_as_the_path_is_refused_with_its_name_escaped(tmp_path: Path) -> None:
    (tmp_path / HOSTILE_NAME).write_bytes(b"x")
    with pytest.raises(UsageError) as caught:
        discover_skills(tmp_path / HOSTILE_NAME)
    message = str(caught.value)
    assert "\x1b" not in message
    assert message.startswith("not a folder: ")
    assert message.endswith(ESCAPED_NAME)


def test_a_link_to_a_missing_place_outside_the_repository_is_an_escape_not_a_dangling_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path)
    link(repo / "skills" / "x", "../../nowhere-at-all")
    monkeypatch.chdir(repo)
    found = discover_skills(repo)
    assert found.skills == ()
    assert found.partial is True
    assert found.notes == (
        "SK-LAY-003 escapes_root: skills/x leads outside the repository and was not entered",
    )
