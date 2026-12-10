"""The read error for an operating system failure says what the system said (S01 7).

A person who runs the lint on a folder it cannot list reads `cannot read <path>: <reason>`. The
reason is the text of the system's own message ("Permission denied"), and the name of the error
class only when the system gave none. Both the folder walk and the readers of a skill use it.
"""

import errno
import os
from pathlib import Path
from typing import NoReturn

import pytest

import yakiire.core.skillfmt.tree as tree_module
from tests.support.adversarial import fake_os
from tests.support.trees import write_tree
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.tree import build_tree, io_failure

MESSAGE = "Permission denied"


def _denied() -> OSError:
    return OSError(errno.EACCES, MESSAGE)


def test_the_reason_is_the_message_of_the_system() -> None:
    error = io_failure("some/folder", _denied())
    assert (error.path, error.reason) == ("some/folder", MESSAGE)
    assert str(error) == f"cannot read some/folder: {MESSAGE}"


@pytest.mark.parametrize("cause", [OSError(), BlockingIOError(), FileNotFoundError()])
def test_without_a_message_the_reason_is_the_name_of_the_error_class(cause: OSError) -> None:
    assert io_failure("p", cause).reason == type(cause).__name__


def test_a_folder_that_cannot_be_listed_is_reported_with_the_message_of_the_system(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = write_tree(tmp_path / "skill", {"SKILL.md": b"x"})

    def scandir(path: str) -> NoReturn:
        raise _denied()

    monkeypatch.setattr(tree_module, "os", fake_os(scandir=scandir))
    with pytest.raises(SkillIOError) as caught:
        build_tree(skill)
    assert caught.value.reason == MESSAGE
    assert caught.value.path == os.path.realpath(skill)
