"""Finding C1 of the S12 supply-chain read: where the `claude` of `--claude-validate` comes from.

An empty or a relative entry of PATH means "below the working folder", and the working folder may
be the checkout that is being linted, so a file called `claude` in it would be started with the
user's own HOME and PATH. The adapter looks a bare name up on the absolute folders of PATH only.
The program is started as before: the child still gets the whole PATH the user has.
"""

import os
import shutil
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.claude_fakes import VERSION_OUTPUT, calls, canned, install_fake
from tests.core.lint.helpers import write_files
from yakiire.core.lint import claude_validate
from yakiire.core.lint.claude_validate import claude_version, run_validate

NOT_FOUND: Final = 'claude was not found or cannot be run: "claude"'
VERSION_NUMBER: Final = VERSION_OUTPUT.split()[0]
# the PATH, and the folder (from the working folder) that one of its entries names; {empty} is an
# absolute folder that holds nothing
HOSTILE_PATHS: Final = (
    (":", "."),
    (":{empty}", "."),
    ("{empty}:", "."),
    (".", "."),
    (".:{empty}", "."),
    ("bin", "bin"),
    ("./bin", "bin"),
    ("~/bin", "~/bin"),
    ("../x", "../x"),
)


def _plugin(tmp_path: Path) -> Path:
    return write_files(tmp_path / "plugin", {".claude-plugin/plugin.json": '{"name": "demo"}'})


def _fake(folder: Path, root: Path) -> Path:
    return install_fake(folder, answer=canned("ok", root))


def _enter_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    monkeypatch.chdir(checkout)
    return checkout


@pytest.mark.parametrize(("path_text", "folder"), HOSTILE_PATHS)
def test_a_claude_below_the_working_folder_is_never_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path_text: str, folder: str
) -> None:
    root = _plugin(tmp_path)
    planted = _fake(_enter_checkout(tmp_path, monkeypatch) / folder, root)
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", path_text.format(empty=empty))
    outcome = run_validate(root)
    version = claude_version()
    assert calls(planted) == ()
    assert (outcome.status, outcome.reason, version) == ("skipped", NOT_FOUND, None)


def test_the_absolute_entry_after_a_relative_one_still_gives_claude(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _plugin(tmp_path)
    planted = _fake(_enter_checkout(tmp_path, monkeypatch), root)
    real = _fake(tmp_path / "bin", root)
    # os.defpath holds the system folders the fake script itself needs
    path_text = os.pathsep.join((".", os.fspath(real.parent), os.defpath))
    monkeypatch.setenv("PATH", path_text)
    outcome = run_validate(root)
    assert (outcome.status, outcome.version) == ("ok", VERSION_NUMBER)
    assert calls(planted) == ()
    # the search is narrowed, not the environment: the program sees the PATH the user has
    assert [call.values["PATH"] for call in calls(real)] == [path_text, path_text]


def test_a_program_given_as_a_path_is_used_when_no_entry_is_absolute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = _fake(tmp_path / "bin", _plugin(tmp_path))
    _enter_checkout(tmp_path, monkeypatch)
    monkeypatch.setenv("PATH", ".")
    assert claude_version(claude_bin=os.fspath(program)) == VERSION_NUMBER


def test_an_unset_path_is_left_to_the_default_of_shutil(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PATH", raising=False)
    expected = shutil.which("sh")
    assert expected is not None
    assert os.path.isabs(expected)
    assert claude_validate._find("sh") == expected


@pytest.mark.parametrize(
    ("path_text", "kept"),
    [
        ("", ""),
        (":", ""),
        (".:bin:./bin:../x:~/bin", ""),
        ("/a", "/a"),
        (":/a::b:/c/d:.:/a:", "/a:/c/d:/a"),
    ],
)
def test_only_the_absolute_entries_are_kept_in_their_order(path_text: str, kept: str) -> None:
    assert claude_validate._absolute_entries(path_text) == kept
