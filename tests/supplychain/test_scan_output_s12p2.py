"""S12 contract section 13: the `--output` writer of a scan, in parity with lint's.

`write_output` must accept and refuse exactly the destinations that lint's `write_report` (in
`core.lint.commands`) accepts and refuses (the repository's one rule for a report file), write the
text as it is with mode 0600 whatever the umask, leave no temporary file behind, and name a failure
without ever putting the report text into the message. `check_output_destination` applies only the
two refusals of safeio so that a bad destination fails before a scan. The code under test is
imported inside the test bodies, so that each test fails on its own while the module is absent.
"""

import errno
import os
import stat
import threading
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from tests.supplychain.lock_support import umask

if TYPE_CHECKING:
    from yakiire.supplychain.output import OutputRefused

REPORT = "line one\nline two\n"
SENTINEL = "REPORT-TEXT-" + "5d2c91"
ROOT_REASON = "root ignores directory modes, nothing is refused"
WAIT_SECONDS = 10.0

DESTINATIONS = (
    "new_file",
    "existing_0644",
    "symlink_to_file",
    "dangling_symlink",
    "symlink_to_dir",
    "directory",
    "fifo",
    "missing_parent",
    "parent_is_file",
    "group_writable_parent",
    "world_writable_parent",
    "nul_in_path",
)
ACCEPTED = frozenset(
    {"new_file", "existing_0644", "group_writable_parent", "world_writable_parent"}
)
REFUSED_BEFORE_WRITE = {
    "symlink_to_file": "output_symlink",
    "dangling_symlink": "output_symlink",
    "symlink_to_dir": "output_symlink",
    "directory": "output_not_regular",
    "fifo": "output_not_regular",
}


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _tree(root: Path) -> list[str]:
    """Every folder and file under `root` (links are listed, never followed), relative."""
    found: list[str] = []
    for folder, names, files in os.walk(root, followlinks=False):
        base = Path(folder).relative_to(root)
        found.extend(str(base / name) for name in (*names, *files))
    return sorted(found)


def _layout(root: Path, kind: str) -> Path:
    """A fresh `root` holding what `kind` needs; the destination the caller must write to."""
    root.mkdir()
    out = root / "out.txt"
    if kind == "existing_0644":
        out.write_text("old\n")
        out.chmod(0o644)
    elif kind == "symlink_to_file":
        (root / "real.txt").write_text("real\n")
        out.symlink_to("real.txt")
    elif kind == "dangling_symlink":
        out.symlink_to("missing.txt")
    elif kind == "symlink_to_dir":
        (root / "dir").mkdir()
        out.symlink_to("dir")
    elif kind == "directory":
        out.mkdir()
    elif kind == "fifo":
        os.mkfifo(out)  # never opened: a write-open of a pipe with no reader would block
    elif kind == "missing_parent":
        return root / "gone" / "out.txt"
    elif kind == "parent_is_file":
        (root / "afile").write_text("x")
        return root / "afile" / "out.txt"
    elif kind in {"group_writable_parent", "world_writable_parent"}:
        folder = root / ("gw" if kind.startswith("group") else "ww")
        folder.mkdir()
        folder.chmod(0o770 if kind.startswith("group") else 0o777)
        return folder / "out.txt"
    elif kind == "nul_in_path":
        return Path(f"{root}/a\0b")
    return out


def _outcome(call: Callable[[], Any]) -> str:
    """`accepted`, or `refused` for any exception: the two writers raise different errors."""
    try:
        call()
    except Exception:
        return "refused"
    return "accepted"


def _within(seconds: float, call: Callable[[], Any]) -> bool:
    """True if `call` returned or raised before the deadline; a call that blocks fails the test."""
    outcome: list[str] = []

    def run() -> None:
        outcome.append(_outcome(call))

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(seconds)
    return bool(outcome)


def _refused(path: Path | str, text: str = SENTINEL) -> "OutputRefused":
    from yakiire.supplychain.output import OutputRefused, write_output

    with pytest.raises(OutputRefused) as caught:
        write_output(path, text)
    return caught.value


# --- what is written ---------------------------------------------------------------------------


@pytest.mark.parametrize("mask", [0o000, 0o022, 0o077])
def test_a_new_file_has_mode_0600_whatever_the_umask(tmp_path: Path, mask: int) -> None:
    from yakiire.supplychain.output import write_output

    target = tmp_path / "out.txt"
    with umask(mask):
        write_output(target, REPORT)
    assert _mode(target) == 0o600


@pytest.mark.parametrize("mask", [0o000, 0o022])
def test_an_existing_0644_file_ends_0600_with_the_new_content(tmp_path: Path, mask: int) -> None:
    from yakiire.supplychain.output import write_output

    target = tmp_path / "out.txt"
    target.write_text("old\n")
    target.chmod(0o644)
    with umask(mask):
        write_output(target, REPORT)
    assert (_mode(target), target.read_bytes()) == (0o600, REPORT.encode())


def test_the_content_is_the_text_as_utf8_bytes_with_no_newline_translation(tmp_path: Path) -> None:
    from yakiire.supplychain.output import write_output

    text = "caf\u00e9 \u2713\r\nsecond\n\n\nno final newline"
    write_output(tmp_path / "out.txt", text)
    assert (tmp_path / "out.txt").read_bytes() == text.encode("utf-8")


def test_text_with_an_escape_and_a_bidi_override_is_written_unchanged(tmp_path: Path) -> None:
    from yakiire.supplychain.output import write_output

    text = "a\x1b[31mred\x1b[0m b\u202eevil \x00nul \x7f del\n"
    write_output(tmp_path / "out.txt", text)
    assert (tmp_path / "out.txt").read_bytes() == text.encode("utf-8")


def test_an_empty_text_makes_an_empty_private_file(tmp_path: Path) -> None:
    from yakiire.supplychain.output import write_output

    write_output(tmp_path / "out.txt", "")
    assert ((tmp_path / "out.txt").read_bytes(), _mode(tmp_path / "out.txt")) == (b"", 0o600)


def test_the_path_is_returned_as_given_and_a_string_is_accepted(tmp_path: Path) -> None:
    from yakiire.supplychain.output import write_output

    given = str(tmp_path / "out.txt")
    returned = write_output(given, REPORT)
    assert returned == Path(given) and isinstance(returned, Path)


def test_a_relative_path_is_resolved_against_the_working_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.output import check_output_destination, write_output

    monkeypatch.chdir(tmp_path)
    assert check_output_destination("out.txt") == Path("out.txt")
    returned = write_output("out.txt", REPORT)
    assert (returned, (tmp_path / "out.txt").read_bytes()) == (Path("out.txt"), REPORT.encode())
    assert [name for name in _tree(tmp_path) if name.endswith(".tmp")] == []


def test_a_second_write_replaces_the_first_and_leaves_one_file(tmp_path: Path) -> None:
    from yakiire.supplychain.output import write_output

    write_output(tmp_path / "out.txt", "first\n")
    write_output(tmp_path / "out.txt", "second\n")
    assert (tmp_path / "out.txt").read_text() == "second\n"
    assert _tree(tmp_path) == ["out.txt"]


# --- what is refused, and that nothing is touched ----------------------------------------------


def test_a_symlink_to_a_file_is_refused_and_the_target_is_byte_identical(tmp_path: Path) -> None:
    target = tmp_path / "real.txt"
    target.write_bytes(b"precious\n")
    target.chmod(0o640)
    (tmp_path / "out.txt").symlink_to("real.txt")
    error = _refused(tmp_path / "out.txt")
    assert error.reason == "output_symlink"
    assert (target.read_bytes(), _mode(target), (tmp_path / "out.txt").is_symlink()) == (
        b"precious\n",
        0o640,
        True,
    )
    assert _tree(tmp_path) == ["out.txt", "real.txt"]


def test_a_dangling_symlink_is_refused_and_its_target_is_not_created(tmp_path: Path) -> None:
    (tmp_path / "out.txt").symlink_to("missing.txt")
    error = _refused(tmp_path / "out.txt")
    assert error.reason == "output_symlink"
    assert _tree(tmp_path) == ["out.txt"]
    assert not (tmp_path / "missing.txt").exists()


def test_a_symlink_to_a_folder_is_refused_and_the_folder_is_untouched(tmp_path: Path) -> None:
    (tmp_path / "dir").mkdir()
    (tmp_path / "dir" / "keep.txt").write_bytes(b"keep\n")
    (tmp_path / "out.txt").symlink_to("dir")
    error = _refused(tmp_path / "out.txt")
    assert error.reason == "output_symlink"
    assert _tree(tmp_path) == ["dir", "dir/keep.txt", "out.txt"]
    assert (tmp_path / "dir" / "keep.txt").read_bytes() == b"keep\n"


def test_a_folder_is_refused_as_not_regular(tmp_path: Path) -> None:
    (tmp_path / "out.txt").mkdir()
    error = _refused(tmp_path / "out.txt")
    assert error.reason == "output_not_regular"
    assert _tree(tmp_path) == ["out.txt"]


def test_a_pipe_is_refused_without_hanging(tmp_path: Path) -> None:
    from yakiire.supplychain.output import check_output_destination, write_output

    os.mkfifo(tmp_path / "out.txt")
    assert _within(WAIT_SECONDS, lambda: write_output(tmp_path / "out.txt", REPORT))
    assert _within(WAIT_SECONDS, lambda: check_output_destination(tmp_path / "out.txt"))
    assert _refused(tmp_path / "out.txt").reason == "output_not_regular"
    assert stat.S_ISFIFO(os.lstat(tmp_path / "out.txt").st_mode)
    assert _tree(tmp_path) == ["out.txt"]


def test_a_missing_parent_is_unwritable_and_nothing_is_created(tmp_path: Path) -> None:
    target = tmp_path / "gone" / "out.txt"
    error = _refused(target)
    assert error.reason == "output_unwritable"
    assert str(error) == f"cannot write {target}: No such file or directory"
    assert _tree(tmp_path) == []


def test_a_parent_that_is_a_file_is_unwritable_with_the_system_reason(tmp_path: Path) -> None:
    (tmp_path / "afile").write_text("x")
    target = tmp_path / "afile" / "out.txt"
    error = _refused(target)
    assert error.reason == "output_unwritable"
    assert str(error) == f"cannot write {target}: Not a directory"
    assert _tree(tmp_path) == ["afile"]


@pytest.mark.skipif(os.geteuid() == 0, reason=ROOT_REASON)
def test_a_read_only_parent_is_unwritable_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    folder = tmp_path / "ro"
    folder.mkdir()
    (folder / "old.txt").write_text("old\n")
    folder.chmod(0o500)
    try:
        error = _refused(folder / "out.txt")
        listing = _tree(folder)
    finally:
        folder.chmod(0o700)
    assert error.reason == "output_unwritable"
    assert str(error) == f"cannot write {folder / 'out.txt'}: Permission denied"
    assert listing == ["old.txt"]


def test_a_full_disk_is_unwritable_and_leaves_no_temporary_file_and_the_old_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "out.txt"
    target.write_bytes(b"old\n")

    def full(fd: int) -> None:
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(os, "fsync", full)
    error = _refused(target)
    assert error.reason == "output_unwritable"
    assert str(error) == f"cannot write {target}: No space left on device"
    assert (target.read_bytes(), _tree(tmp_path)) == (b"old\n", ["out.txt"])


@pytest.mark.parametrize("kind", ["group_writable_parent", "world_writable_parent"])
def test_a_group_or_world_writable_parent_without_the_sticky_bit_is_accepted(
    tmp_path: Path, kind: str
) -> None:
    from yakiire.supplychain.output import check_output_destination, write_output

    target = _layout(tmp_path / "root", kind)
    assert not _mode(target.parent) & stat.S_ISVTX
    assert check_output_destination(target) == target
    write_output(target, REPORT)
    assert (target.read_bytes(), _mode(target)) == (REPORT.encode(), 0o600)


def test_a_nul_byte_in_the_path_is_invalid_for_the_check_and_for_the_write(tmp_path: Path) -> None:
    from yakiire.supplychain.output import OutputRefused, check_output_destination

    path = Path(f"{tmp_path}/a\0b")
    with pytest.raises(OutputRefused) as checked:
        check_output_destination(path)
    assert checked.value.reason == "output_invalid"
    assert _refused(path).reason == "output_invalid"
    assert _tree(tmp_path) == []


def test_a_text_that_is_not_encodable_is_invalid_and_nothing_is_written(tmp_path: Path) -> None:
    target = tmp_path / "out.txt"
    error = _refused(target, "lone \ud800 surrogate")
    assert error.reason == "output_invalid"
    assert "surrogate" not in str(error)
    assert _tree(tmp_path) == []


# --- messages ----------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["symlink_to_file", "directory", "missing_parent", "nul_in_path"])
def test_a_message_never_holds_the_report_text_and_every_error_exits_2(
    tmp_path: Path, kind: str
) -> None:
    error = _refused(_layout(tmp_path / "root", kind))
    assert SENTINEL not in str(error)
    assert error.exit_code == 2
    assert error.reason in {
        "output_symlink",
        "output_not_regular",
        "output_unwritable",
        "output_invalid",
    }


def test_a_refusal_message_is_the_reason_and_the_path(tmp_path: Path) -> None:
    (tmp_path / "out.txt").mkdir()
    assert str(_refused(tmp_path / "out.txt")) == f"output_not_regular: {tmp_path / 'out.txt'}"


@pytest.mark.parametrize("kind", ["link", "missing_parent"])
def test_a_message_holds_no_raw_control_character_and_escapes_the_path_once(
    tmp_path: Path, kind: str
) -> None:
    from yakiire.security.extension import is_display_safe

    name = "a\x1b[31mb\nc\\d"
    if kind == "link":
        (tmp_path / name).symlink_to("elsewhere")
        error = _refused(tmp_path / name)
    else:
        error = _refused(tmp_path / name / "out.txt")
    text = str(error)
    assert is_display_safe(text)
    assert "\\x1b[31mb\\nc\\\\d" in text and "\\\\\\\\d" not in text


# --- the check before the scan -----------------------------------------------------------------


@pytest.mark.parametrize("kind", ["new_file", "existing_0644", "missing_parent", "parent_is_file"])
def test_the_check_accepts_what_only_the_write_can_judge(tmp_path: Path, kind: str) -> None:
    from yakiire.supplychain.output import check_output_destination

    target = _layout(tmp_path / "root", kind)
    before = _tree(tmp_path / "root")
    assert check_output_destination(target) == target
    assert _tree(tmp_path / "root") == before


@pytest.mark.parametrize("kind", sorted(REFUSED_BEFORE_WRITE))
def test_the_check_refuses_what_safeio_refuses_with_the_same_reason_and_message(
    tmp_path: Path, kind: str
) -> None:
    from yakiire.supplychain.output import OutputRefused, check_output_destination

    target = _layout(tmp_path / "root", kind)
    before = _tree(tmp_path / "root")
    with pytest.raises(OutputRefused) as checked:
        check_output_destination(target)
    written = _refused(target)
    assert checked.value.reason == REFUSED_BEFORE_WRITE[kind] == written.reason
    assert str(checked.value) == str(written)
    assert _tree(tmp_path / "root") == before


def test_a_missing_parent_passes_the_check_and_fails_the_write_with_its_cause(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.output import check_output_destination

    target = _layout(tmp_path / "root", "missing_parent")
    check_output_destination(target)
    assert _refused(target).reason == "output_unwritable"


# --- parity with lint --------------------------------------------------------------------------


@pytest.mark.parametrize("kind", DESTINATIONS)
def test_the_writer_and_lints_write_report_agree_on_every_destination(
    tmp_path: Path, kind: str
) -> None:
    from yakiire.core.lint.commands import write_report
    from yakiire.supplychain.output import write_output

    lint_root, our_root = tmp_path / "lint", tmp_path / "ours"
    lint_target, our_target = _layout(lint_root, kind), _layout(our_root, kind)
    lint_outcome = _outcome(lambda: write_report(lint_target, REPORT))
    our_outcome = _outcome(lambda: write_output(our_target, REPORT))
    assert our_outcome == lint_outcome == ("accepted" if kind in ACCEPTED else "refused")
    assert _tree(our_root) == _tree(lint_root)
    if our_outcome == "accepted":
        assert our_target.read_bytes() == lint_target.read_bytes() == REPORT.encode()
        assert _mode(our_target) == _mode(lint_target) == 0o600
