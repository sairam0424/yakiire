"""The client spool: one append per event, never a read-modify-write (S05 5.2 step 7).

Several hooks of one session run in parallel, so every envelope is written with a single
`os.write` on a file opened `O_APPEND`: the kernel makes the append atomic and lines never
interleave. Files are private (0600) and named by UTC date.

The hook runs inside the agent, so it must never wait on what stands where a plain file should be.
A named pipe opened for writing blocks until someone reads it, and a symlink would send the line
to wherever it points. Both are refused: the open is non-blocking and does not follow a link, and
what was opened must be a regular file with a single name (a hard link would append to the file
it shares). The same goes for the folders above the file: a caller that names how many of them
must not be links (`links_below`) gets each one opened relative to the one before, without
following a link, so a `telemetry` or `spool` folder swapped for a link cannot send the line
elsewhere, not even between a check and the open. The folder above those (the state directory the
owner chose, which a dotfile manager may link into place) is followed.

Standard library only: the hook imports this on every agent event.
"""

from __future__ import annotations

import os
import stat
import time

SPOOL_ACTIVE_CAP = 64 * 1024 * 1024
FILE_SUFFIX = ".jsonl"
_FLAGS = (
    os.O_WRONLY
    | os.O_APPEND
    | os.O_CREAT
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_NOFOLLOW", 0)
)


def day_file_name(now_ms: int) -> str:
    """`YYYYMMDD.jsonl` for the UTC day of `now_ms`."""
    return time.strftime("%Y%m%d", time.gmtime(now_ms // 1000)) + FILE_SUFFIX


_DIRECTORY_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)


def _open_directory_below(directory: str, links_below: int) -> int:
    """A descriptor for `directory`; none of its last `links_below` parts may be a symlink.

    Everything above those parts is followed as usual. Each part is opened relative to the folder
    before it, so a link cannot be slipped in after a check.
    """
    head = directory.rstrip("/") or "/"
    parts: list[str] = []
    for _ in range(links_below):
        head, last = os.path.split(head)
        if not last:
            raise OSError(f"not enough folders above the file: {directory}")
        parts.append(last)
    fd = os.open(head or ".", _DIRECTORY_FLAGS)
    try:
        for part in reversed(parts):
            below = os.open(part, _DIRECTORY_FLAGS | getattr(os, "O_NOFOLLOW", 0), dir_fd=fd)
            os.close(fd)
            fd = below
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_regular_for_append(path: str, links_below: int = 0) -> int:
    """A descriptor for appending to `path`, which must be (or become) a regular file.

    Raises OSError for a symlink (at the file, or in the last `links_below` folders above it), for
    a named pipe (ENXIO when nobody reads it; otherwise the descriptor is closed again), for a file
    with more than one name, and for any other kind of file.
    """
    if links_below:
        directory, name = os.path.split(path)
        dir_fd = _open_directory_below(directory, links_below)
        try:
            fd = os.open(name, _FLAGS, 0o600, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
    else:
        fd = os.open(path, _FLAGS, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"not a regular file: {os.path.basename(path)}")
        if info.st_nlink > 1:
            raise OSError(f"{os.path.basename(path)} has more than one name")
    except BaseException:
        os.close(fd)
        raise
    return fd


def append_bytes(path: str, data: bytes, cap: int | None = None, links_below: int = 0) -> None:
    """Append `data` to `path` with one write; creates the file with mode 0600.

    With `cap`, nothing is written once the file would pass that size (no error: a log that is
    full is not a reason to disturb the agent). The last `links_below` folders above the file must
    not be symlinks.
    """
    fd = _open_regular_for_append(path, links_below)
    try:
        if cap is not None and os.fstat(fd).st_size + len(data) > cap:
            return
        os.write(fd, data)
    finally:
        os.close(fd)


def append_line(
    spool_dir: str,
    now_ms: int,
    line: bytes,
    dropped_path: str,
    cap: int = SPOOL_ACTIVE_CAP,
    links_below: int = 0,
    dropped_links_below: int = 0,
) -> bool:
    """Append one JSONL line to today's file. At the cap the line is dropped and counted.

    The drop counter is the size of `dropped_path`: one byte is appended per dropped line, which
    stays correct when many hooks drop at the same moment (no read-modify-write). `links_below`
    and `dropped_links_below` say how many folders above the spool file and above the counter must
    not be symlinks.
    """
    path = os.path.join(spool_dir, day_file_name(now_ms))
    fd = _open_regular_for_append(path, links_below)
    try:
        if os.fstat(fd).st_size + len(line) > cap:
            append_bytes(dropped_path, b"x", links_below=dropped_links_below)
            return False
        os.write(fd, line)
    finally:
        os.close(fd)
    return True
