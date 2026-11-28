"""The client spool: one append per event, never a read-modify-write (S05 5.2 step 7).

Several hooks of one session run in parallel, so every envelope is written with a single
`os.write` on a file opened `O_APPEND`: the kernel makes the append atomic and lines never
interleave. Files are private (0600) and named by UTC date.

The hook runs inside the agent, so it must never wait on what stands where a plain file should be.
A named pipe opened for writing blocks until someone reads it, and a symlink would send the line
to wherever it points. Both are refused: the open is non-blocking and does not follow a link, and
what was opened must be a regular file.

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


def _open_regular_for_append(path: str) -> int:
    """A descriptor for appending to `path`, which must be (or become) a regular file.

    Raises OSError for a symlink, for a named pipe (ENXIO when nobody reads it; otherwise the
    descriptor is closed again) and for any other kind of file.
    """
    fd = os.open(path, _FLAGS, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"not a regular file: {os.path.basename(path)}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def append_bytes(path: str, data: bytes, cap: int | None = None) -> None:
    """Append `data` to `path` with one write; creates the file with mode 0600.

    With `cap`, nothing is written once the file would pass that size (no error: a log that is
    full is not a reason to disturb the agent).
    """
    fd = _open_regular_for_append(path)
    try:
        if cap is not None and os.fstat(fd).st_size + len(data) > cap:
            return
        os.write(fd, data)
    finally:
        os.close(fd)


def append_line(
    spool_dir: str, now_ms: int, line: bytes, dropped_path: str, cap: int = SPOOL_ACTIVE_CAP
) -> bool:
    """Append one JSONL line to today's file. At the cap the line is dropped and counted.

    The drop counter is the size of `dropped_path`: one byte is appended per dropped line, which
    stays correct when many hooks drop at the same moment (no read-modify-write).
    """
    path = os.path.join(spool_dir, day_file_name(now_ms))
    fd = _open_regular_for_append(path)
    try:
        if os.fstat(fd).st_size + len(line) > cap:
            append_bytes(dropped_path, b"x")
            return False
        os.write(fd, line)
    finally:
        os.close(fd)
    return True
