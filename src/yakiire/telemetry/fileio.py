"""Reading small state and config files safely: regular files only, capped, never blocking.

A named pipe in place of a state file would block the reader forever, and the hook runs inside the
agent, so it must never wait on one. A file over the cap is refused instead of read into memory.
A symlink is followed on purpose (dotfile managers link config files into place).

The line reader below is for files that grow without a limit (a spool, an error log): it opens
only a regular file, never follows a link, and hands back one line at a time with a size cap so
that a single enormous line cannot exhaust memory.

Standard library only: the hook imports this on every agent event.
"""

import os
import stat
from collections.abc import Iterator
from typing import BinaryIO


def is_directory(path: str | os.PathLike[str]) -> bool:
    """True if `path` is a directory. A path the system cannot even look up (longer than it
    allows, a loop of links, no permission to search a parent) is not one, instead of an error."""
    return os.path.isdir(path)


def read_small_regular_file(path: str | os.PathLike[str], cap: int) -> bytes:
    """The bytes of `path`, read through one non-blocking descriptor.

    Raises FileNotFoundError when it is missing, and OSError when it is not a regular file or is
    larger than `cap` bytes.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        name = os.path.basename(os.fspath(path))
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError(f"not a regular file: {name}")
        data = handle.read(cap + 1)
    if len(data) > cap:
        raise OSError(f"{name} is over {cap} bytes")
    return data


def open_regular_file(path: str | os.PathLike[str], max_bytes: int | None = None) -> BinaryIO:
    """`path` opened for reading, only if it is a regular file and not a symlink.

    Non-blocking, so a named pipe cannot stall the open. With `max_bytes`, a file whose size is
    larger is refused too: a sparse file can claim terabytes and take hours to read to the end.
    Raises FileNotFoundError when it is missing and OSError for a link, a pipe, a directory, any
    other kind of file, or one that is too big.
    """
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        name = os.path.basename(os.fspath(path))
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"not a regular file: {name}")
        if max_bytes is not None and info.st_size > max_bytes:
            raise OSError(f"{name} is over {max_bytes} bytes")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def capped_lines(handle: BinaryIO, max_line_bytes: int) -> Iterator[bytes | None]:
    """Each line of `handle` (with its newline); None for a line longer than `max_line_bytes`.

    A line is "longer" when its content (without the newline) exceeds the cap. The rest of such
    a line is read and thrown away in cap-sized pieces, so memory stays bounded whatever the file
    holds, and reading carries on with the next line.
    """
    while True:
        line = handle.readline(max_line_bytes + 1)
        if not line:
            return
        if len(line) > max_line_bytes and not line.endswith(b"\n"):
            while True:
                piece = handle.readline(max_line_bytes + 1)
                if not piece or piece.endswith(b"\n"):
                    break
            yield None
            continue
        yield line
