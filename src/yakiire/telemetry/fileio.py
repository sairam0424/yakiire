"""Reading small state and config files safely: regular files only, capped, never blocking.

A named pipe in place of a state file would block the reader forever, and the hook runs inside the
agent, so it must never wait on one. A file over the cap is refused instead of read into memory.
A symlink is followed on purpose (dotfile managers link config files into place).

Standard library only: the hook imports this on every agent event.
"""

import os
import stat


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
