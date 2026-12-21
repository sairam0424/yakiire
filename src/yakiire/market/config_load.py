"""Getting the text of `yakiire.market.yaml` and handing it to `parse_config` (S02 4.2, D-S02-8).

`load_config(root)` reads the file from the working tree. `load_config(root, ref=..., git=...)`
reads it from a ref through the injected `GitRunner` instead, and then nothing on disk counts.
That second form is the base-ref rule of D-S02-8: a pull request must not be able to loosen the
thresholds it is judged by, so the gates read the configuration of the BASE ref and never the one
in the head of the pull request.

The disk read is deliberately narrow. The file is opened with `O_NOFOLLOW`, so a link in the
place of the file is refused, the opened handle has to be a regular file (a folder, a pipe or a
device is refused, and a pipe cannot make the open wait), and the content is read in one go up to
1 MiB, the default of `limits.max_config_bytes`. The size is checked on the handle and again on
what was read, so a file that grows between the two checks is still caught. The limit is read
before the file is parsed, so a configuration cannot raise it; it may only lower it.

Every refusal is a `ConfigError` (exit code 2) with a fixed text that names the file and a reason.
It never holds a path, a ref, an errno text or a byte of the content: the caller's folder names
and the contents of a hostile file stay out of the message. The cause is chained as `__cause__`.

PROPOSAL (spec silent): the content must be UTF-8; a file that is not is refused as a whole, and a
byte order mark is not skipped (the strict reader of core refuses it as a stray character).
"""

import os
import stat
from pathlib import Path
from typing import Final

from yakiire.core.errors import ConfigError
from yakiire.market.config import MAX_TEXT_BYTES, SOURCE, parse_config
from yakiire.market.config_model import MarketConfig
from yakiire.market.errors import GitError
from yakiire.market.git_port import GitRunner

__all__ = ["load_config"]

_READ_FLAGS: Final = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def _refusal(reason: str) -> ConfigError:
    return ConfigError(f"{SOURCE}: {reason}")


def _text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _refusal("is not valid UTF-8") from exc


def _read_handle(fd: int) -> bytes:
    """The whole content of an opened regular file, at most `MAX_TEXT_BYTES`; closes the handle."""
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _refusal("is not a regular file")
        if info.st_size > MAX_TEXT_BYTES:
            raise _refusal(f"is longer than {MAX_TEXT_BYTES} bytes")
        data = bytearray()
        while len(data) <= MAX_TEXT_BYTES:
            chunk = os.read(fd, MAX_TEXT_BYTES + 1 - len(data))
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
    if len(data) > MAX_TEXT_BYTES:
        raise _refusal(f"is longer than {MAX_TEXT_BYTES} bytes")
    return bytes(data)


def _read_disk(root: Path) -> str:
    try:
        fd = os.open(root / SOURCE, _READ_FLAGS)
    except FileNotFoundError as exc:
        raise ConfigError(f"no {SOURCE}") from exc
    except OSError as exc:
        # `O_NOFOLLOW` reports a link as ELOOP; a refused open of any other kind (a folder in
        # the way, no permission) is not told apart: the file cannot be used either way.
        raise _refusal("cannot be opened as a plain file") from exc
    try:
        return _text(_read_handle(fd))
    except OSError as exc:
        raise _refusal("cannot be read") from exc


def _read_ref(ref: str, git: GitRunner | None) -> str:
    if git is None:
        raise _refusal("a base ref needs a git runner")
    try:
        data = git.show(ref, SOURCE, max_bytes=MAX_TEXT_BYTES)
    except GitError as exc:
        raise _refusal(f"cannot be read at the base ref ({exc})") from exc
    if len(data) > MAX_TEXT_BYTES:
        raise _refusal(f"is longer than {MAX_TEXT_BYTES} bytes")
    return _text(data)


def load_config(
    root: Path, *, ref: str | None = None, git: GitRunner | None = None
) -> MarketConfig:
    """The configuration of a marketplace: from `root` on disk, or from `ref` through `git`.

    With `ref` None the file `root/yakiire.market.yaml` is read from disk. With a `ref` the file
    is read at that ref through `git` and the disk is not looked at; a `ref` without a `git` is a
    `ConfigError`. Either way a missing, linked, non-regular, oversize or non-UTF-8 file, a failed
    `git.show` and anything `parse_config` refuses is a `ConfigError`.
    """
    text = _read_disk(root) if ref is None else _read_ref(ref, git)
    return parse_config(text)
