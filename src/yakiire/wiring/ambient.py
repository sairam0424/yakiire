"""What the process says, read once: the ONE module of `yakiire.wiring` that reads it.

Everything else in this package receives an `Ambient`, so a test builds one by hand over temp
folders and nothing of the real process reaches it (`tests/wiring/test_ambient_static.py`).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from yakiire.install.roots import Roots

__all__ = ["Ambient", "read_ambient"]


@dataclass(frozen=True, slots=True)
class Ambient:
    """One reading of the process.

    `environ` is a read-only snapshot; `context` picks the names of it that a command hands on by
    itself. `roots` are the folders of a run without `--home` and before the project is looked
    up, as `install.roots.default_roots` reads them. `is_terminal` says that both stdin and stdout
    are a terminal, and `read_line` asks for one line there.
    """

    environ: Mapping[str, str]
    roots: Roots
    is_terminal: bool
    read_line: Callable[[str], str]


def _is_terminal() -> bool:
    streams = (sys.stdin, sys.stdout)
    return all(stream is not None and stream.isatty() for stream in streams)


def read_ambient() -> Ambient:
    """The `Ambient` of this process."""
    from yakiire.install.roots import default_roots

    return Ambient(
        environ=MappingProxyType(dict(os.environ)),
        roots=default_roots(),
        is_terminal=_is_terminal(),
        read_line=input,
    )
