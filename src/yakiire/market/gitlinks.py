"""Submodule entries (gitlinks) under `plugins/` in a git tree.

A gitlink is a tree entry of kind 'commit' (mode 160000): it names a commit of another repository.
CI checks out without submodules, so its folder is empty there and nothing in it is read, hashed
or scanned, while a tree built on the judged commit would still carry the entry. This module is
pure: it reads only the entries it is given and imports no process and no network module.
"""

from collections.abc import Iterable
from typing import Final

from yakiire.market.git_port import TreeEntry

__all__ = ["plugin_gitlinks"]

_PLUGINS: Final = "plugins"


def plugin_gitlinks(entries: Iterable[TreeEntry]) -> tuple[str, ...]:
    """The sorted paths of the gitlinks at or below `plugins`, its name matched without case."""
    return tuple(
        sorted(
            entry.path
            for entry in entries
            if entry.kind == "commit" and entry.path.split("/", 1)[0].casefold() == _PLUGINS
        )
    )
