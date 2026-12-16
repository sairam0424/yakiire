"""The Claude link: `.claude/skills/<name>` is a RELATIVE symlink to the shared real folder.

Claude Code does not read `.agents/skills`, so one real folder is shared and Claude gets a link
(`../../.agents/skills/<name>`). When `.claude/skills` is itself a link to the canonical folder
(the dotfiles shape) no per-skill link is needed (`aliased`). A real folder or a foreign link at
the link path is never replaced or removed (E_TARGET_NOT_MANAGED). Every write goes through the
jail, which also refuses a link folder that leaves the scope root.
"""

import posixpath
import stat
from typing import Literal

from yakiire.install.errors import install_error
from yakiire.install.fsjail import FsJail


def link_text(link_root: str, canonical_root: str, name: str) -> str:
    """The relative target text of the link `<link_root>/<name>`."""
    return posixpath.relpath(f"{canonical_root}/{name}", start=link_root)


def ensure_link(
    jail: FsJail, *, link_root: str, canonical_root: str, name: str
) -> Literal["created", "noop", "aliased"]:
    if jail.root_alias(link_root) == canonical_root:
        return "aliased"
    rel = f"{link_root}/{name}"
    expected = link_text(link_root, canonical_root, name)
    info = jail.lstat(rel)
    if info is None:
        jail.symlink(rel, expected)
        return "created"
    if stat.S_ISLNK(info.st_mode) and jail.readlink(rel) == expected:
        return "noop"
    raise _not_managed(rel)


def remove_link(
    jail: FsJail, *, link_root: str, canonical_root: str, name: str
) -> Literal["removed", "absent", "aliased"]:
    if jail.root_alias(link_root) == canonical_root:
        return "aliased"
    rel = f"{link_root}/{name}"
    info = jail.lstat(rel)
    if info is None:
        return "absent"
    if stat.S_ISLNK(info.st_mode) and jail.readlink(rel) == link_text(
        link_root, canonical_root, name
    ):
        jail.unlink(rel)
        return "removed"
    raise _not_managed(rel)


def _not_managed(rel: str) -> Exception:
    return install_error(
        "E_TARGET_NOT_MANAGED",
        f"{rel} exists and is not the link we manage; it was left untouched",
        {"path": rel},
    )
