"""The Claude link: `.claude/skills/<name>` is a RELATIVE symlink to the shared real folder.

Claude Code does not read `.agents/skills`, so one real folder is shared and Claude gets a link
(`../../.agents/skills/<name>`). When one of the two skills folders is itself a link to the other
(`.claude/skills` to the canonical folder, the dotfiles shape, or the reverse) no per-skill link
has a place (`aliased`). A real folder or a foreign link at the link path is never replaced or
removed (E_TARGET_NOT_MANAGED). `check_link` answers that question without a write, so a caller
can ask before it places the shared folder. Every write goes through the jail, which also refuses
a link folder that leaves the scope root.
"""

import posixpath
import stat
from typing import Literal

from yakiire.install.errors import install_error
from yakiire.install.fsjail import FsJail


def link_text(link_root: str, canonical_root: str, name: str) -> str:
    """The relative target text of the link `<link_root>/<name>`."""
    return posixpath.relpath(f"{canonical_root}/{name}", start=link_root)


def check_link(
    jail: FsJail, *, link_root: str, canonical_root: str, name: str
) -> Literal["aliased", "absent", "ours"]:
    """What is at `<link_root>/<name>`; reads only. A foreign entry is E_TARGET_NOT_MANAGED."""
    if jail.root_alias(link_root) == canonical_root or jail.root_alias(canonical_root) == link_root:
        return "aliased"
    rel = f"{link_root}/{name}"
    info = jail.lstat(rel)
    if info is None:
        return "absent"
    if stat.S_ISLNK(info.st_mode) and jail.readlink(rel) == link_text(
        link_root, canonical_root, name
    ):
        return "ours"
    raise _not_managed(rel)


def ensure_link(
    jail: FsJail, *, link_root: str, canonical_root: str, name: str
) -> Literal["created", "noop", "aliased"]:
    found = check_link(jail, link_root=link_root, canonical_root=canonical_root, name=name)
    if found == "aliased":
        return "aliased"
    if found == "ours":
        return "noop"
    jail.symlink(f"{link_root}/{name}", link_text(link_root, canonical_root, name))
    return "created"


def remove_link(
    jail: FsJail, *, link_root: str, canonical_root: str, name: str
) -> Literal["removed", "absent", "aliased"]:
    found = check_link(jail, link_root=link_root, canonical_root=canonical_root, name=name)
    if found != "ours":
        return found
    jail.unlink(f"{link_root}/{name}")
    return "removed"


def _not_managed(rel: str) -> Exception:
    return install_error(
        "E_TARGET_NOT_MANAGED",
        f"{rel} exists and is not the link we manage; it was left untouched",
        {"path": rel},
    )
