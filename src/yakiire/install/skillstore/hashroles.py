"""The two hashes of one skill, and the strict hash of a folder on disk (LENS-1).

`HashRoles` names what the install binds: the SOURCE hash is what the gate scans and the lock
records; the INSTALLED hash is the stage after the evals folder is dropped and the overlay is
written, so it equals the source hash only when the install changes no byte.

`strict_folder_hash` is the one way the installer hashes a folder it is about to trust. The plain
`core.folderhash.folder_hash` skips symlinks and special files and follows a symlinked root, so a
tree that holds a link hashes like the tree without it. The strict form refuses all of those.
"""

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.folderhash import HashRefusalReason, HashRefused, TreeManifest, tree_manifest
from yakiire.install.errors import InstallError, install_error

_TOO_LARGE: Final = frozenset(
    {
        HashRefusalReason.TOO_MANY_FILES,
        HashRefusalReason.FILE_TOO_LARGE,
        HashRefusalReason.TREE_TOO_LARGE,
    }
)


@dataclass(frozen=True, slots=True)
class HashRoles:
    """The two hashes of one skill; `identity` when the install changes no byte."""

    source_sha256: str
    installed_sha256: str

    @property
    def identity(self) -> bool:
        return self.source_sha256 == self.installed_sha256


def refusal_of(error: HashRefused) -> InstallError:
    """The installer error that a hash refusal becomes (a size cap or an unreadable tree)."""
    code = "E_SKILL_TOO_LARGE" if error.reason in _TOO_LARGE else "E_SKILL_INVALID"
    return install_error(code, str(error), {"reason": error.reason.value})


def strict_manifest(directory: Path) -> TreeManifest:
    """The manifest of `directory`, refusing a link, a special file or a link in place of the root.

    Raises E_SYMLINK_IN_SKILL for a symlinked root or any symlink inside, E_SKILL_INVALID for a
    special file (FIFO, socket, device) or a root that is not a directory, and E_SKILL_TOO_LARGE
    when a size cap of the folder hash is exceeded. Reads files; writes nothing.
    """
    try:
        info = os.lstat(directory)
    except OSError as exc:
        raise install_error(
            "E_SKILL_INVALID",
            f"{directory} cannot be read: {exc.strerror or exc}",
            {"reason": "unreadable_root"},
        ) from exc
    if stat.S_ISLNK(info.st_mode):
        raise install_error(
            "E_SYMLINK_IN_SKILL",
            f"{directory} is a symlink, not a folder",
            {"reason": "root_is_symlink"},
        )
    if not stat.S_ISDIR(info.st_mode):
        raise install_error(
            "E_SKILL_INVALID", f"{directory} is not a folder", {"reason": "not_a_directory"}
        )
    try:
        manifest = tree_manifest(directory)
    except HashRefused as exc:
        raise refusal_of(exc) from exc
    if manifest.symlinks:
        raise install_error(
            "E_SYMLINK_IN_SKILL",
            f"{directory} holds a symlink: {manifest.symlinks[0]}",
            {"reason": "link_in_tree", "paths": list(manifest.symlinks)},
        )
    if manifest.special:
        raise install_error(
            "E_SKILL_INVALID",
            f"{directory} holds a special file: {manifest.special[0]}",
            {"reason": "special_file", "paths": list(manifest.special)},
        )
    return manifest


def strict_folder_hash(directory: Path) -> str:
    """The folder hash of `directory` (64 lowercase hex), or the refusal of `strict_manifest`."""
    return strict_manifest(directory).folder_hash
