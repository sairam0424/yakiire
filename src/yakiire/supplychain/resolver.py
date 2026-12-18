"""Where the trees of a lock entry are: the `LockResolver` protocol and two resolvers (S12 5.7).

A resolver answers `paths(entry)` with one `ResolvedTree` per directory to check. `source_sha256`
is the identity the lock records (the tree as published) and `installed_sha256` the hash expected
on disk (the directory an agent reads, which differs for any skill with `yakiire-evals/` or an
agent overlay, S03 5.5). `SourceTreeResolver` serves `--root PATH`: the tree is a source tree and
both values are the entry's own, so any difference on disk shows as `installed_modified`.
`FixtureResolver` serves tests and the installer seam, from rows it was given. Standard library
only.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final, Protocol

from yakiire.supplychain.lockfile import LockEntry

__all__ = ["FixtureResolver", "LockResolver", "ResolvedTree", "SourceTreeResolver"]

_HEX: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)


@dataclass(frozen=True, slots=True)
class ResolvedTree:
    """One directory of an entry: `skill` is the skill name for the per-skill row of a flattened
    plugin and None for the entry itself. Both hashes are 64 lowercase hex characters, no prefix."""

    path: Path
    skill: str | None
    source_sha256: str
    installed_sha256: str

    def __post_init__(self) -> None:
        for label, value in (
            ("source_sha256", self.source_sha256),
            ("installed_sha256", self.installed_sha256),
        ):
            if _HEX.fullmatch(value) is None:
                raise ValueError(f"{label} must be 64 lowercase hex characters (a bare sha256)")


class LockResolver(Protocol):
    """What `verify_lock` asks of the installer: the trees of an entry."""

    def paths(self, entry: LockEntry) -> Sequence[ResolvedTree]: ...


class FixtureResolver:
    """Rows given by key; an entry with no rows has no installed tree."""

    def __init__(self, rows: Mapping[str, Sequence[ResolvedTree]]) -> None:
        self._rows = dict(rows)

    def paths(self, entry: LockEntry) -> Sequence[ResolvedTree]:
        return tuple(self._rows.get(entry.key, ()))


class SourceTreeResolver:
    """The `--root PATH` resolver: the entry lives at `root / source.path` (the root itself when
    the source has no path) and the skills of a plugin at `skills/<name>` below it."""

    def __init__(self, root: Path | str) -> None:
        self._root = Path(root)

    def _base(self, entry: LockEntry) -> Path:
        relative = entry.source.path
        if relative is None:
            return self._root
        parts = PurePosixPath(relative).parts
        if relative.startswith("/") or ".." in parts or not parts:
            raise ValueError("the source path of the entry leaves the root")
        return self._root.joinpath(*parts)

    def paths(self, entry: LockEntry) -> Sequence[ResolvedTree]:
        base = self._base(entry)
        rows = [ResolvedTree(base, None, entry.folder_hash, entry.folder_hash)]
        for skill, digest in (entry.skills or {}).items():
            rows.append(ResolvedTree(base / "skills" / skill, skill, digest, digest))
        return tuple(rows)
