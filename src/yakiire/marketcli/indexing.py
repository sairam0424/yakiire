"""The index of the marketplace as it sits in a checkout.

The plugins, the areas and the graduation files are read from the working tree. Only the commit the
index names comes from git, and only when the caller gives none. No link of the graduations folder
is followed: the checkout may be one that a pull request controls.
"""

import os
import stat
from datetime import UTC
from pathlib import Path
from typing import TYPE_CHECKING, Final

from yakiire.marketcli import common

if TYPE_CHECKING:
    from yakiire.market.config_model import MarketConfig
    from yakiire.market.index import EvidenceRef, MarketIndex
    from yakiire.market.ports import Ports

__all__ = ["build_head_index"]

HEAD: Final = "HEAD"
_EVIDENCE_SUFFIX: Final = ".json"


def _listing(folder: Path) -> list[os.DirEntry[str]]:
    """The entries of `folder` by name, none when it is missing; a link for a folder is refused."""
    from yakiire.market.errors import LayoutError

    try:
        if stat.S_ISLNK(os.lstat(folder).st_mode):
            raise LayoutError(f"{folder.name!a} is a link; graduation files are not read from one")
        with os.scandir(folder) as found:
            return sorted(found, key=lambda entry: entry.name)
    except FileNotFoundError:
        return []
    except OSError as error:
        raise LayoutError(f"the folder {folder.name!a} cannot be listed") from error


def _evidence_ref(path: Path, rel: str) -> "EvidenceRef":
    from yakiire.market.errors import LayoutError
    from yakiire.market.evidence import MAX_EVIDENCE_BYTES, parse_evidence
    from yakiire.market.index import EvidenceRef
    from yakiire.market.safe_io import UnsafeFile, read_regular_file

    try:
        raw = read_regular_file(path, max_bytes=MAX_EVIDENCE_BYTES)
    except UnsafeFile as error:
        raise LayoutError(f"{rel!a} cannot be read: {error}") from error
    evidence = parse_evidence(raw)
    return EvidenceRef(evidence.plugin, rel, evidence.evidence_sha256)


def _evidence_refs(root: Path) -> tuple["EvidenceRef", ...]:
    """One entry for each `graduations/<plugin>/<move>.json` of the checkout."""
    from yakiire.market.errors import LayoutError
    from yakiire.market.evidence_write import GRADUATIONS_DIR

    refs: list[EvidenceRef] = []
    for folder in _listing(root / GRADUATIONS_DIR):
        if folder.is_symlink():
            raise LayoutError(f"{folder.name!a} is a link; graduation files are not read from one")
        if not folder.is_dir(follow_symlinks=False):
            continue
        for item in _listing(Path(folder.path)):
            if item.name.endswith(_EVIDENCE_SUFFIX):
                rel = f"{GRADUATIONS_DIR}/{folder.name}/{item.name}"
                refs.append(_evidence_ref(Path(item.path), rel))
    return tuple(refs)


def _head_commit(ports: "Ports") -> str:
    if ports.git is None:
        raise common.Unavailable("a git repository")
    return ports.git.rev_parse(HEAD)


def build_head_index(
    root: Path,
    cfg: "MarketConfig",
    ports: "Ports",
    *,
    source_commit: str | None = None,
    generated_at: str | None = None,
) -> "MarketIndex":
    """The index of the checkout `root`; by default it names HEAD and the time of the clock."""
    from yakiire.market.discover import discover_plugins
    from yakiire.market.index import TIMESTAMP_FORMAT, build_index
    from yakiire.market.scaffold_new import read_areas

    commit = _head_commit(ports) if source_commit is None else source_commit
    stamp = generated_at
    if stamp is None:
        stamp = ports.clock().astimezone(UTC).strftime(TIMESTAMP_FORMAT)
    return build_index(
        discover_plugins(root, cfg, ports),
        cfg,
        source_commit=commit,
        generated_at=stamp,
        evidence=_evidence_refs(root),
        areas=read_areas(root),
    )
