"""The ports of the marketplace: what discovery, the gates and the checks ask of yakiire.

This module is pure. It defines value types and `Protocol` classes and nothing that runs: the real
adapters (`CoreFolderHasher` in `discover`, the lint and scan adapters in `signal_adapters`) and the
fakes of the tests satisfy these shapes, so the logic of the market is written once against the
ports and tested without a disk, a scanner or a clock of its own.

- `FolderHasherPort.manifest(path, *, budget_bytes=None)` returns something shaped like the core
  `TreeManifest`; `TreeManifestLike` and `FileDigestLike` name the attributes that are read, so
  the market never imports the core record to describe it.
- `SkillInspector.lint(d, tier)` takes the tier of the plugin that owns the skill. This deviates
  from the spec signature on purpose (OD-W2-27): a plugin is linted at its own tier, not at one
  tier chosen by the caller.
- `ScanVerdict` and `LintCounts` are the market's own value types, not the security package's
  `ScanSummary` nor the lint package's report, so that the ports do not drag those packages in.
- `Ports` bundles the five inputs of an operation. The github and claude ports of milestone M2 are
  added as fields with a default, after `clock`, so no existing caller changes.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final, Literal, Protocol, get_args, runtime_checkable

from yakiire.market.git_port import GitRunner
from yakiire.market.models import Tier

__all__ = [
    "RECOMMENDATIONS",
    "FileDigestLike",
    "FolderHasherPort",
    "LintCounts",
    "PluginScannerPort",
    "Ports",
    "ScanRecommendation",
    "ScanVerdict",
    "SkillDoc",
    "SkillInspector",
    "TreeManifestLike",
]

ScanRecommendation = Literal["SAFE", "CAUTION", "DO_NOT_INSTALL"]
RECOMMENDATIONS: Final[tuple[str, ...]] = get_args(ScanRecommendation)


@dataclass(frozen=True, slots=True)
class SkillDoc:
    """What the market reads of one skill: its listing fields and the length of its SKILL.md."""

    name: str
    description: str
    when_to_use: str | None
    lines: int


@dataclass(frozen=True, slots=True)
class LintCounts:
    """The summary of one skill lint at one tier: what the gates and the checks read."""

    blocking_failures: int
    nonblocking_passed: int
    nonblocking_total: int
    warnings: int


@dataclass(frozen=True, slots=True)
class ScanVerdict:
    """The outcome of the security scan of one plugin folder."""

    recommendation: ScanRecommendation
    complete: bool

    def __post_init__(self) -> None:
        if self.recommendation not in RECOMMENDATIONS:
            raise ValueError("ScanVerdict.recommendation is not one of RECOMMENDATIONS")


@runtime_checkable
class FileDigestLike(Protocol):
    """One file of a hashed tree; the attributes of the core `FileDigest`."""

    @property
    def rel(self) -> str:
        """The posix path relative to the hashed folder."""
        ...

    @property
    def size(self) -> int:
        """The size in bytes."""
        ...

    @property
    def executable(self) -> bool:
        """Whether the owner execute bit is set."""
        ...

    @property
    def sha256(self) -> str:
        """The content digest, 64 lowercase hex characters without a prefix."""
        ...


@runtime_checkable
class TreeManifestLike(Protocol):
    """A hashed tree; the attributes of the core `TreeManifest`."""

    @property
    def files(self) -> tuple[FileDigestLike, ...]:
        """The regular files, in the order the hash uses."""
        ...

    @property
    def symlinks(self) -> tuple[str, ...]:
        """The relative paths of the symbolic links that were skipped."""
        ...

    @property
    def special(self) -> tuple[str, ...]:
        """The relative paths of the special files that were skipped."""
        ...

    @property
    def total_bytes(self) -> int:
        """The sum of the sizes of the regular files."""
        ...

    @property
    def folder_hash(self) -> str:
        """The folder hash, 64 lowercase hex characters without a prefix."""
        ...


@runtime_checkable
class FolderHasherPort(Protocol):
    """The folder hasher: a manifest of a folder, refused (`HashRefused`) when over a limit."""

    def manifest(self, path: Path, *, budget_bytes: int | None = None) -> TreeManifestLike:
        """Hash `path`; `budget_bytes` lowers the total size the hasher accepts."""
        ...


@runtime_checkable
class SkillInspector(Protocol):
    """Reads and lints one skill folder."""

    def inspect(self, d: Path) -> SkillDoc:
        """The listing fields and the line count of the skill folder `d`."""
        ...

    def lint(self, d: Path, tier: Tier) -> LintCounts:
        """The lint summary of the skill folder `d` at `tier`, the tier of its own plugin."""
        ...


@runtime_checkable
class PluginScannerPort(Protocol):
    """The security scan of one plugin folder."""

    def scan(self, d: Path) -> ScanVerdict:
        """Scan the plugin folder `d`."""
        ...


@dataclass(frozen=True, slots=True)
class Ports:
    """The inputs of a market operation; `git` is None where an operation needs no repository."""

    hasher: FolderHasherPort
    inspector: SkillInspector
    scanner: PluginScannerPort
    git: GitRunner | None
    clock: Callable[[], datetime]
