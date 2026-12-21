"""The real adapters behind the lint and scan ports, and the signals they fill (impure).

This is the one module of the market that runs the S01 lint engine and the S12 plugin scanner, and
reads a SKILL.md from the disk for its size. Its imports are the `signal_adapters` row of the
import table of `tests/market/test_stdlib_only.py`.

- `StageOneInspector` is the `SkillInspector.inspect` side: the listing fields come from
  `read_stage1` (the prefix of SKILL.md, never the body) and the line count is streamed from the
  bytes in 64 KiB chunks, so a body of any size or any encoding is measured, not decoded.
- `CoreSkillInspector` is both sides in one class, the real `SkillInspector` of the ports.
- `CoreLintInspector` is the `SkillInspector.lint` side: it runs the shipped S01 rules on one skill
  folder at the tier of the plugin that owns it (OD-W2-27 A), with the validation by the claude
  binary off, and keeps the four counts the gates read.
- `CoreScanner` wraps `PluginScanner`; `scanner_verdict` is the explicit table from the security
  recommendation to the market's own `ScanVerdict`.
- `LintSignalAdapter` and `ScanSignalAdapter` build the `lint` and `scan` parts of `GateEvidence`
  from skill folders and a plugin folder. Nothing else of the evidence is produced here: usage,
  retention, errors, teams, eval runs, ablation and the provenance level (0 until S12 supplies it)
  stay with `NullSignalSource`, which raises `SignalsUnavailable`.

PROPOSAL: a skill folder whose frontmatter cannot be read still gets an inspection (the folder
name, an empty description) as discovery gives it, because the lint reports that problem; a folder
with no readable SKILL.md, a lint that does not yield exactly one result and a scan that cannot run
are `MarketError`.
"""

import os
import stat
from collections.abc import Iterator, Mapping, Sequence
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Final, Protocol

from yakiire.core.folderhash import MAX_FILE_BYTES
from yakiire.core.lint.engine import lint_paths
from yakiire.core.lint.models import LintContext
from yakiire.core.skillfmt.constants import Tier as LintTier
from yakiire.core.skillfmt.errors import SkillIOError, UsageError
from yakiire.core.skillfmt.parser import SKILL_MD, read_stage1
from yakiire.market.errors import MarketError
from yakiire.market.gate_models import LintEvidence, ScanEvidence
from yakiire.market.listing import count_lines_chunks
from yakiire.market.models import Tier
from yakiire.market.ports import (
    LintCounts,
    PluginScannerPort,
    ScanRecommendation,
    ScanVerdict,
    SkillDoc,
    SkillInspector,
)
from yakiire.security import PluginScanner, SecurityError

__all__ = [
    "CoreLintInspector",
    "CoreScanner",
    "CoreSkillInspector",
    "LintSignalAdapter",
    "ScanSignalAdapter",
    "StageOneInspector",
    "scanner_verdict",
]

_CHUNK_BYTES: Final = 64 * 1024
_OPEN_FLAGS: Final = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NONBLOCK", 0)
)

# The market tier values and the lint tier names are the same three words; the table is explicit
# so that a rename on either side breaks here and not in a silent mismatch.
_LINT_TIER: Final[Mapping[Tier, LintTier]] = MappingProxyType(
    {Tier.ALWAYS_ON: "always-on", Tier.CORE: "core", Tier.DOMAIN: "domain"}
)

# The recommendation of the scanner (its enum name or its value) to the verdict of the market.
_VERDICTS: Final[Mapping[str, ScanRecommendation]] = MappingProxyType(
    {"SAFE": "SAFE", "CAUTION": "CAUTION", "DO_NOT_INSTALL": "DO_NOT_INSTALL"}
)


class _ScanResultLike(Protocol):
    """What `scanner_verdict` reads of a scan result: the `PluginScanResult` attributes."""

    @property
    def recommendation(self) -> object:
        """The recommendation: an enum member or its text; anything else is refused."""
        ...

    @property
    def is_complete(self) -> bool:
        """Whether the scan read everything."""
        ...


def _chunks(fd: int, max_bytes: int) -> Iterator[bytes]:
    """Up to `max_bytes` of the open file, in chunks of at most 64 KiB."""
    remaining = max_bytes
    while remaining > 0:
        chunk = os.read(fd, min(_CHUNK_BYTES, remaining))
        if not chunk:
            return
        remaining -= len(chunk)
        yield chunk


def _skill_lines(skill_md: Path) -> int:
    """The line count of SKILL.md streamed as bytes; a link, a pipe or a huge file is refused."""
    fd = os.open(skill_md, _OPEN_FLAGS)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise MarketError(f"{SKILL_MD} of {skill_md.parent} is not a regular file")
        if info.st_size > MAX_FILE_BYTES:
            raise MarketError(f"{SKILL_MD} of {skill_md.parent} is larger than the file limit")
        return count_lines_chunks(_chunks(fd, info.st_size))
    finally:
        os.close(fd)


class StageOneInspector:
    """Reads the listing fields and the line count of a skill folder without decoding its body."""

    def inspect(self, d: Path) -> SkillDoc:
        """The `SkillDoc` of the skill folder `d`; `MarketError` when SKILL.md cannot be read."""
        try:
            stage1 = read_stage1(d)
            lines = _skill_lines(d / SKILL_MD)
        except (OSError, SkillIOError) as error:
            raise MarketError(f"cannot read {SKILL_MD} of {d}") from error
        return SkillDoc(
            name=stage1.name or d.name,
            description=stage1.description or "",
            when_to_use=stage1.when_to_use,
            lines=lines,
        )


class CoreLintInspector:
    """Lints a skill folder with the S01 rules at the tier of the plugin that owns it."""

    def lint(self, d: Path, tier: Tier) -> LintCounts:
        """The counts of the one skill result of `lint_paths([d])` at `tier`.

        The claude validation is off (its default) and no sink is given, so the run reads the
        folder and nothing else. A folder that does not give exactly one result, as a plugin root
        does, is a `MarketError`.
        """
        context = LintContext(tier=_LINT_TIER[tier])
        try:
            report = lint_paths([d], context)
        except (OSError, SkillIOError, UsageError) as error:
            raise MarketError(f"cannot lint the skill folder {d}") from error
        if len(report.skills) != 1:
            raise MarketError(f"the lint of {d} gave {len(report.skills)} results, not one skill")
        summary = report.skills[0].summary
        return LintCounts(
            blocking_failures=summary.blocking,
            nonblocking_passed=summary.nonblocking_passed,
            nonblocking_total=summary.nonblocking_applicable,
            warnings=summary.warnings,
        )


class CoreSkillInspector(StageOneInspector, CoreLintInspector):
    """The real `SkillInspector`: `inspect` of the first class and `lint` of the second."""


def scanner_verdict(result: _ScanResultLike) -> ScanVerdict:
    """The market's verdict of a plugin scan result; an unknown recommendation is a `MarketError`.

    The recommendation is read by the name of the enum member or, for a plain string, by its text,
    through the explicit table `_VERDICTS`; the scan is complete only when the scanner says so.
    """
    raw = result.recommendation
    key = raw.name if isinstance(raw, Enum) else raw
    recommendation = _VERDICTS.get(key) if isinstance(key, str) else None
    if recommendation is None:
        raise MarketError("the plugin scan gave a recommendation that is not known")
    return ScanVerdict(recommendation=recommendation, complete=result.is_complete is True)


class CoreScanner:
    """The real `PluginScannerPort`: the S12 plugin scanner, answered as a `ScanVerdict`."""

    def scan(self, d: Path) -> ScanVerdict:
        """Scan the plugin folder `d`; a scan that cannot run is a `MarketError`."""
        try:
            result = PluginScanner().scan(d)
        except SecurityError as error:
            raise MarketError(f"cannot scan the plugin folder {d}") from error
        return scanner_verdict(result)


class LintSignalAdapter:
    """Fills `GateEvidence.lint` from the skill folders of a plugin."""

    def __init__(self, inspector: SkillInspector | None = None) -> None:
        self._inspector = inspector if inspector is not None else CoreSkillInspector()

    def lint_evidence(self, skill_dirs: Sequence[Path], tier: Tier) -> LintEvidence:
        """The counts of every skill folder at `tier`, added up; no folder is no failure."""
        counts = [self._inspector.lint(skill_dir, tier) for skill_dir in skill_dirs]
        return LintEvidence(
            blocking_failures=sum(item.blocking_failures for item in counts),
            nonblocking_passed=sum(item.nonblocking_passed for item in counts),
            nonblocking_total=sum(item.nonblocking_total for item in counts),
        )


class ScanSignalAdapter:
    """Fills `GateEvidence.scan` from the scan of a plugin folder."""

    def __init__(self, scanner: PluginScannerPort | None = None) -> None:
        self._scanner = scanner if scanner is not None else CoreScanner()

    def scan_evidence(self, plugin_dir: Path) -> ScanEvidence:
        """The verdict and the completeness of the scan of `plugin_dir`, unchanged."""
        verdict = self._scanner.scan(plugin_dir)
        return ScanEvidence(recommendation=verdict.recommendation, complete=verdict.complete)
