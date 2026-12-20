"""Fakes of the three market ports that read the disk or run a scanner (test code only).

`FakeInspector`, `FakeScanner` and `FakeHasher` answer from tables the test hands them and record
what they were asked, so a test can see which tier a skill was linted at or which budget the hasher
was given. They are not product code and live here, not in `yakiire.market`. A path that is not in
the table is a mistake in the test, so it raises `KeyError` instead of inventing an answer.

`manifest_of` builds a core `TreeManifest` from file contents, for the hasher table.
"""

import hashlib
from collections.abc import Mapping
from pathlib import Path

from yakiire.core.folderhash import FileDigest, TreeManifest
from yakiire.market.models import Tier
from yakiire.market.ports import LintCounts, ScanVerdict, SkillDoc, TreeManifestLike

CLEAN_LINT = LintCounts(blocking_failures=0, nonblocking_passed=0, nonblocking_total=0, warnings=0)
SAFE_VERDICT = ScanVerdict(recommendation="SAFE", complete=True)
EMPTY_FOLDER_HASH = "0" * 64


def manifest_of(files: Mapping[str, bytes], folder_hash: str = EMPTY_FOLDER_HASH) -> TreeManifest:
    """A manifest of regular files with the given contents; sorted by path, none executable."""
    digests = tuple(
        FileDigest(
            rel=rel, size=len(data), executable=False, sha256=hashlib.sha256(data).hexdigest()
        )
        for rel, data in sorted(files.items())
    )
    return TreeManifest(
        files=digests,
        symlinks=(),
        special=(),
        total_bytes=sum(digest.size for digest in digests),
        folder_hash=folder_hash,
    )


class FakeInspector:
    """A `SkillInspector` that answers from a table of skill folders."""

    def __init__(
        self,
        docs: Mapping[Path, SkillDoc],
        counts: Mapping[tuple[Path, Tier], LintCounts] | None = None,
        default_counts: LintCounts = CLEAN_LINT,
    ) -> None:
        self._docs = dict(docs)
        self._counts = dict(counts or {})
        self._default_counts = default_counts
        self.lint_calls: list[tuple[Path, Tier]] = []

    def inspect(self, d: Path) -> SkillDoc:
        return self._docs[d]

    def lint(self, d: Path, tier: Tier) -> LintCounts:
        self.lint_calls.append((d, tier))
        return self._counts.get((d, tier), self._default_counts)


class FakeScanner:
    """A `PluginScannerPort` that answers from a table of plugin folders."""

    def __init__(
        self, verdicts: Mapping[Path, ScanVerdict], default: ScanVerdict = SAFE_VERDICT
    ) -> None:
        self._verdicts = dict(verdicts)
        self._default = default
        self.scanned: list[Path] = []

    def scan(self, d: Path) -> ScanVerdict:
        self.scanned.append(d)
        return self._verdicts.get(d, self._default)


class FakeHasher:
    """A `FolderHasherPort` that answers from a table, or raises what the table says."""

    def __init__(
        self,
        manifests: Mapping[Path, TreeManifestLike],
        raises: Mapping[Path, Exception] | None = None,
    ) -> None:
        self._manifests = dict(manifests)
        self._raises = dict(raises or {})
        self.budgets: list[int | None] = []

    def manifest(self, path: Path, *, budget_bytes: int | None = None) -> TreeManifestLike:
        self.budgets.append(budget_bytes)
        if path in self._raises:
            raise self._raises[path]
        return self._manifests[path]
