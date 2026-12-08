"""The base the guards that read git compare this checkout with (IC-20, A2 to A4).

The acceptance script reads `git diff main...HEAD`: what this branch changed since it left `main`.
The guards used to name the tag `wave-a-base` instead (the state of the repository when the lanes
were forked). Once `origin/main` was merged into the branch, which the pull request does too, that
tag counts what `main` changed itself (its Windows CI job, its telemetry fix) as the branch's work.

`resolve_diff_base` therefore picks, in this order, the merge base of HEAD and

1. `origin/main`, when it resolves;
2. else `main`;
3. else the tag `wave-a-base`, when it exists;
4. else there is no base, and the callers skip, printing what was missing.

A candidate that is in the repository but shares no history with HEAD (a shallow clone) is passed
over like a missing one. After `main` has been merged into the branch the merge base is the tip of
`main`, so what `main` changed is not the branch's change. The result says which candidate it used;
the guards put `DiffBase.label` in their assertion messages.

Nothing here writes to the repository it is asked about.
"""

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.contracts.guards_b import GuardError, git

ORIGIN_MAIN: Final = "origin/main"
MAIN: Final = "main"
TAG: Final = "wave-a-base"
# (the name used in messages, the full reference that is looked up), in the order of preference.
CANDIDATES: Final = (
    (ORIGIN_MAIN, "refs/remotes/origin/main"),
    (MAIN, "refs/heads/main"),
    (TAG, "refs/tags/wave-a-base"),
)
SHA_LABEL_LENGTH: Final = 12
NO_BASE: Final = "no diff base"
SHALLOW_HINT: Final = "this is a shallow or foreign checkout"


@dataclass(frozen=True, slots=True)
class DiffBase:
    """A commit to diff from, and the candidate it came from (`source`)."""

    source: str
    sha: str

    @property
    def is_main(self) -> bool:
        """True when the base is main (the remote one or the local one), False for the tag."""
        return self.source != TAG

    @property
    def label(self) -> str:
        return f"{self.source} (merge base {self.sha[:SHA_LABEL_LENGTH]})"


@dataclass(frozen=True, slots=True)
class Resolution:
    """The base that was found, if any, and what was looked for and not found on the way."""

    base: DiffBase | None
    missing: tuple[str, ...]

    @property
    def reason(self) -> str:
        """What a skip prints: why no base was found, or what was passed over to find this one."""
        prefix = f"{NO_BASE}: " if self.base is None else ""
        return prefix + "; ".join(self.missing)


def _merge_base(repo: Path, source: str, ref: str) -> DiffBase | str:
    """The merge base of HEAD and `ref`, or the sentence that says why there is none."""
    try:
        git(repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    except GuardError:
        return f"{source} is not in this repository"
    try:
        sha = git(repo, "merge-base", ref, "HEAD").strip()
    except GuardError:
        return f"{source} and HEAD share no history"
    return DiffBase(source, sha)


def resolve_diff_base(repo: Path) -> Resolution:
    """The diff base of `repo` in the order of the module docstring; no base is not an error."""
    if shutil.which("git") is None:
        return Resolution(None, ("git is not installed",))
    try:
        git(repo, "rev-parse", "--git-dir")
    except GuardError:
        return Resolution(None, (f"{repo} is not a git repository",))
    missing: list[str] = []
    for source, ref in CANDIDATES:
        found = _merge_base(repo, source, ref)
        if isinstance(found, DiffBase):
            return Resolution(found, tuple(missing))
        missing.append(found)
    return Resolution(None, (*missing, SHALLOW_HINT))
