"""A `RemoteGit` over a bare repository on disk, for the release-to-catalog contract (CT-07).

Real git never takes a local path as a remote here (`core.proc` allows https and ssh alone), so
the push is made by hand: the missing objects are copied and each ref is written as a plain file.
The inputs pass the same validators as the real adapter. A ref that exists already never moves.
"""

import shutil
from collections.abc import Sequence
from pathlib import Path

from yakiire.market.remote_port import (
    TAG_PREFIX,
    validate_head_ref,
    validate_push_refspecs,
    validate_remote,
)


def read_ref(git_dir: Path, ref: str) -> str | None:
    """The commit a loose ref file of `git_dir` names, or None without the file."""
    path = git_dir / ref
    return path.read_text(encoding="ascii").strip() if path.is_file() else None


def _copy_missing_objects(source: Path, target: Path) -> None:
    for found in sorted((source / "objects").rglob("*")):
        wanted = target / found.relative_to(source)
        if found.is_file() and not wanted.exists():
            wanted.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(found, wanted)


class BareRemote:
    """The remote `bare`, pushed to from the repository `source`."""

    def __init__(self, bare: Path, source: Path) -> None:
        self.bare = bare
        self.pushed: tuple[str, ...] = ()
        self._source = source

    def remote_head(self, remote: str, ref: str) -> str | None:
        validate_remote(remote)
        validate_head_ref(ref)
        return read_ref(self.bare, ref)

    def push(self, remote: str, refspecs: Sequence[str]) -> None:
        validate_remote(remote)
        specs = validate_push_refspecs(refspecs)
        updates: dict[str, str] = {}
        for spec in specs:
            source, _, target = spec.partition(":")
            commit = read_ref(self._source, source) if source.startswith(TAG_PREFIX) else source
            assert commit is not None, spec
            assert read_ref(self.bare, target) is None, f"a ref would move: {target}"
            updates[target] = commit
        _copy_missing_objects(self._source, self.bare)
        for target, commit in updates.items():
            path = self.bare / target
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{commit}\n", encoding="ascii")
        self.pushed = (*self.pushed, *specs)

    def fetch(self, remote: str, refspec: str) -> None:
        raise AssertionError("a first release fetches nothing")
