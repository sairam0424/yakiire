"""A hasher that counts: the catalog tests inject it to prove what is hashed and what is not."""

from pathlib import Path

from yakiire.core.folderhash import folder_hash


class SpyHasher:
    """Records every path it is asked about and returns the real folder hash of that path."""

    def __init__(self) -> None:
        self.calls: list[Path] = []

    def __call__(self, path: Path) -> str:
        self.calls.append(path)
        return folder_hash(path)
