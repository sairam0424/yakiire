"""The FsJail audit sink: every write the installer reports lands here; the session fails at
teardown when any write resolved outside the temp tree (the jail itself comes with step 7)."""

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(slots=True)
class WriteAudit:
    """Records written paths (a recorder is mutable by nature); `outside()` is the verdict."""

    root: Path
    _writes: list[Path] = field(default_factory=list)

    def record(self, path: str | os.PathLike[str]) -> None:
        self._writes.append(Path(os.path.realpath(path)))

    def writes(self) -> tuple[Path, ...]:
        return tuple(self._writes)

    def outside(self) -> tuple[Path, ...]:
        return tuple(path for path in self._writes if not path.is_relative_to(self.root))
