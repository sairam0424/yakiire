"""FakeLockVerifier: the four cases of AT-S03-28 against `skills.lock` (checked against S12's
real signature in plan step 22). The lock binds the SOURCE hash, never the installed one."""

from collections.abc import Mapping
from dataclasses import dataclass

from yakiire.install.seam import LockStatus

HEALME_LOCK_KEY = "skill:healme@acme"


@dataclass(frozen=True, slots=True)
class FakeLockVerifier:
    """`entries` maps a lock key to the hash it records; `file_present` False means no file."""

    entries: Mapping[str, str]
    file_present: bool = True

    def check(self, skill_key: str, source_sha256: str) -> LockStatus:
        if not self.file_present:
            return "absent"
        recorded = self.entries.get(skill_key)
        if recorded is None:
            return "unlocked"
        return "match" if recorded == source_sha256 else "mismatch"


def at_28_cases(
    source_sha256: str, installed_sha256: str
) -> dict[str, tuple[FakeLockVerifier, LockStatus]]:
    """Cases (a) to (d) of AT-S03-28, each with the status `check` must give for the source."""
    return {
        "a_source_hash": (FakeLockVerifier({HEALME_LOCK_KEY: source_sha256}), "match"),
        "b_installed_hash": (FakeLockVerifier({HEALME_LOCK_KEY: installed_sha256}), "mismatch"),
        "c_entry_deleted": (FakeLockVerifier({"skill:other@acme": "0" * 64}), "unlocked"),
        "d_no_file": (FakeLockVerifier({}, file_present=False), "absent"),
    }
