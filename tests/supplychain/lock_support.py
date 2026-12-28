"""Builders shared by the skills.lock tests of S12 step 6.

The code under test is imported inside the builders and the test bodies, never at the top of a
file, so that each test fails on its own while a module is absent. `golden_object` and
`golden_text` are the tests' own restatement of the lock format of S12 4.2 in plain JSON: they share
no code with `yakiire.supplychain.lockfile`.

The one-entry lock of S12 6.4 is pinned here at the bytes the code writes: 842 bytes, the size the
spec states, with a sha256 that is not the spec's (`tests/contracts/w2_pins.py` documents the spec's
digests; correcting the spec is an owner action).
"""

import contextlib
import json
import os
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from tests.contracts.w2_pins import BASIC_FOLDER_HASH

if TYPE_CHECKING:
    from yakiire.supplychain.lockfile import LockEntry, Lockfile
    from yakiire.supplychain.views import RevocationHit

BASIC_KEY: Final = "skill:basic@local"
GOLDEN_BYTES: Final = 842
GOLDEN_SHA256: Final = "cebfcd6e3c2fda95c6cebf899cc60dccf1c40df954c2de4aac44ad60df61248b"
SENTINEL: Final = "SENTINEL-" + "7f3a91c2"
HEX_A: Final = "a" * 64
HEX_B: Final = "b" * 64
HEX_C: Final = "c" * 64


def golden_object() -> dict[str, Any]:
    """The one-entry lock of S12 6.4 as JSON-shaped data, built from the spec text."""
    entry: dict[str, Any] = {
        "approved_at_tier": "external",
        "external_urls": [],
        "file_count": 3,
        "folder_hash": f"sha256:{BASIC_FOLDER_HASH}",
        "has_scripts": True,
        "kind": "skill",
        "name": "basic",
        "origin": "local",
        "provenance": {"basis": "tofu", "level": 0},
        "risk_class": "R2",
        "scan": {
            "complete": True,
            "mode": "static",
            "recommendation": "SAFE",
            "ruleset_version": "1.0.0",
            "tool": "yakiire-scan",
            "version": "1.0.0",
        },
        "source": {"path": "skills/basic", "type": "path"},
        "tier": "external",
        "total_bytes": 49,
    }
    return {
        "entries": {BASIC_KEY: entry},
        "hashAlgorithm": "yakiire-tree-sha256-v2",
        "lockVersion": 1,
    }


def golden_text() -> str:
    return json.dumps(golden_object(), sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def basic_entry(**changes: Any) -> "LockEntry":
    """The entry of the golden, with `changes` applied (a dataclass `replace`)."""
    from yakiire.supplychain.lockfile import LockEntry, LockProvenance, LockScan, LockSource

    entry = LockEntry(
        kind="skill",
        name="basic",
        origin="local",
        tier="external",
        approved_at_tier="external",
        folder_hash=BASIC_FOLDER_HASH,
        file_count=3,
        total_bytes=49,
        has_scripts=True,
        external_urls=(),
        risk_class="R2",
        scan=LockScan(
            tool="yakiire-scan",
            version="1.0.0",
            ruleset_version="1.0.0",
            mode="static",
            recommendation="SAFE",
            complete=True,
        ),
        provenance=LockProvenance(level=0, basis="tofu"),
        source=LockSource(type="path", path="skills/basic"),
    )
    return replace(entry, **changes) if changes else entry


def lock_of(*entries: "LockEntry") -> "Lockfile":
    from yakiire.supplychain.lockfile import Lockfile, with_entry

    lock = Lockfile()
    for entry in entries:
        lock = with_entry(lock, entry.key, entry)
    return lock


def make_tree(root: Path, files: Mapping[str, str]) -> Path:
    """Write `files` (relative name to text) under `root`, every file mode 0644."""
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        target.chmod(0o644)
    return root


@contextlib.contextmanager
def umask(value: int) -> Iterator[None]:
    """Run the body under a process umask, restoring the old one."""
    old = os.umask(value)
    try:
        yield
    finally:
        os.umask(old)


@dataclass(slots=True)
class FakeRevocations:
    """A `RevocationView` that reports the given hashes (or names) as revoked and records calls."""

    skill_hashes: Collection[str] = ()
    names: Collection[str] = ()
    age: float | None = 1.0
    calls: list[dict[str, Any]] = field(default_factory=list)

    @property
    def feed_age_hours(self) -> float | None:
        return self.age

    def is_revoked(
        self,
        *,
        skill_sha256: str | None,
        file_sha256s: Collection[str],
        name: str | None,
        asset_kind: str | None,
        origin: str | None,
        identity: str | None,
    ) -> "RevocationHit | None":
        from yakiire.supplychain.views import RevocationHit

        self.calls.append(
            {
                "skill_sha256": skill_sha256,
                "file_sha256s": tuple(file_sha256s),
                "name": name,
                "asset_kind": asset_kind,
                "origin": origin,
                "identity": identity,
            }
        )
        if skill_sha256 is not None and skill_sha256 in self.skill_hashes:
            return RevocationHit("skill_sha256", skill_sha256, None, "local", None, None)
        if name is not None and name in self.names:
            return RevocationHit("name", name, asset_kind, "local", None, None)
        return None
