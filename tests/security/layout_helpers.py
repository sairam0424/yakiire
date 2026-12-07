"""Shared helpers of the tests of the tree-level rules (`test_rules_layout*.py`).

Trees are real folders under `tmp_path`, listed, classified and hashed by the scanner's own modules,
so a finding is the one a scan gives.
"""

import hashlib
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from tests.security.rule_helpers import make_ctx
from tests.support.trees import write_tree
from yakiire.core import mcpsurfaces
from yakiire.security.classify import HEAD_BYTES, FileClass, classify
from yakiire.security.models import RawFinding, TargetKind
from yakiire.security.rules.layout import layout_findings
from yakiire.security.tree import Listing, hash_tree, list_tree

MAX_FILE: Final = 8 * 1024 * 1024
MANIFEST_LIMIT: Final = mcpsurfaces.MAX_MANIFEST_BYTES
ZIP_HEAD: Final = b"PK\x03\x04rest"
ELF_HEAD: Final = b"\x7fELF\x02\x01\x01\x00"
SKILL: Final = b"# Demo\n"


def classes_of(listing: Listing, max_file_bytes: int = MAX_FILE) -> dict[str, FileClass]:
    classes: dict[str, FileClass] = {}
    for member in listing.members:
        with Path(member.path).open("rb") as handle:
            head = handle.read(HEAD_BYTES)
        classes[member.rel] = classify(
            member.rel, head, member.size, member.executable, max_file_bytes
        )
    return classes


def scan_tree(
    root: Path,
    kind: TargetKind = "skill",
    *,
    max_file_bytes: int = MAX_FILE,
    listing: Listing | None = None,
) -> tuple[RawFinding, ...]:
    listed = list_tree(root) if listing is None else listing
    return layout_findings(
        listed,
        classes_of(listed, max_file_bytes),
        hash_tree(root).digests,
        root,
        make_ctx(kind=kind),
    )


def finding_keys(findings: tuple[RawFinding, ...]) -> list[tuple[str, str, str]]:
    return [(found.rule_id, found.file, found.note) for found in findings]


def only_rule(findings: tuple[RawFinding, ...], rule_id: str) -> list[RawFinding]:
    return [found for found in findings if found.rule_id == rule_id]


def make_tree(tmp_path: Path, files: Mapping[str, bytes]) -> Path:
    return write_tree(tmp_path / "tree", {"SKILL.md": SKILL, **files})


def sha_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
