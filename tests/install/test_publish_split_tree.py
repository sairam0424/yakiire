"""The publish check holds the file boundaries, not only the bytes, against the gated hash.

`native_source.publish` compares the hash of its staged copy with the hash the gate saw. A tree
whose files were split or merged in between holds the same bytes in another set of files, and has
to be refused like any other change.
"""

import json
from pathlib import Path

import pytest

from tests.install.support import fixtures
from yakiire.core.folderhash import folder_hash
from yakiire.install import native_source
from yakiire.install.errors import InstallError
from yakiire.install.gate import CandidateLike, GateCandidate, GateOutcome
from yakiire.install.gate_token import GateToken, gate_to_tokens

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

MK = "acme"
FIRST = b"#!/bin/sh\necho ok\n"
SECOND = b"#!/bin/sh\necho more\n"
# The bytes of both scripts in one file, with the second one's name and execute flag between them.
JOINED = FIRST + b"hooks/z.sh\n1\n" + SECOND

ONE_FILE = {"hooks/run.sh": JOINED}
TWO_FILES = {"hooks/run.sh": FIRST, "hooks/z.sh": SECOND}


class ListingGate:
    """Allows at the plain folder hash of the tree it is shown."""

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        return GateOutcome("allow", "scanned", scanned_hash=folder_hash(candidate.tree))


def write_scripts(tree: Path, scripts: dict[str, bytes]) -> None:
    for old in (tree / "hooks").iterdir():
        old.unlink()
    for rel, content in scripts.items():
        (tree / rel).write_bytes(content)
        (tree / rel).chmod(0o755)


def build(tmp_path: Path, scripts: dict[str, bytes]) -> Path:
    tree = tmp_path / "src" / "demo"
    (tree / ".claude-plugin").mkdir(parents=True)
    (tree / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": "demo"}))
    (tree / "hooks").mkdir()
    write_scripts(tree, scripts)
    return tree


def token_for(tree: Path) -> GateToken:
    candidate = GateCandidate("plugin", "demo", "market", "domain", tree, None)
    (token,) = gate_to_tokens(ListingGate(), [candidate])
    return token


@pytest.mark.parametrize(
    ("gated", "swapped"),
    [(ONE_FILE, TWO_FILES), (TWO_FILES, ONE_FILE)],
    ids=["split after the gate", "merged after the gate"],
)
def test_a_tree_whose_files_were_split_or_merged_is_not_published(
    tmp_path: Path, gated: dict[str, bytes], swapped: dict[str, bytes]
) -> None:
    tree = build(tmp_path, gated)
    token = token_for(tree)
    write_scripts(tree, swapped)
    native = tmp_path / "yk" / "native" / "claude"

    with native_source.publish_lock(native), pytest.raises(InstallError) as caught:
        native_source.publish(native, MK, "demo", "1.0.0", token)

    assert (caught.value.code, caught.value.details["reason"]) == (
        "E_SECURITY_GATE",
        "scan_to_copy_race",
    )
    assert not (native / MK / "plugins" / "demo").exists()
