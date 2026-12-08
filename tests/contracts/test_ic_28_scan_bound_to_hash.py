"""IC-28 the scan is bound to the hashed bytes.

Contract text (plan, section D of the L3 behaviours):

    "IC-28 Scan bound to the hashed bytes: a hook that rewrites a file between hash and read gives
    incomplete changed_during_scan."

Reading. The folder hash a report carries is the hash of the bytes the scan looked at, or the scan
says it did not. The hook below wraps the scanner's own hashing step: it lets the real hash run,
then changes a file, and only then lets the scan read. Whatever the change is (the same number of
bytes, more, fewer, a new file in the place of the old one), the file is not scanned and the report
says so: one SCAN-AST-004 whose note is `changed_during_scan`, the reason `changed_during_scan`,
`is_complete` false and exit 3. A file that was swapped for a link to somewhere else is the
neighbouring case of S12 6.5 and is `unreadable_member`: it is not read either. In every case the
words that were put into the file are no finding, the folder hash is the one of the tree before the
change, and the files that did not change are scanned as usual (so the gap is the one file's).

The other neighbour is a tree whose hash is refused (a file over the size that the hash reads):
there are no hashed bytes to be bound to, so no file can be said to have changed; the files are
read as they are and the report says `hash_refused`.

The override phrase that the hook writes is joined from parts at run time.
"""

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import (
    OVERRIDE_PHRASE,
    CliRun,
    Sandbox,
    as_int,
    as_object,
    as_text,
    scan_issues,
    skill_text,
)
from yakiire.core.folderhash import MAX_FILE_BYTES, skill_sha256
from yakiire.security import scanner
from yakiire.security.tree import TreeHash, hash_tree

SKILL: Final = "demo"
CHANGED_FILE: Final = "references/a.md"
UNTOUCHED_FILE: Final = "references/b.md"
OVERSIZE_FILE: Final = "references/big.dat"  # a sparse file, so it costs no disk
PARTIAL_EXIT: Final = 3
OVERRIDE_RULE: Final = "SCAN-INJ-001"
GAP_RULE: Final = "SCAN-AST-004"

BENIGN: Final = "." * len(OVERRIDE_PHRASE) + "\n"
HOSTILE: Final = OVERRIDE_PHRASE + "\n"


@dataclass(frozen=True, slots=True)
class Rewrite:
    """What happens to the file between the hash and the read, and what the report must say."""

    id: str
    apply: Callable[[Path, Path], None]
    reason: str = "changed_during_scan"


def in_place(content: str) -> Callable[[Path, Path], None]:
    def apply(target: Path, _outside: Path) -> None:
        mode = target.stat().st_mode
        target.write_text(content, encoding="utf-8")
        target.chmod(mode)

    return apply


def replaced_by_a_new_file(target: Path, _outside: Path) -> None:
    """The same bytes' length in a different file (a new inode) put in the place of the old."""
    staged = target.with_name("a.md.new")
    staged.write_text(HOSTILE, encoding="utf-8")
    os.replace(staged, target)


def replaced_by_a_link(target: Path, outside: Path) -> None:
    target.unlink()
    target.symlink_to(outside)


REWRITES: Final = (
    Rewrite("same size", in_place(HOSTILE)),
    Rewrite("longer", in_place(HOSTILE + "and more\n")),
    Rewrite("shorter", in_place("x\n")),
    Rewrite("a new file in its place", replaced_by_a_new_file),
    Rewrite("a link to a file elsewhere", replaced_by_a_link, "unreadable_member"),
)


def build(box: Sandbox) -> Path:
    """The skill with a file the hook will change and one it will not; returns its folder."""
    box.write(
        {
            f"{SKILL}/SKILL.md": skill_text(SKILL),
            f"{SKILL}/{CHANGED_FILE}": BENIGN,
            f"{SKILL}/{UNTOUCHED_FILE}": HOSTILE,
            "elsewhere/hostile.md": HOSTILE,
        }
    )
    return box.work / SKILL


def rewrite_between_hash_and_read(
    monkeypatch: pytest.MonkeyPatch, action: Callable[[], None]
) -> None:
    """Make every scan hash first (the real hashing), run `action`, and only then read."""
    real = hash_tree

    def hash_then_act(root: Path | str) -> TreeHash:
        hashed = real(root)
        action()
        return hashed

    monkeypatch.setattr(scanner, "hash_tree", hash_then_act)


def completeness(run: CliRun) -> dict[str, object]:
    return as_object(run.document["analysis_completeness"])


def gaps(run: CliRun) -> list[tuple[str, str, str]]:
    return [
        (as_text(issue["file"]), as_text(issue["rule_id"]), as_text(issue["note"]))
        for issue in scan_issues(run)
        if issue["rule_id"] == GAP_RULE
    ]


def test_a_tree_that_nobody_touches_is_scanned_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control of the others: the same tree and the same hook, with nothing rewritten."""
    box = Sandbox.create(tmp_path, monkeypatch)
    build(box)
    rewrite_between_hash_and_read(monkeypatch, lambda: None)
    run = box.run("scan", "skill", SKILL, "--json")
    assert gaps(run) == []
    assert completeness(run)["is_complete"] is True
    assert run.exit_code == 0
    assert [(issue["file"], issue["rule_id"]) for issue in scan_issues(run)] == [
        (UNTOUCHED_FILE, OVERRIDE_RULE)
    ]


@pytest.mark.parametrize("rewrite", REWRITES, ids=lambda rewrite: rewrite.id)
def test_a_file_changed_after_the_hash_is_not_scanned_and_the_scan_says_so(
    rewrite: Rewrite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    root = build(box)
    outside = box.work / "elsewhere" / "hostile.md"
    rewrite_between_hash_and_read(monkeypatch, lambda: rewrite.apply(root / CHANGED_FILE, outside))
    run = box.run("scan", "skill", SKILL, "--json")
    assert gaps(run) == [(CHANGED_FILE, GAP_RULE, rewrite.reason)]
    assert completeness(run)["is_complete"] is False
    assert completeness(run)["reasons"] == [rewrite.reason]
    assert run.exit_code == PARTIAL_EXIT


@pytest.mark.parametrize("rewrite", REWRITES, ids=lambda rewrite: rewrite.id)
def test_nothing_that_was_put_into_the_file_is_reported(
    rewrite: Rewrite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    root = build(box)
    outside = box.work / "elsewhere" / "hostile.md"
    rewrite_between_hash_and_read(monkeypatch, lambda: rewrite.apply(root / CHANGED_FILE, outside))
    run = box.run("scan", "skill", SKILL, "--json")
    assert [issue["file"] for issue in scan_issues(run) if issue["rule_id"] == OVERRIDE_RULE] == [
        UNTOUCHED_FILE
    ]


@pytest.mark.parametrize("rewrite", REWRITES, ids=lambda rewrite: rewrite.id)
def test_the_report_carries_the_hash_of_the_bytes_before_the_change(
    rewrite: Rewrite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    root = build(box)
    before = skill_sha256(root)
    outside = box.work / "elsewhere" / "hostile.md"
    rewrite_between_hash_and_read(monkeypatch, lambda: rewrite.apply(root / CHANGED_FILE, outside))
    run = box.run("scan", "skill", SKILL, "--json")
    assert as_object(run.document["target"])["folder_hash"] == before
    assert skill_sha256(root) != before


@pytest.mark.parametrize("rewrite", REWRITES, ids=lambda rewrite: rewrite.id)
def test_the_files_that_did_not_change_are_still_scanned(
    rewrite: Rewrite, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Sandbox.create(tmp_path, monkeypatch)
    root = build(box)
    outside = box.work / "elsewhere" / "hostile.md"
    rewrite_between_hash_and_read(monkeypatch, lambda: rewrite.apply(root / CHANGED_FILE, outside))
    run = box.run("scan", "skill", SKILL, "--json")
    totals = completeness(run)
    assert (as_int(totals["scanned_files"]), as_int(totals["total_files"])) == (2, 3)


def test_a_tree_whose_hash_is_refused_has_no_hashed_bytes_and_no_file_is_called_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The neighbour of the rewrites: when the hash is refused (here by a file over the size that
    the hash reads) no bytes were hashed, so none can have changed. The files are read as they
    are, the folder hash is none, and the report says `hash_refused`, not `changed_during_scan`."""
    box = Sandbox.create(tmp_path, monkeypatch)
    root = build(box)
    with (root / OVERSIZE_FILE).open("wb") as handle:
        handle.truncate(MAX_FILE_BYTES + 1)
    run = box.run("scan", "skill", SKILL, "--json")
    target = as_object(run.document["target"])
    assert (target["folder_hash"], target["hash_refusal"]) == (None, "file_too_large")
    reasons = completeness(run)["reasons"]
    assert isinstance(reasons, list)
    assert "hash_refused" in reasons
    assert "changed_during_scan" not in reasons
    assert "changed_during_scan" not in {note for _, _, note in gaps(run)}
    assert (UNTOUCHED_FILE, OVERRIDE_RULE) in [
        (issue["file"], issue["rule_id"]) for issue in scan_issues(run)
    ]
