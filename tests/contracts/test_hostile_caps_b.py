"""HT-19 proves that both size caps ended the run, and the matrix says which (A-2, S12 H10).

Contract text (plan, hostile matrix of the L3 tests, and S12):

    "HT-19 zip, gzip, ELF, Mach-O, .pyc, tar magic, 20 MiB+1 file"

    "(2) classify; known-bad counts as scanned (AST-002), allowed assets are not inspected, size >
    8 MiB -> AST-004 file_too_large without reading." (S12 5.2)

    "(1) ... tree_manifest for folder_hash (HashRefused -> hash_refusal set, folder_hash null,
    reason hash_refused, incomplete, scanning continues from the own listing)." (S12 5.2)

    "H10 ... one file of 20 MiB + 1 ... `HashRefused` with ... `file_too_large`." (S12)

Reading. The one file of 20 MiB + 1 byte is refused by two caps on their own: the 8 MiB per-file cap
of the scan (AST-004, the reason `file_too_large`: the file is never read) and the 20 MiB per-file
cap of the folder hash (no hash, the reason `hash_refused`). A case that asked only for "an
incomplete scan, exit 1 or 3" stayed green when either cap was gone: with the scan cap gone the
zero-filled file was read whole (`contains_nul`) and with the hash cap gone the hash was made, and
the archives and binaries of the same tree kept the scan incomplete and in the failing band all the
same. The case now names both reasons, in the order of the report, and the refused hash, so each
cap alone can turn it red.
"""

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from tests.contracts.hostile_checks_b import Arena, TimedRun, judge
from tests.contracts.hostile_trees_b import case_by_id
from tests.support.adversarial import CliResult

MIB = 1024 * 1024
BOTH_CAPS = ("file_too_large", "hash_refused")
HASH_OF_THE_TREE = "a" * 64


def run_of(code: int, stdout: str) -> TimedRun:
    return TimedRun(args=("x",), result=CliResult(code, stdout, ""), seconds=0.0)


def ht19_report(reasons: Sequence[str], folder_hash: str | None, hash_refusal: str | None) -> str:
    """The report of a scan of the tree of HT-19, with the issues its row asks for."""
    issues = [
        {"rule_id": rule, "file": file} for rule, file in case_by_id("HT-19").expect.scan_files
    ]
    return json.dumps(
        {
            "analysis_completeness": {"is_complete": False, "reasons": list(reasons)},
            "risk_assessment": {"recommendation": "DO_NOT_INSTALL"},
            "issues": issues,
            "target": {"folder_hash": folder_hash, "hash_refusal": hash_refusal},
        }
    )


def judged(report: str) -> list[str]:
    return judge("scan-json", run_of(1, report), case_by_id("HT-19").expect)


def test_ht_19_names_both_caps_as_the_reasons_and_asks_for_the_refused_hash() -> None:
    expect = case_by_id("HT-19").expect
    assert expect.scan_reasons == BOTH_CAPS
    assert expect.hash_refused
    assert expect.incomplete_scan


def test_ht_19_accepts_the_report_that_both_caps_give() -> None:
    assert judged(ht19_report(BOTH_CAPS, None, "file_too_large")) == []


def test_ht_19_rejects_a_scan_that_read_the_file_whole_because_the_scan_cap_is_gone() -> None:
    report = ht19_report(["contains_nul", "hash_refused"], None, "file_too_large")
    problems = judged(report)
    assert problems != []
    assert "file_too_large" in " ".join(problems)


def test_ht_19_rejects_a_hash_that_was_made_because_the_hash_cap_is_gone() -> None:
    problems = judged(ht19_report(["file_too_large"], HASH_OF_THE_TREE, None))
    assert problems != []
    assert "hash" in " ".join(problems)


def test_ht_19_rejects_a_missing_reason_even_when_the_hash_is_refused() -> None:
    assert judged(ht19_report(["file_too_large"], None, "file_too_large")) != []
    assert judged(ht19_report(["hash_refused"], None, "file_too_large")) != []


def test_ht_19_rejects_a_hash_that_is_made_although_the_reasons_say_it_was_refused() -> None:
    assert judged(ht19_report(BOTH_CAPS, HASH_OF_THE_TREE, None)) != []


def test_ht_19_holds_one_file_one_byte_over_the_cap_of_the_hash(tmp_path: Path) -> None:
    built = case_by_id("HT-19").build(Arena.create(tmp_path))
    if built.skip_reason is not None:
        pytest.skip(built.skip_reason)
    assert (built.root / "references" / "huge.bin").stat().st_size == 20 * MIB + 1
