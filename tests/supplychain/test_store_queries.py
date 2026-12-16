"""S12 step 9, `scan_status_for` (S12 4.4): latest result, `fail` when revoked, None if unknown.

The latest result is the one with the latest `created_at`, not the last inserted and not the
largest id; a revoked hash (as a skill, or through one of the files recorded for it) gives `fail`
whatever the scan said; a store that cannot be read raises, it never answers "unknown".
"""

from pathlib import Path

import pytest

from tests.supplychain.gate_support import make_tree
from tests.supplychain.store_support import (
    HOUR,
    T0,
    apply_feed,
    feed_text,
    hash_of,
    make_result,
    open_home,
    record,
    skill_entry,
)
from yakiire.core.folderhash import tree_manifest


def test_the_status_is_the_one_of_the_latest_result(tmp_path: Path) -> None:
    from yakiire.supplychain.store import scan_status_for

    conn = open_home(tmp_path)
    sha = hash_of("a")
    record(conn, [make_result(folder_hash=sha, verdict="DO_NOT_INSTALL")], at_ms=T0)
    assert scan_status_for(conn, sha) == "fail"
    record(conn, [make_result(folder_hash=sha, verdict="CAUTION")], at_ms=T0 + HOUR)
    assert scan_status_for(conn, sha) == "warn"
    record(conn, [make_result(folder_hash=sha, verdict="SAFE")], at_ms=T0 + 2 * HOUR)
    assert scan_status_for(conn, sha) == "pass"


def test_latest_means_created_at_and_not_the_order_of_insertion(tmp_path: Path) -> None:
    from yakiire.supplychain.store import scan_status_for

    conn = open_home(tmp_path)
    sha = hash_of("a")
    record(conn, [make_result(folder_hash=sha, verdict="SAFE")], at_ms=T0 + HOUR)
    record(conn, [make_result(folder_hash=sha, verdict="DO_NOT_INSTALL")], at_ms=T0)

    assert scan_status_for(conn, sha) == "pass"


def test_an_unknown_hash_gives_none(tmp_path: Path) -> None:
    from yakiire.supplychain.store import scan_status_for

    conn = open_home(tmp_path)
    record(conn, [make_result(folder_hash=hash_of("a"))])

    assert scan_status_for(conn, hash_of("never scanned")) is None


def test_a_revoked_hash_gives_fail_whatever_the_scan_said(tmp_path: Path) -> None:
    from yakiire.supplychain.store import scan_status_for

    conn = open_home(tmp_path)
    sha = hash_of("a")
    record(conn, [make_result(folder_hash=sha, verdict="SAFE")])
    assert scan_status_for(conn, sha) == "pass"

    apply_feed(conn, feed_text(serial=1, entries=[skill_entry(sha)]))
    assert scan_status_for(conn, sha) == "fail"
    assert scan_status_for(conn, hash_of("other")) is None

    withdrawn = skill_entry(sha, status="withdrawn")
    apply_feed(conn, feed_text(serial=2, entries=[withdrawn]))
    assert scan_status_for(conn, sha) == "pass"


def test_a_revoked_hash_that_was_never_scanned_gives_fail(tmp_path: Path) -> None:
    from yakiire.supplychain.store import scan_status_for

    conn = open_home(tmp_path)
    sha = hash_of("never scanned")
    apply_feed(conn, feed_text(entries=[skill_entry(sha)]))

    assert scan_status_for(conn, sha) == "fail"


def test_a_revoked_file_of_the_artifact_gives_fail(tmp_path: Path) -> None:
    from tests.supplychain.store_support import FILE_SHA, entry_dict
    from yakiire.supplychain.store import scan_status_for

    conn = open_home(tmp_path)
    tree = make_tree(tmp_path / "tree")
    manifest = tree_manifest(tree.path)
    record(conn, [make_result(folder_hash=tree.sha256)], manifests={tree.sha256: manifest})
    assert scan_status_for(conn, tree.sha256) == "pass"

    revoked = entry_dict("file_sha256", {"sha256": manifest.files[0].sha256}, id="file-x")
    apply_feed(conn, feed_text(entries=[revoked]))

    assert scan_status_for(conn, tree.sha256) == "fail"
    assert manifest.files[0].sha256 != FILE_SHA


def test_a_store_that_cannot_be_read_raises_and_never_answers_unknown(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.store import scan_status_for

    conn = open_home(tmp_path)
    conn.execute("DROP TABLE sec_scan_result")
    conn.commit()
    with pytest.raises(StoreError):
        scan_status_for(conn, hash_of("a"))
    conn.close()
    with pytest.raises(StoreError):
        scan_status_for(conn, hash_of("a"))


def test_an_unknown_stored_status_raises_and_never_defaults_to_pass(tmp_path: Path) -> None:
    import sqlite3

    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.store import scan_status_for

    conn = open_home(tmp_path)
    sha = hash_of("a")
    record(conn, [make_result(folder_hash=sha)])
    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        conn.execute("UPDATE sec_scan_result SET scan_status = 'bogus'")
    conn.rollback()
    conn.execute("PRAGMA ignore_check_constraints = ON")
    conn.execute("UPDATE sec_scan_result SET scan_status = 'bogus'")
    conn.commit()
    conn.execute("PRAGMA ignore_check_constraints = OFF")

    with pytest.raises(StoreError) as caught:
        scan_status_for(conn, sha)

    assert caught.value.reason == "store_error"
    assert "unknown status" in str(caught.value)
    assert "bogus" not in str(caught.value)
