"""S12 step 9, privacy (completes F10): a token reaches no column, no payload and no stderr.

A `ghp_` token assembled at test time sits in a finding note, in an excerpt, in a file name, in a
target name and in a URL of the features; the store must write none of it, in any `sec_*` column
or in the bytes of the database file and its `-wal`, `-shm` and `-journal` siblings. The same
holds for a real scan of a tree whose SKILL.md and script hold the token. `sec_finding.excerpt` is
`<redacted>` for SCAN-SECRET-001 and at most 80 characters for every row; the CHECK constraints
are exercised directly so that the code is shown never to trip them.
"""

import sqlite3
from pathlib import Path

import pytest

from tests.supplychain.gate_support import SKILL_MD, make_tree
from tests.supplychain.store_support import (
    TOKEN,
    db_file,
    dump_all,
    make_finding,
    make_result,
    open_home,
    record,
    stored_bytes,
    table,
)


def _assert_clean(conn: sqlite3.Connection, tmp_path: Path) -> None:
    assert TOKEN not in dump_all(conn)
    assert TOKEN.encode() not in stored_bytes(db_file(tmp_path))


def test_a_token_in_any_text_reaches_no_column_and_no_file(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    findings = (
        make_finding(
            excerpt=f"export K={TOKEN}", note=f"saw {TOKEN} here", file=f"scripts/{TOKEN}.sh"
        ),
        make_finding(rule_id="SCAN-SECRET-001", excerpt=f"K={TOKEN}", line=3),
        make_finding(excerpt="x " * 150, line=4),
    )
    result = make_result(
        name=f"demo-{TOKEN}",
        path=f"/work/{TOKEN}/demo",
        findings=findings,
        external_urls=(f"host.example/?k={TOKEN}",),
    )

    record(conn, [result])

    _assert_clean(conn, tmp_path)
    stored = table(conn, "sec_finding")
    assert "<redacted>" in stored[0]["excerpt"]
    assert "<redacted>" in stored[0]["note"]
    assert stored[1]["excerpt"] == "<redacted>"
    assert stored[2]["excerpt"] == ("x " * 150)[:80]
    assert all(len(row["excerpt"]) <= 80 for row in stored)
    assert table(conn, "sec_scan_result")[0]["target_path_label"] == "/work/<redacted>/demo"


def test_a_real_scan_of_a_tree_with_a_token_leaves_none_of_it(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    from yakiire.security.scanner import scan_skill

    conn = open_home(tmp_path)
    tree = make_tree(
        tmp_path / "tree",
        {"SKILL.md": SKILL_MD + f"token {TOKEN}\n", "scripts/run.sh": f"export X={TOKEN}\n"},
    )

    result = scan_skill(tree.path)
    record(conn, [result])

    _assert_clean(conn, tmp_path)
    seen = capfd.readouterr()
    assert TOKEN not in seen.out + seen.err
    stored = table(conn, "sec_finding")
    secrets = [row for row in stored if row["rule_id"] == "SCAN-SECRET-001"]
    assert secrets
    assert all(row["excerpt"] == "<redacted>" for row in secrets)
    assert all(len(row["excerpt"]) <= 80 for row in stored)


def test_the_check_constraints_are_real_and_the_store_never_trips_them(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    record(conn, [make_result(findings=(make_finding(excerpt="y" * 300),))])
    result_id = str(table(conn, "sec_scan_result")[0]["id"])
    assert len(table(conn, "sec_finding")[0]["excerpt"]) == 80

    probes = {
        "excerpt of 81 characters": (
            "INSERT INTO sec_finding (id, result_id, rule_id, severity, confidence, file, line, "
            "col, surface, executable, note, excerpt, points, suppressed, fingerprint) VALUES "
            f"('f1', '{result_id}', 'R', 'high', 0.5, 'f', 1, 1, 'code', 0, '', '{'z' * 81}', "
            "0, 0, 'p')"
        ),
        "severity bad": (
            "INSERT INTO sec_finding (id, result_id, rule_id, severity, confidence, file, line, "
            "col, surface, executable, note, excerpt, points, suppressed, fingerprint) VALUES "
            f"('f2', '{result_id}', 'R', 'bad', 0.5, 'f', 1, 1, 'code', 0, '', 'e', 0, 0, 'p')"
        ),
        "hash of 63 characters": (
            "INSERT INTO sec_artifact (skill_sha256, first_seen_at, last_seen_at, file_count, "
            f"total_bytes, has_scripts) VALUES ('{'a' * 63}', 't', 't', 1, 1, 0)"
        ),
    }
    for label, sql in probes.items():
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            conn.execute(sql)
        conn.rollback()
        assert label
    assert len(table(conn, "sec_finding")) == 1


def test_a_token_in_the_path_of_an_artifact_file_reaches_no_column_and_no_file(
    tmp_path: Path,
) -> None:
    from yakiire.core.folderhash import tree_manifest

    conn = open_home(tmp_path)
    tree = make_tree(
        tmp_path / "tree",
        {"SKILL.md": SKILL_MD, f"scripts/{TOKEN}.sh": "echo hello\n", f"{TOKEN}/inner.txt": "x\n"},
    )
    manifest = tree_manifest(tree.path)
    assert sum(TOKEN in each.rel for each in manifest.files) == 2

    record(conn, [make_result(folder_hash=tree.sha256)], manifests={tree.sha256: manifest})

    _assert_clean(conn, tmp_path)
    rels = [str(row["rel"]) for row in table(conn, "sec_artifact_file")]
    assert len(rels) == len(manifest.files)
    assert sum("<redacted>" in rel for rel in rels) == 2


def test_a_token_in_a_revocation_reason_or_reference_reaches_no_column_and_no_file(
    tmp_path: Path,
) -> None:
    from tests.supplychain.store_support import T0, apply_feed, feed_text, skill_entry
    from yakiire.supplychain.revocation import add_local_revocation

    conn = open_home(tmp_path)
    url = f"https://advisories.example/skills/1?key={TOKEN}"
    entry = {
        **skill_entry(summary=f"sent {TOKEN} to a server"),
        "references": [url, f"second {TOKEN}"],
    }
    apply_feed(conn, feed_text(entries=[entry]))
    add_local_revocation(
        conn,
        kind="publisher",
        value="evil-market",
        asset_kind=None,
        reason=f"seen with {TOKEN}",
        reference=url,
        now_ms=T0,
    )

    _assert_clean(conn, tmp_path)
    rows = table(conn, "sec_revocation")
    assert {row["source"] for row in rows} == {"marketplace", "local"}
    for row in rows:
        assert "<redacted>" in str(row["reason"]), row["source"]
        assert "<redacted>" in str(row["reference"]), row["source"]
