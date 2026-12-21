"""The security store (S12 4.3, 4.4): open it, record scans, ask the status of a hash.

`open_store(home)` opens `<home>/yakiire.db` through `core.db` (busy timeout 5,000 ms, foreign keys
on). `record_scan` writes one `sec_scan_run`, one `sec_scan_result` per distinct realpath label,
their `sec_finding` rows, and the artifact rows of the trees whose manifest was handed in, in one
transaction: a failed insert rolls the whole run back and raises `StoreError` with no file content
(a fixed phrase, never the text SQLite gives). Nothing a scanned file or its path holds reaches a
column: every free text passes `redact_text`, a path is redacted segment by segment so that two
different paths stay different, the excerpt of SCAN-SECRET-001 is `<redacted>` and every excerpt
is at most 80 characters. The home folder is written as `~`. The column set is that of the frozen
schema: `tier` and `baseline_sha256` of a result (S12G-3) have no column and are not stored.
"""

import os
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from yakiire.core.canonical_json import canonical_json
from yakiire.core.clock import Clock, format_utc_ms
from yakiire.core.db import open_db
from yakiire.core.folderhash import TreeManifest
from yakiire.security.models import (
    EXCERPT_MAX,
    RULESET_VERSION,
    SCANNER_VERSION,
    Finding,
    ScanResult,
    ScanStatus,
)
from yakiire.security.redact import redact_text
from yakiire.supplychain.dbguard import IdSource, read_rows, write_transaction
from yakiire.supplychain.errors import StoreError
from yakiire.supplychain.revocation import is_revoked

__all__ = ["STORE_FILE", "open_store", "record_scan", "scan_status_for"]

STORE_FILE: Final = "yakiire.db"
SECRET_RULE_ID: Final = "SCAN-SECRET-001"
EXCERPT_REDACTED: Final = "<redacted>"
_NOTE_MAX: Final = 500
_WHERE_OPEN: Final = "security store"
_WHERE_RUN: Final = "sec_scan_run"
_WHERE_RESULT: Final = "sec_scan_result"
_WHERE_ARTIFACT: Final = "sec_artifact"

_INSERT_RUN: Final = (
    "INSERT INTO sec_scan_run (id, started_at, finished_at, scanner_version, ruleset_version, "
    "mode, target_kind, target_label, status, exit_code) "
    "VALUES (?, ?, NULL, ?, ?, 'static', ?, ?, ?, ?)"
)
_INSERT_RESULT: Final = (
    "INSERT INTO sec_scan_result (id, run_id, target_name, target_path_label, skill_sha256, "
    "hash_refusal, score, recommendation, scan_status, is_complete, risk_class, finding_count, "
    "suppressed_count, features_json, report_sha256, external_json, created_at) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)"
)
_INSERT_FINDING: Final = (
    "INSERT INTO sec_finding (id, result_id, rule_id, severity, confidence, file, line, col, "
    "surface, executable, note, excerpt, points, suppressed, fingerprint) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_UPSERT_ARTIFACT: Final = (
    "INSERT INTO sec_artifact (skill_sha256, first_seen_at, last_seen_at, file_count, "
    "total_bytes, has_scripts) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(skill_sha256) DO UPDATE "
    "SET last_seen_at = excluded.last_seen_at, file_count = excluded.file_count, "
    "total_bytes = excluded.total_bytes, has_scripts = excluded.has_scripts"
)
_INSERT_FILE: Final = (
    "INSERT INTO sec_artifact_file (skill_sha256, rel, size, executable, file_sha256) "
    "VALUES (?, ?, ?, ?, ?)"
)


def open_store(home: Path) -> sqlite3.Connection:
    """Open (creating if needed) `<home>/yakiire.db` with the schema applied."""
    try:
        return open_db(home / STORE_FILE)
    except (sqlite3.Error, OSError):
        raise StoreError(_WHERE_OPEN, "the store cannot be opened") from None


def _safe_path(path: str) -> str:
    """A path with every segment redacted on its own, so that two paths stay two paths."""
    return "/".join(redact_text(part) for part in path.split("/"))


def _label(path: str) -> str:
    """The realpath label of a scanned folder: the home folder is written as `~`."""
    home = os.path.expanduser("~").rstrip("/")
    shown = path
    if home not in ("", "~") and (path == home or path.startswith(home + "/")):
        shown = "~" + path[len(home) :]
    return _safe_path(shown)


def _scrub(value: object) -> object:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (list, tuple)):
        return [_scrub(each) for each in value]
    if isinstance(value, dict):
        return {key: _scrub(each) for key, each in value.items()}
    return value


def _excerpt(finding: Finding) -> str:
    if finding.rule_id == SECRET_RULE_ID:
        return EXCERPT_REDACTED
    return redact_text(finding.excerpt, EXCERPT_MAX)


def _distinct(results: Sequence[ScanResult]) -> list[tuple[str, ScanResult]]:
    """One result per label, the first one wins: the same realpath is recorded once (S12 6.5)."""
    seen: dict[str, ScanResult] = {}
    for result in results:
        seen.setdefault(_label(result.target.path), result)
    return list(seen.items())


def _record_artifact(
    conn: sqlite3.Connection, sha: str, manifest: TreeManifest, has_scripts: bool, stamp: str
) -> None:
    if manifest.folder_hash != sha:
        raise StoreError(_WHERE_ARTIFACT, "a tree manifest does not belong to the scanned hash")
    conn.execute(
        _UPSERT_ARTIFACT,
        (sha, stamp, stamp, len(manifest.files), manifest.total_bytes, int(has_scripts)),
    )
    conn.execute("DELETE FROM sec_artifact_file WHERE skill_sha256 = ?", (sha,))
    conn.executemany(
        _INSERT_FILE,
        [
            (sha, _safe_path(each.rel), each.size, int(each.executable), each.sha256)
            for each in manifest.files
        ],
    )


def _record_result(
    conn: sqlite3.Connection,
    run_id: str,
    label: str,
    result: ScanResult,
    ids: IdSource,
    stamp: str,
    manifests: Mapping[str, TreeManifest],
) -> None:
    result_id = ids.new()
    target = result.target
    features = canonical_json(_scrub(result.features.to_dict())).decode("utf-8")
    conn.execute(
        _INSERT_RESULT,
        (
            result_id,
            run_id,
            redact_text(target.name),
            label,
            target.folder_hash,
            target.hash_refusal,
            result.risk.score,
            result.risk.recommendation.value,
            result.risk.scan_status,
            int(result.completeness.is_complete),
            result.features.risk_class,
            len(result.findings),
            sum(1 for each in result.findings if each.suppressed),
            features,
            result.report_sha256,
            stamp,
        ),
    )
    for finding in result.findings:
        conn.execute(
            _INSERT_FINDING,
            (
                ids.new(),
                result_id,
                finding.rule_id,
                finding.severity.value,
                finding.confidence,
                _safe_path(finding.file),
                finding.line,
                finding.col,
                finding.surface,
                int(finding.executable),
                redact_text(finding.note, _NOTE_MAX),
                _excerpt(finding),
                finding.points,
                int(finding.suppressed),
                finding.fingerprint,
            ),
        )
    sha = target.folder_hash
    manifest = None if sha is None else manifests.get(sha)
    if sha is not None and manifest is not None:
        _record_artifact(conn, sha, manifest, result.features.has_scripts, stamp)


def record_scan(
    conn: sqlite3.Connection,
    results: Sequence[ScanResult],
    *,
    clock: Clock,
    ids: IdSource,
    exit_code: int,
    target_kind: str,
    manifests: Mapping[str, TreeManifest] | None = None,
) -> str:
    """Record one scan run and return its id. `manifests` maps a folder hash to the tree manifest
    of that tree (`core.folderhash.tree_manifest`); a tree with one gets its artifact rows."""
    stamp = format_utc_ms(clock.now_ms())
    rows = _distinct(results)
    known: Mapping[str, TreeManifest] = manifests if manifests is not None else {}
    complete = all(each.completeness.is_complete for _, each in rows)
    label = rows[0][0] if len(rows) == 1 else f"{len(rows)} targets"
    run_id = ids.new()
    with write_transaction(conn, _WHERE_RUN):
        conn.execute(
            _INSERT_RUN,
            (
                run_id,
                stamp,
                SCANNER_VERSION,
                RULESET_VERSION,
                target_kind,
                label,
                "complete" if complete else "partial",
                exit_code,
            ),
        )
        for each_label, result in rows:
            _record_result(conn, run_id, each_label, result, ids, stamp, known)
        conn.execute(
            "UPDATE sec_scan_run SET finished_at = ? WHERE id = ?",
            (format_utc_ms(clock.now_ms()), run_id),
        )
    return run_id


def _status_of(value: object) -> ScanStatus:
    if value == "pass":
        return "pass"
    if value == "warn":
        return "warn"
    if value == "fail":
        return "fail"
    raise StoreError(_WHERE_RESULT, "a scan result has an unknown status")


def scan_status_for(conn: sqlite3.Connection, skill_sha256: str) -> ScanStatus | None:
    """`pass`, `warn` or `fail` from the latest result recorded for this hash, `fail` when the hash
    or one of the files recorded for it is revoked, None when the hash is unknown. A store that
    cannot be read raises `StoreError`.

    "Latest" means the largest result id, not the largest `created_at`: the id is a ULID from a
    generator that never sorts backwards inside a process, so a clock stepped back cannot let an
    older result win over a newer one. Ids made by two processes still follow the wall clock at
    millisecond resolution; that residual limit is documented in W12."""
    files = read_rows(
        conn,
        _WHERE_ARTIFACT,
        "SELECT file_sha256 FROM sec_artifact_file WHERE skill_sha256 = ?",
        (skill_sha256,),
    )
    hit = is_revoked(
        conn,
        skill_sha256=skill_sha256,
        file_sha256s=[str(each[0]) for each in files],
        name=None,
        asset_kind=None,
        origin=None,
        identity=None,
    )
    if hit is not None:
        return "fail"
    latest = read_rows(
        conn,
        _WHERE_RESULT,
        "SELECT scan_status FROM sec_scan_result WHERE skill_sha256 = ? ORDER BY id DESC LIMIT 1",
        (skill_sha256,),
    )
    return _status_of(latest[0][0]) if latest else None
