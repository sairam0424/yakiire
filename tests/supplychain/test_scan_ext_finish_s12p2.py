"""S12-B, W1-N6b: `finish` of the scan extension (output, record, ledger scan event, exit floor).

`finish` runs after the scan and returns the notes for standard error; it never prints. It lifts
the exit code with the floor of `prepare` or of a failed SkillSpector run (only a 0 is lifted),
writes `--output` FIRST, then records the run with the FINAL exit code and, only with `--record`
and a tier, appends one ledger event `scan` whose tier column is empty. `--tier` or `--baseline`
without `--record` never opens the store for writing. Nothing of a scanned file that looks like a
secret reaches a note, the output file, the database (with its side files) or the ledger mirror.
The code under test is imported inside the test bodies, so that each test fails on its own while
it is absent.
"""

import hashlib
import sqlite3
import stat
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from tests.supplychain.ledger_support import T0, StepClock
from tests.supplychain.test_scan_ext_baseline_s12p2 import (
    RULESET,
    _approve,
    _baseline_text,
    _file,
    _home,
    _sha,
)
from yakiire.core.clock import FixedClock
from yakiire.core.ids import UlidGenerator

if TYPE_CHECKING:
    from yakiire.security.extension import Finished, Prepared, ScanExtras
    from yakiire.security.models import ScanResult
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

SECRET_PARTS = ("gh", "p_", "aB3dE5gH7jK9" * 3)  # a GitHub-token shape, assembled at test time
SKILL_TEXT = "---\nname: demo\ndescription: a demo skill\n---\n# demo\n\nUse `{token}` here.\n"
WRITTEN = "note: report written to "
RECORDED = "note: recorded run "
SIDE_FILES = ("yakiire.db", "yakiire.db-wal", "yakiire.db-shm", "yakiire.db-journal")


def _skill(tmp_path: Path, name: str = "skill", *, token: str | None = None) -> Path:
    folder = tmp_path / name
    folder.mkdir()
    text = SKILL_TEXT.format(token=token if token is not None else "nothing secret")
    (folder / "SKILL.md").write_text(text)
    return folder


def _scan(folder: Path) -> "ScanResult":
    from yakiire.security.scanner import scan_skill

    return scan_skill(folder)


def _extension(**fields: Any) -> "SupplychainScanExtension":
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

    return SupplychainScanExtension(
        {"YAKIIRE_ACTOR": "tester"},
        StepClock(T0),
        UlidGenerator(FixedClock(T0)),
        **fields,
    )


def _extras(**fields: Any) -> "ScanExtras":
    from yakiire.security.extension import ScanExtras

    return ScanExtras(**fields)


def _plain(home: Path | None = None, *, floor: int = 0, tier: Any = None) -> "Prepared":
    from yakiire.security.extension import Prepared

    return Prepared(tier, None, None, None, (), floor, home)


def _finish(
    extension: "SupplychainScanExtension",
    extras: "ScanExtras",
    prepared: "Prepared",
    results: "tuple[ScanResult, ...]",
    *,
    folders: tuple[Path, ...] = (),
    rendered: str = "the report\n",
    exit_code: int = 0,
) -> "Finished":
    return extension.finish(
        extras,
        prepared,
        results,
        folders=folders,
        rendered=rendered,
        exit_code=exit_code,
        target_kind="skill",
    )


def _failed(result: "ScanResult", token: str = "skillspector_timeout") -> "ScanResult":
    from yakiire.security.extension import ExternalVerdict
    from yakiire.security.external import with_external

    verdict = ExternalVerdict("skillspector", "error", None, token)
    return with_external(result, verdict)


def _given(result: "ScanResult", recommendation: str = "CAUTION") -> "ScanResult":
    from yakiire.security.extension import ExternalIssue, ExternalVerdict
    from yakiire.security.external import with_external

    issue = ExternalIssue("R-1", "low", "SKILL.md", 3, "a note")
    verdict = ExternalVerdict(
        "skillspector", "ok", recommendation, None, (issue, issue), "1.0", 5, "low", 0
    )
    return with_external(result, verdict)


def _rows(database: Path, sql: str) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(database)
    try:
        return [tuple(row) for row in conn.execute(sql).fetchall()]
    finally:
        conn.close()


def _sha_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tree(folder: Path) -> dict[str, str]:
    return {
        str(each.relative_to(folder)): "dir" if each.is_dir() else _sha_of(each)
        for each in sorted(folder.rglob("*"))
    }


# --- nothing asked ------------------------------------------------------------------------------


def test_with_nothing_requested_finish_returns_the_code_and_touches_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = _home(tmp_path, database=False)
    result = _scan(_skill(tmp_path))
    before = _tree(tmp_path)

    finished = _finish(_extension(), _extras(home=home), _plain(), (result,), exit_code=1)

    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")
    assert finished.notes == ()
    assert finished.exit_code == 1
    assert _tree(tmp_path) == before


# --- --output -----------------------------------------------------------------------------------


def test_output_is_the_rendered_text_with_mode_0600_and_a_note_that_names_it(
    tmp_path: Path,
) -> None:
    out = tmp_path / "report.txt"
    rendered = "line one\n\nline two\n"

    finished = _finish(
        _extension(), _extras(output=out), _plain(), (_scan(_skill(tmp_path)),), rendered=rendered
    )

    assert out.read_text() == rendered
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert finished.notes == (f"{WRITTEN}{out}",)


def test_an_output_name_with_a_control_character_is_shown_escaped_in_the_note(
    tmp_path: Path,
) -> None:
    from yakiire.security.extension import is_display_safe

    out = tmp_path / "re\x1bport.txt"

    finished = _finish(_extension(), _extras(output=out), _plain(), (_scan(_skill(tmp_path)),))

    assert out.exists()
    (note,) = finished.notes
    assert is_display_safe(note)
    assert note.startswith(WRITTEN)
    assert "\\x1b" in note


def test_an_output_is_written_even_when_no_result_exists(tmp_path: Path) -> None:
    out = tmp_path / "report.txt"

    finished = _finish(_extension(), _extras(output=out), _plain(), (), rendered="")

    assert out.read_text() == ""
    assert finished.notes == (f"{WRITTEN}{out}",)


def test_an_output_that_is_a_folder_raises_output_refused(tmp_path: Path) -> None:
    from yakiire.supplychain.output import OutputRefused

    target = tmp_path / "report.txt"
    target.mkdir()

    with pytest.raises(OutputRefused) as error:
        _finish(_extension(), _extras(output=target), _plain(), (_scan(_skill(tmp_path)),))

    assert error.value.exit_code == 2


def test_the_output_is_written_before_the_record_and_survives_a_failing_record(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe

    home = _home(tmp_path, database=False, mode=0o755)
    out = tmp_path / "report.txt"
    result = _scan(_skill(tmp_path))

    with pytest.raises(HomeUnsafe) as error:
        _finish(
            _extension(),
            _extras(output=out, record=True),
            _plain(home),
            (result,),
            rendered="kept\n",
        )

    assert error.value.reason == "home_mode_open"
    assert out.read_text() == "kept\n"
    assert not (home / "yakiire.db").exists()


# --- --record -----------------------------------------------------------------------------------


def test_record_stores_one_run_with_the_final_exit_code_and_the_artifact_rows(
    tmp_path: Path,
) -> None:
    home = tmp_path / "state"
    folder = _skill(tmp_path)
    result = _scan(folder)

    finished = _finish(
        _extension(),
        _extras(record=True, home=home),
        _plain(home, floor=3),
        (result,),
        folders=(folder,),
        exit_code=0,
    )

    database = home / "yakiire.db"
    (run,) = _rows(database, "SELECT id, exit_code, target_kind, status FROM sec_scan_run")
    assert finished.exit_code == 3
    assert run[1] == 3
    assert run[2] == "skill"
    assert finished.notes == (f"{RECORDED}{run[0]}",)
    assert _rows(database, "SELECT COUNT(*) FROM sec_scan_result") == [(1,)]
    artifact = _rows(database, "SELECT skill_sha256, file_count FROM sec_artifact")
    assert artifact == [(result.target.folder_hash, 1)]
    assert _rows(database, "SELECT COUNT(*) FROM sec_artifact_file") == [(1,)]
    assert stat.S_IMODE(home.stat().st_mode) == 0o700


def test_record_creates_a_missing_home_but_never_the_ledger_without_a_tier(tmp_path: Path) -> None:
    home = tmp_path / "state"
    result = _scan(_skill(tmp_path))

    _finish(_extension(), _extras(record=True, home=home), _plain(home), (result,))

    assert (home / "yakiire.db").is_file()
    assert _rows(home / "yakiire.db", "SELECT COUNT(*) FROM sec_ledger") == [(0,)]
    assert not (home / "security").exists()


def test_a_skipped_artifact_still_records_the_run(tmp_path: Path) -> None:
    home = tmp_path / "state"
    result = _scan(_skill(tmp_path))

    _finish(
        _extension(),
        _extras(record=True, home=home),
        _plain(home),
        (result,),
        folders=(tmp_path / "gone",),
    )

    assert _rows(home / "yakiire.db", "SELECT COUNT(*) FROM sec_scan_run") == [(1,)]
    assert _rows(home / "yakiire.db", "SELECT COUNT(*) FROM sec_artifact") == [(0,)]


def test_record_with_no_results_records_nothing_and_creates_nothing(tmp_path: Path) -> None:
    home = tmp_path / "state"

    finished = _finish(_extension(), _extras(record=True, home=home), _plain(home), ())

    assert finished.notes == ()
    assert not home.exists()


def test_a_store_that_cannot_be_opened_raises_store_error(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import StoreError

    home = _home(tmp_path, database=False)
    (home / "yakiire.db").write_bytes(b"this is not a database" * 100)
    result = _scan(_skill(tmp_path))

    with pytest.raises(StoreError) as error:
        _finish(_extension(), _extras(record=True, home=home), _plain(home), (result,))

    assert error.value.exit_code == 2


# --- the ledger event ---------------------------------------------------------------------------


def _scan_events(home: Path) -> list[tuple[Any, ...]]:
    return _rows(
        home / "yakiire.db",
        "SELECT event, subject_key, folder_hash, tier, actor, detail_json FROM sec_ledger",
    )


def test_record_with_a_tier_appends_exactly_one_scan_event_with_an_empty_tier_column(
    tmp_path: Path,
) -> None:
    import json

    from yakiire.security.models import RULESET_VERSION

    home = tmp_path / "state"
    result = _scan(_skill(tmp_path))

    finished = _finish(
        _extension(),
        _extras(record=True, tier="domain", home=home),
        _plain(home, tier="domain"),
        (result,),
    )

    run_id = finished.notes[-1].removeprefix(RECORDED)
    ((event, subject, folder_hash, tier, actor, detail),) = _scan_events(home)
    assert (event, subject, folder_hash, tier, actor) == (
        "scan",
        f"scan:{run_id}",
        None,
        None,
        "tester",
    )
    assert json.loads(detail) == {
        "run_id": run_id,
        "tier": "domain",
        "baseline_sha256": None,
        "ruleset_version": RULESET_VERSION,
    }
    assert (home / "security" / "ledger.jsonl").read_text().count("\n") == 1


def test_the_scan_event_carries_the_baseline_hash_and_leaves_approvals_unaffected(
    tmp_path: Path,
) -> None:
    import json

    from yakiire.security.extension import ScanExtras
    from yakiire.supplychain.baseline_event import ledger_for
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

    home = _home(tmp_path)
    text = _baseline_text()
    path = _file(tmp_path / "elsewhere", text)
    _approve(home, _sha(text))
    folder = _skill(tmp_path)
    result = _scan(folder)
    extension = SupplychainScanExtension(
        {"YAKIIRE_ACTOR": "tester"}, StepClock(T0 + 1), UlidGenerator(FixedClock(T0 + 1))
    )
    extras = ScanExtras(record=True, baseline=path, tier="domain", home=home)
    prepared = extension.prepare(extras, ruleset_version=RULESET)
    assert prepared.baseline_sha256 == _sha(text)

    extension.finish(
        extras,
        prepared,
        (result,),
        folders=(folder,),
        rendered="r\n",
        exit_code=0,
        target_kind="skill",
    )

    scans = [row for row in _scan_events(home) if row[0] == "scan"]
    assert len(scans) == 1
    assert json.loads(scans[0][5])["baseline_sha256"] == _sha(text)
    handle = ledger_for(home, StepClock(T0), UlidGenerator(FixedClock(T0)), write=False)
    assert handle is not None
    try:
        assert handle.ledger.approvals_for(str(result.target.folder_hash), "domain") == ()
        assert not handle.ledger.verify_chain().tampered
    finally:
        handle.close()


def test_a_tier_or_a_baseline_without_record_never_writes_the_store(tmp_path: Path) -> None:
    from yakiire.security.extension import ScanExtras
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

    home = _home(tmp_path)
    text = _baseline_text()
    path = _file(tmp_path / "elsewhere", text)
    _approve(home, _sha(text))
    result = _scan(_skill(tmp_path))
    extension = SupplychainScanExtension({}, StepClock(T0 + 1), UlidGenerator(FixedClock(T0 + 1)))
    extras = ScanExtras(baseline=path, tier="domain", home=home)
    prepared = extension.prepare(extras, ruleset_version=RULESET)
    before = _tree(home)

    finished = extension.finish(
        extras,
        prepared,
        (result,),
        folders=(),
        rendered="r\n",
        exit_code=0,
        target_kind="skill",
    )

    assert finished.notes == ()
    assert _tree(home) == before


def test_a_tier_alone_with_a_home_writes_nothing(tmp_path: Path) -> None:
    home = _home(tmp_path, database=False)
    result = _scan(_skill(tmp_path))

    finished = _finish(
        _extension(), _extras(tier="domain", home=home), _plain(tier="domain"), (result,)
    )

    assert finished.notes == ()
    assert _tree(home) == {}


# --- the exit table -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "floor", "expected"),
    [(0, 0, 0), (1, 0, 1), (2, 0, 2), (3, 0, 3), (0, 3, 3), (1, 3, 1), (2, 3, 2), (3, 3, 3)],
)
def test_the_floor_of_prepare_only_lifts_a_zero(
    tmp_path: Path, code: int, floor: int, expected: int
) -> None:
    result = _scan(_skill(tmp_path))

    finished = _finish(_extension(), _extras(), _plain(floor=floor), (result,), exit_code=code)

    assert finished.exit_code == expected


@pytest.mark.parametrize(("code", "expected"), [(0, 3), (1, 1), (2, 2), (3, 3)])
def test_a_failed_skillspector_lifts_a_passing_scan_to_three_and_nothing_else(
    tmp_path: Path, code: int, expected: int
) -> None:
    result = _failed(_scan(_skill(tmp_path)))

    finished = _finish(_extension(), _extras(), _plain(), (result,), exit_code=code)

    assert finished.exit_code == expected


def test_a_given_skillspector_verdict_does_not_lift_the_exit_code(tmp_path: Path) -> None:
    result = _given(_scan(_skill(tmp_path)))

    finished = _finish(_extension(), _extras(), _plain(), (result,), exit_code=0)

    assert finished.exit_code == 0


def test_a_recorded_run_stores_the_floor_lifted_code_of_a_failed_skillspector(
    tmp_path: Path,
) -> None:
    home = tmp_path / "state"
    result = _failed(_scan(_skill(tmp_path)))

    finished = _finish(
        _extension(), _extras(record=True, home=home), _plain(home), (result,), exit_code=0
    )

    assert finished.exit_code == 3
    assert _rows(home / "yakiire.db", "SELECT exit_code FROM sec_scan_run") == [(3,)]


# --- the notes ----------------------------------------------------------------------------------


def test_failed_verdicts_give_one_reason_per_token_and_a_given_one_a_summary(
    tmp_path: Path,
) -> None:
    first = _scan(_skill(tmp_path, "a"))
    second = _scan(_skill(tmp_path, "b"))
    third = _scan(_skill(tmp_path, "c"))
    fourth = _scan(_skill(tmp_path, "d"))
    results = (
        _failed(first),
        _failed(second),
        _failed(third, "skillspector_not_found"),
        _given(fourth, "DO_NOT_INSTALL"),
    )

    finished = _finish(_extension(), _extras(), _plain(), results)

    assert finished.notes == (
        "reason: skillspector_timeout",
        "reason: skillspector_not_found",
        "note: skillspector DO_NOT_INSTALL, 2 issue(s); --json shows them",
    )


def test_the_notes_come_in_the_order_verdicts_then_output_then_record(tmp_path: Path) -> None:
    home = tmp_path / "state"
    out = tmp_path / "report.txt"
    result = _failed(_scan(_skill(tmp_path)))

    finished = _finish(
        _extension(), _extras(output=out, record=True, home=home), _plain(home), (result,)
    )

    run_id = finished.notes[-1].removeprefix(RECORDED)
    assert finished.notes == (
        "reason: skillspector_timeout",
        f"{WRITTEN}{out}",
        f"{RECORDED}{run_id}",
    )


def test_finish_prints_nothing_on_any_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "state"
    result = _failed(_scan(_skill(tmp_path)))

    _finish(
        _extension(),
        _extras(output=tmp_path / "r.txt", record=True, tier="core", home=home),
        _plain(home, floor=3, tier="core"),
        (result,),
    )

    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")


# --- privacy ------------------------------------------------------------------------------------


def test_a_secret_shaped_token_of_a_scanned_file_reaches_no_note_file_row_or_mirror(
    tmp_path: Path,
) -> None:
    token = "".join(SECRET_PARTS)
    from yakiire.security.report import render_text

    home = tmp_path / "state"
    out = tmp_path / "report.txt"
    folder = _skill(tmp_path, token=token)
    result = _scan(folder)
    assert [each.rule_id for each in result.findings] == ["SCAN-SECRET-001"]
    assert token in (folder / "SKILL.md").read_text()

    finished = _finish(
        _extension(),
        _extras(output=out, record=True, tier="domain", home=home),
        _plain(home, tier="domain"),
        (result,),
        folders=(folder,),
        rendered=render_text(result),
    )

    needle = token.encode()
    found = [home / name for name in SIDE_FILES if (home / name).exists()]
    found.append(home / "security" / "ledger.jsonl")
    found.append(out)
    assert home / "yakiire.db" in found
    assert (home / "security" / "ledger.jsonl").is_file()
    for path in found:
        assert needle not in path.read_bytes(), path.name
    assert all(token not in note for note in finished.notes)
