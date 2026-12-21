"""S12-B, W1-N6a (D-7): `prepare` of the scan extension, step 3 (the baseline binding).

A baseline file counts only when a chain-verified `baseline` event of the HOME ledger approves its
sha256 for the scan tier and the running ruleset. Without that, nothing is suppressed, the exit
floor is 3 and the notes say why. A stale baseline is never looked up in the ledger; the tiers
always-on and core never read the file; a store that cannot be read is an error, not "unapproved";
and a read creates nothing and changes nothing. The code under test is imported inside the test
bodies, so that each test fails on its own while the module is absent.
"""

import hashlib
import json
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, cast

import pytest

from tests.supplychain.ledger_support import T0, StepClock
from yakiire.core.clock import FixedClock
from yakiire.core.ids import UlidGenerator

if TYPE_CHECKING:
    from yakiire.security.baseline import Tier
    from yakiire.security.extension import Prepared

RULESET = "1.0.0"
OLD_RULESET = "0.9.0"
FINGERPRINT = "ab" * 32
CANARY = "CANARY-baseline-text-4711"
IGNORED = "reason: baseline_ignored_for_tier"
STALE = "reason: baseline_stale"
UNAPPROVED = "reason: baseline_unapproved"
TAMPERED = "reason: ledger_tampered"
PRIVATE = 0o700
HOUR_MS = 3_600_000


def _baseline_text(*, ruleset: str = RULESET, reason: str = "reviewed by hand") -> str:
    return json.dumps(
        {
            "schema": "yakiire.security.baseline/1",
            "ruleset_version": ruleset,
            "entries": [
                {
                    "fingerprint": FINGERPRINT,
                    "rule_id": "SCAN-EXEC-001",
                    "file": "scripts/install.sh",
                    "reason": reason,
                    "approved_by": "alice",
                }
            ],
        }
    )


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _file(folder: Path, text: str, name: str = "baseline.json") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(text)
    return path


def _home(tmp_path: Path, *, database: bool = True, mode: int = PRIVATE) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    home.chmod(mode)
    if database:
        from yakiire.supplychain.store import open_store

        open_store(home).close()
    return home


def _ledger(home: Path, *, start_ms: int, ids_ms: int) -> tuple[sqlite3.Connection, object]:
    from yakiire.supplychain.homecheck import ledger_mirror_path
    from yakiire.supplychain.ledger import Ledger
    from yakiire.supplychain.store import open_store

    conn = open_store(home)
    ledger = Ledger(
        conn, ledger_mirror_path(home), StepClock(start_ms), UlidGenerator(FixedClock(ids_ms))
    )
    return conn, ledger


def _approve(home: Path, sha: str, *, tier: str = "domain", ruleset: str = RULESET) -> None:
    from yakiire.supplychain.baseline_event import record_baseline_approval
    from yakiire.supplychain.ledger import Ledger

    conn, ledger = _ledger(home, start_ms=T0, ids_ms=T0)
    try:
        assert isinstance(ledger, Ledger)
        record_baseline_approval(
            ledger,
            baseline_sha256=sha,
            tier=tier,
            ruleset_version=ruleset,
            entries=1,
            actor="alice",
            reason="reviewed",
        )
    finally:
        conn.close()


def _append_a_scan_event(home: Path) -> None:
    from yakiire.supplychain.ledger import Ledger

    conn, ledger = _ledger(home, start_ms=T0 + HOUR_MS, ids_ms=T0 + 1)
    try:
        assert isinstance(ledger, Ledger)
        ledger.append(
            "scan", "scan:r1", folder_hash=None, tier=None, actor="local", detail={"n": 1}
        )
    finally:
        conn.close()


def _snapshot(home: Path) -> dict[str, str]:
    """Every path under `home` with the sha256 of its bytes (a folder is `dir`)."""
    found: dict[str, str] = {}
    for each in sorted(home.rglob("*")):
        key = str(each.relative_to(home))
        found[key] = "dir" if each.is_dir() else hashlib.sha256(each.read_bytes()).hexdigest()
    return found


def _prepare(home: Path, baseline: Path, *, tier: str | None = "domain") -> "Prepared":
    from yakiire.security.extension import ScanExtras
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

    extras = ScanExtras(baseline=baseline, tier=cast("Tier | None", tier), home=home)
    return SupplychainScanExtension({}).prepare(extras, ruleset_version=RULESET)


def _note(sha: str, tier: str = "domain") -> str:
    return f"note: baseline {sha[:12]} has no verified approval for tier {tier}"


def _assert_not_honoured(prepared: "Prepared", notes: tuple[str, ...]) -> None:
    assert prepared.baseline is None
    assert prepared.baseline_sha256 is None
    assert prepared.external is None
    assert prepared.notes == notes
    assert prepared.exit_floor == 3


# --- the tier ------------------------------------------------------------------------------------


def test_a_baseline_without_a_tier_is_baseline_needs_tier(tmp_path: Path) -> None:
    from yakiire.supplychain.cli_scan_ext import BaselineRefused

    home = _home(tmp_path)
    path = _file(tmp_path / "elsewhere", _baseline_text())

    with pytest.raises(BaselineRefused) as error:
        _prepare(home, path, tier=None)

    assert error.value.reason == "baseline_needs_tier"
    assert error.value.exit_code == 2
    assert str(error.value) == "baseline_needs_tier: --baseline needs --tier"


@pytest.mark.parametrize("tier", ["always-on", "core"])
def test_the_tiers_always_on_and_core_ignore_the_baseline_and_never_read_it(
    tmp_path: Path, tier: str
) -> None:
    home = _home(tmp_path)
    garbage = _file(tmp_path / "elsewhere", f"{CANARY} is not json")
    missing = tmp_path / "does-not-exist.json"

    for path in (garbage, missing):
        prepared = _prepare(home, path, tier=tier)
        assert prepared.tier == tier
        assert prepared.baseline is None
        assert prepared.baseline_sha256 is None
        assert prepared.notes == (IGNORED,)
        assert prepared.exit_floor == 0
        assert prepared.home == home


def test_the_home_check_comes_before_the_tier_handling(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe

    home = _home(tmp_path, mode=0o755)

    with pytest.raises(HomeUnsafe) as error:
        _prepare(home, tmp_path / "does-not-exist.json", tier="core")

    assert error.value.reason == "home_mode_open"


def test_the_home_check_comes_before_the_baseline_file_is_read(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe

    with pytest.raises(HomeUnsafe) as error:
        _prepare(tmp_path / "missing-home", tmp_path / "does-not-exist.json")

    assert error.value.reason == "home_missing"


# --- an approval is honoured ---------------------------------------------------------------------


@pytest.mark.parametrize("tier", ["domain", "external"])
@pytest.mark.parametrize("place", ["elsewhere", "inside_home", "cwd_relative"])
def test_a_baseline_with_a_recorded_approval_is_honoured_wherever_it_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str, tier: str
) -> None:
    text = _baseline_text()
    home = _home(tmp_path)
    _approve(home, _sha(text), tier=tier)
    if place == "inside_home":
        path = _file(home, text)
    elif place == "cwd_relative":
        _file(tmp_path / "cwd", text)
        monkeypatch.chdir(tmp_path / "cwd")
        path = Path("baseline.json")
    else:
        path = _file(tmp_path / "elsewhere", text)

    prepared = _prepare(home, path, tier=tier)

    assert prepared.baseline is not None
    assert prepared.baseline.ruleset_version == RULESET
    assert len(prepared.baseline.entries) == 1
    assert prepared.baseline_sha256 == _sha(text)
    assert prepared.tier == tier
    assert prepared.notes == ()
    assert prepared.exit_floor == 0
    assert prepared.home == home


# --- no approval, no suppression -----------------------------------------------------------------


def _no_event(home: Path, sha: str) -> None:
    _ = (home, sha)


def _other_sha(home: Path, sha: str) -> None:
    _approve(home, _sha("some other baseline"))


def _other_tier(home: Path, sha: str) -> None:
    _approve(home, sha, tier="external")


def _other_ruleset(home: Path, sha: str) -> None:
    _approve(home, sha, ruleset=OLD_RULESET)


@pytest.mark.parametrize("setup", [_no_event, _other_sha, _other_tier, _other_ruleset])
def test_a_baseline_without_a_matching_approval_is_not_honoured(
    tmp_path: Path, setup: Callable[[Path, str], None]
) -> None:
    text = _baseline_text()
    home = _home(tmp_path)
    setup(home, _sha(text))
    path = _file(tmp_path / "elsewhere", text)

    prepared = _prepare(home, path)

    _assert_not_honoured(prepared, (UNAPPROVED, _note(_sha(text))))
    assert prepared.tier == "domain"


def test_a_home_without_a_database_means_not_approved_and_nothing_is_created(
    tmp_path: Path,
) -> None:
    text = _baseline_text()
    home = _home(tmp_path, database=False)
    path = _file(tmp_path / "elsewhere", text)

    prepared = _prepare(home, path)

    _assert_not_honoured(prepared, (UNAPPROVED, _note(_sha(text))))
    assert _snapshot(home) == {}


def test_editing_one_byte_of_the_file_after_the_approval_makes_it_unapproved(
    tmp_path: Path,
) -> None:
    approved_text = _baseline_text(reason="reviewed by hand")
    edited_text = _baseline_text(reason="reviewed by hanD")
    home = _home(tmp_path)
    _approve(home, _sha(approved_text))
    path = _file(tmp_path / "elsewhere", approved_text)
    assert _prepare(home, path).baseline is not None

    path.write_text(edited_text)
    prepared = _prepare(home, path)

    _assert_not_honoured(prepared, (UNAPPROVED, _note(_sha(edited_text))))


# --- a ledger that does not verify ---------------------------------------------------------------


def _edit_the_approval(home: Path) -> None:
    conn = sqlite3.connect(home / "yakiire.db")
    try:
        conn.execute("UPDATE sec_ledger SET actor = 'mallory' WHERE event = 'baseline'")
        conn.commit()
    finally:
        conn.close()


def _cut_the_last_mirror_line(home: Path) -> None:
    from yakiire.supplychain.homecheck import ledger_mirror_path

    _append_a_scan_event(home)
    mirror = ledger_mirror_path(home)
    lines = mirror.read_bytes().split(b"\n")[:-1]
    mirror.write_bytes(b"".join(line + b"\n" for line in lines[:-1]))


def _remove_the_mirror(home: Path) -> None:
    from yakiire.supplychain.homecheck import ledger_mirror_path

    ledger_mirror_path(home).unlink()


@pytest.mark.parametrize(
    "damage", [_edit_the_approval, _cut_the_last_mirror_line, _remove_the_mirror]
)
def test_an_approval_in_a_ledger_that_does_not_verify_is_not_honoured(
    tmp_path: Path, damage: Callable[[Path], None]
) -> None:
    text = _baseline_text()
    home = _home(tmp_path)
    _approve(home, _sha(text))
    damage(home)
    path = _file(tmp_path / "elsewhere", text)

    prepared = _prepare(home, path)

    _assert_not_honoured(prepared, (UNAPPROVED, _note(_sha(text)), TAMPERED))


# --- a stale baseline ----------------------------------------------------------------------------


@pytest.mark.parametrize("tier", ["domain", "external"])
def test_a_stale_baseline_suppresses_nothing_and_the_ledger_is_not_read(
    tmp_path: Path, tier: str
) -> None:
    text = _baseline_text(ruleset=OLD_RULESET)
    home = _home(tmp_path, database=False)
    (home / "yakiire.db").write_bytes(b"this is not a database " * 8)
    path = _file(tmp_path / "elsewhere", text)

    prepared = _prepare(home, path, tier=tier)

    _assert_not_honoured(prepared, (STALE,))
    assert prepared.tier == tier


# --- a baseline file that cannot be used ---------------------------------------------------------


def _symlinked(tmp_path: Path) -> Path:
    real = _file(tmp_path / "real", _baseline_text())
    link = tmp_path / "link.json"
    link.symlink_to(real)
    return link


def _over_the_cap(tmp_path: Path) -> Path:
    return _file(tmp_path / "big", "x" * ((1 << 20) + 1))


def _a_folder(tmp_path: Path) -> Path:
    folder = tmp_path / "folder.json"
    folder.mkdir()
    return folder


def _absent(tmp_path: Path) -> Path:
    return tmp_path / "absent.json"


@pytest.mark.parametrize("make", [_symlinked, _over_the_cap, _a_folder, _absent])
def test_a_baseline_file_that_cannot_be_read_is_baseline_unreadable(
    tmp_path: Path, make: Callable[[Path], Path]
) -> None:
    from yakiire.supplychain.cli_scan_ext import BaselineRefused

    home = _home(tmp_path)
    _approve(home, _sha(_baseline_text()))
    path = make(tmp_path)

    with pytest.raises(BaselineRefused) as error:
        _prepare(home, path)

    assert error.value.reason == "baseline_unreadable"
    assert error.value.exit_code == 2


@pytest.mark.parametrize(
    "content",
    [
        f'{{"schema": "{CANARY}", ',
        f"{CANARY} {CANARY}",
        "",
        b"\xff\xfe" + CANARY.encode(),
        json.dumps({"schema": "other", "ruleset_version": CANARY, "entries": []}),
    ],
)
def test_a_text_that_is_not_a_baseline_is_baseline_invalid_and_is_never_echoed(
    tmp_path: Path, content: str | bytes
) -> None:
    from yakiire.supplychain.cli_scan_ext import BaselineRefused

    home = _home(tmp_path)
    path = tmp_path / "bad.json"
    path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))

    with pytest.raises(BaselineRefused) as error:
        _prepare(home, path)

    assert error.value.reason == "baseline_invalid"
    assert error.value.exit_code == 2
    assert CANARY not in str(error.value)
    assert str(path) in str(error.value)


def test_a_baseline_message_holds_no_raw_control_character(tmp_path: Path) -> None:
    from yakiire.supplychain.cli_scan_ext import BaselineRefused

    home = _home(tmp_path)

    with pytest.raises(BaselineRefused) as error:
        _prepare(home, tmp_path / "a\nb\x1b[31m.json")

    assert "\n" not in str(error.value)
    assert "\x1b" not in str(error.value)


def test_an_unknown_reason_cannot_be_built() -> None:
    from yakiire.supplychain.cli_scan_ext import BASELINE_REASONS, BaselineRefused

    assert BASELINE_REASONS == ("baseline_needs_tier", "baseline_invalid", "baseline_unreadable")
    with pytest.raises(ValueError, match="unknown baseline reason"):
        BaselineRefused("baseline_ok")


# --- a store that cannot be read is an error, never "unapproved" --------------------------------


def _garbage_database(home: Path) -> None:
    (home / "yakiire.db").write_bytes(b"this is not a database " * 8)


def _database_without_tables(home: Path) -> None:
    (home / "yakiire.db").unlink()
    conn = sqlite3.connect(home / "yakiire.db")
    try:
        conn.execute("CREATE TABLE unrelated (x INTEGER)")
        conn.commit()
    finally:
        conn.close()


@pytest.mark.parametrize("damage", [_garbage_database, _database_without_tables])
def test_a_store_that_cannot_be_read_is_a_store_error_with_exit_2(
    tmp_path: Path, damage: Callable[[Path], None]
) -> None:
    from yakiire.supplychain.errors import StoreError

    home = _home(tmp_path)
    damage(home)
    path = _file(tmp_path / "elsewhere", _baseline_text())

    with pytest.raises(StoreError) as error:
        _prepare(home, path)

    assert error.value.exit_code == 2


# --- a read creates nothing and changes nothing --------------------------------------------------


def test_a_read_leaves_the_database_the_mirror_and_the_folder_exactly_as_they_were(
    tmp_path: Path,
) -> None:
    approved_text = _baseline_text(reason="approved text")
    other_text = _baseline_text(reason="unapproved text")
    home = _home(tmp_path)
    _approve(home, _sha(approved_text))
    approved = _file(tmp_path / "a", approved_text)
    unapproved = _file(tmp_path / "b", other_text)
    stale = _file(tmp_path / "c", _baseline_text(ruleset=OLD_RULESET))
    before = _snapshot(home)
    assert "yakiire.db" in before
    assert "security/ledger.jsonl" in before

    for path, tier in ((approved, "domain"), (unapproved, "external"), (stale, "domain")):
        _prepare(home, path, tier=tier)

    assert _snapshot(home) == before
    assert (home.stat().st_mode & 0o777) == PRIVATE


def test_a_read_of_a_damaged_ledger_changes_nothing_either(tmp_path: Path) -> None:
    text = _baseline_text()
    home = _home(tmp_path)
    _approve(home, _sha(text))
    _edit_the_approval(home)
    path = _file(tmp_path / "elsewhere", text)
    before = _snapshot(home)

    _prepare(home, path)

    assert _snapshot(home) == before


def test_the_answer_does_not_depend_on_the_clock_or_the_id_source(tmp_path: Path) -> None:
    from yakiire.security.extension import ScanExtras
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

    text = _baseline_text()
    home = _home(tmp_path)
    _approve(home, _sha(text))
    path = _file(tmp_path / "elsewhere", text)
    extras = ScanExtras(baseline=path, tier="domain", home=home)

    plain = SupplychainScanExtension({}).prepare(extras, ruleset_version=RULESET)
    seeded = SupplychainScanExtension({}, FixedClock(T0), UlidGenerator(FixedClock(T0))).prepare(
        extras, ruleset_version=RULESET
    )

    assert plain.baseline is not None
    assert plain.baseline == seeded.baseline
    assert plain.baseline_sha256 == seeded.baseline_sha256
    assert plain.exit_floor == seeded.exit_floor == 0
