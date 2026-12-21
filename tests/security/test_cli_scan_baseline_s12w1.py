"""`scan --baseline` through the real root app: it counts only when approved (S12-B, D-7).

A baseline file suppresses findings only when a chain-verified `baseline` event of the yakiire HOME
ledger approves the sha256 of exactly that file, for the scan tier and the running ruleset. Every
run below goes through `yakiire.cli.app` with a private HOME, a private yakiire home and a private
working folder, against the fixtures `f02-curlbash` (a critical finding and a medium one) and
`f01-clean`. The approvals are written with `record_baseline_approval`, the writer that the later
`scan baseline` command will use. What is checked: the matching finding is suppressed with an
approval and with nothing else; without an approval, with an edited file, for another tier, for
another ruleset, for another file and with a tampered ledger nothing is suppressed and the report
is byte-identical to a scan without the option; the exit code of a failing scan stays, and a clean
scan ends with 3 and the reason; the tiers always-on and core ignore the file; a critical finding
is never suppressed; a stale baseline gives 3 only when nothing fails; a baseline needs a tier; the
file may live in the working folder or at the repository root; a link, a folder, a file over 1 MiB
and text that is no baseline are refused with 2.
"""

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import (
    Run,
    as_dict,
    as_int,
    as_list,
    as_str,
    first_line_object,
    invoke,
)
from yakiire.security.models import RULESET_VERSION

FIXTURES: Final = Path(__file__).resolve().parents[1] / "fixtures" / "security"
BAD: Final = FIXTURES / "f02-curlbash"
CLEAN: Final = FIXTURES / "f01-clean"
SCHEMA: Final = "yakiire.security.baseline/1"
PRIVATE_HOME_MODE: Final = 0o700
ONE_MIB: Final = 1 << 20
MEDIUM_RULE: Final = "SCAN-DOC-001"
MEDIUM_FILE: Final = "SKILL.md"
CRITICAL_RULE: Final = "SCAN-EXEC-001"
CRITICAL_FILE: Final = "scripts/install.sh"
OTHER_RULESET: Final = "0.0.1"
CANARY: Final = "CANARY-baseline-text-4711"
UNAPPROVED: Final = "reason: baseline_unapproved"
TAMPERED: Final = "reason: ledger_tampered"
IGNORED: Final = "reason: baseline_ignored_for_tier"
STALE: Final = "reason: baseline_stale"
SHORT_HASH_CHARS: Final = 12


@dataclass(frozen=True, slots=True, eq=False)
class Env:
    """Fresh folders: `home` (HOME), `state` (YAKIIRE_HOME, mode 0700, where the ledger lives),
    `cwd` (the working folder) and `root` (the folder that holds all of them)."""

    root: Path
    home: Path
    state: Path
    cwd: Path


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Env:
    folders = {name: tmp_path / name for name in ("home", "state", "cwd", "tmp")}
    for folder in folders.values():
        folder.mkdir()
    folders["state"].chmod(PRIVATE_HOME_MODE)
    for name, key in (("home", "HOME"), ("state", "YAKIIRE_HOME"), ("tmp", "TMPDIR")):
        monkeypatch.setenv(key, str(folders[name]))
    monkeypatch.chdir(folders["cwd"])
    return Env(tmp_path, folders["home"], folders["state"], folders["cwd"])


@dataclass(frozen=True, slots=True, eq=False)
class Scan:
    """One `scan skill --json` run and the first report document it printed ({} when none)."""

    run: Run
    document: dict[str, object]

    @property
    def exit_code(self) -> int:
        return self.run.exit_code

    @property
    def stderr(self) -> str:
        return self.run.stderr

    @property
    def stdout(self) -> str:
        return self.run.stdout

    @property
    def suppressed(self) -> int:
        return as_int(self.document["suppressed_count"])

    @property
    def score(self) -> int:
        return as_int(as_dict(self.document["risk_assessment"])["score"])

    def issue(self, rule_id: str) -> dict[str, object]:
        found = [
            as_dict(each)
            for each in as_list(self.document["issues"])
            if as_dict(each)["rule_id"] == rule_id
        ]
        assert len(found) == 1, f"{rule_id}: {len(found)} issues"
        return found[0]


def scan(target: Path, *options: str) -> Scan:
    run = invoke("scan", "skill", str(target), "--json", *options)
    document = first_line_object(run.stdout) if run.stdout.strip() else {}
    return Scan(run, document)


def baseline_options(path: Path, tier: str, env: Env) -> list[str]:
    return ["--baseline", str(path), "--tier", tier, "--home", str(env.state)]


def fingerprint_of(plain: Scan, rule_id: str) -> str:
    return as_str(plain.issue(rule_id)["fingerprint"])


def write_baseline(
    path: Path, entries: Iterable[Mapping[str, str]], *, ruleset: str = RULESET_VERSION
) -> Path:
    text = json.dumps({"schema": SCHEMA, "ruleset_version": ruleset, "entries": list(entries)})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def entry(fingerprint: str, rule_id: str, file: str) -> dict[str, str]:
    return {
        "fingerprint": fingerprint,
        "rule_id": rule_id,
        "file": file,
        "reason": "reviewed by hand",
        "approved_by": "alice",
    }


def medium_baseline(path: Path, plain: Scan, *, ruleset: str = RULESET_VERSION) -> Path:
    """A baseline that accepts the medium finding of the bad fixture."""
    accepted = entry(fingerprint_of(plain, MEDIUM_RULE), MEDIUM_RULE, MEDIUM_FILE)
    return write_baseline(path, [accepted], ruleset=ruleset)


def digest_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def approve(
    state: Path, path: Path, *, tier: str = "domain", ruleset: str = RULESET_VERSION
) -> str:
    """Record, in the ledger of `state`, the approval of the bytes of `path`; return their hash."""
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.baseline_event import record_baseline_approval
    from yakiire.supplychain.homecheck import ledger_mirror_path
    from yakiire.supplychain.ledger import Ledger
    from yakiire.supplychain.store import open_store

    sha = digest_of(path)
    conn = open_store(state)
    try:
        clock = SystemClock()
        ledger = Ledger(conn, ledger_mirror_path(state), clock, UlidGenerator(clock))
        record_baseline_approval(
            ledger,
            baseline_sha256=sha,
            tier=tier,
            ruleset_version=ruleset,
            entries=1,
            actor="alice",
            reason="reviewed by hand",
        )
    finally:
        conn.close()
    return sha


# --- with an approval the matching finding is suppressed ----------------------------------------


@pytest.mark.parametrize("tier", ["domain", "external"])
def test_an_approved_baseline_suppresses_the_matching_finding_and_nothing_else(
    env: Env, tier: str
) -> None:
    plain = scan(BAD)
    path = medium_baseline(env.cwd / "baseline.json", plain)
    approve(env.state, path, tier=tier)
    run = scan(BAD, *baseline_options(path, tier, env))
    assert run.exit_code == 1, run.stderr
    assert run.stderr == ""
    assert (plain.suppressed, run.suppressed) == (0, 1)
    assert run.score < plain.score
    assert run.issue(MEDIUM_RULE)["suppressed"] is True
    assert run.issue(CRITICAL_RULE)["suppressed"] is False


@pytest.mark.parametrize("tier", ["domain", "external"])
def test_an_approved_baseline_adds_no_exit_floor_and_changes_nothing_that_it_does_not_match(
    env: Env, tier: str
) -> None:
    plain = scan(CLEAN)
    path = medium_baseline(env.cwd / "baseline.json", scan(BAD))
    approve(env.state, path, tier=tier)
    run = scan(CLEAN, *baseline_options(path, tier, env))
    assert (plain.exit_code, run.exit_code) == (0, 0)
    assert run.stderr == ""
    assert run.stdout == plain.stdout


@pytest.mark.parametrize("tier", ["domain", "external"])
def test_a_critical_finding_is_never_suppressed_even_when_the_baseline_is_approved(
    env: Env, tier: str
) -> None:
    plain = scan(BAD)
    accepted = entry(fingerprint_of(plain, CRITICAL_RULE), CRITICAL_RULE, CRITICAL_FILE)
    path = write_baseline(env.cwd / "baseline.json", [accepted])
    approve(env.state, path, tier=tier)
    run = scan(BAD, *baseline_options(path, tier, env))
    assert run.exit_code == 1, run.stderr
    assert run.suppressed == 0
    assert run.issue(CRITICAL_RULE)["suppressed"] is False
    assert run.stdout == plain.stdout


# --- without a verified approval nothing is suppressed ------------------------------------------


def _approve_nothing(env: Env, path: Path) -> str:
    return "domain"


def _approve_another_file(env: Env, path: Path) -> str:
    other = write_baseline(env.cwd / "other.json", [entry("cd" * 32, MEDIUM_RULE, MEDIUM_FILE)])
    approve(env.state, other)
    return "domain"


def _approve_then_edit_the_file(env: Env, path: Path) -> str:
    approve(env.state, path)
    path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    return "domain"


def _approve_for_the_other_tier(env: Env, path: Path) -> str:
    approve(env.state, path, tier="external")
    return "domain"


def _approve_for_the_other_tier_and_run_external(env: Env, path: Path) -> str:
    approve(env.state, path, tier="domain")
    return "external"


def _approve_for_another_ruleset(env: Env, path: Path) -> str:
    approve(env.state, path, ruleset=OTHER_RULESET)
    return "domain"


def _approve_then_tamper_with_the_mirror(env: Env, path: Path) -> str:
    from yakiire.supplychain.homecheck import ledger_mirror_path

    approve(env.state, path)
    mirror = ledger_mirror_path(env.state)
    data = mirror.read_bytes()
    changed = data.replace(b'"actor":"', b'"actor":"x', 1)
    assert changed != data
    mirror.write_bytes(changed)
    return "domain"


type Arrange = Callable[[Env, Path], str]

UNAPPROVED_CASES: Final[dict[str, Arrange]] = {
    "no-approval-at-all": _approve_nothing,
    "approval-of-another-file": _approve_another_file,
    "file-edited-after-approval": _approve_then_edit_the_file,
    "approved-for-external-run-as-domain": _approve_for_the_other_tier,
    "approved-for-domain-run-as-external": _approve_for_the_other_tier_and_run_external,
    "approved-for-another-ruleset": _approve_for_another_ruleset,
    "ledger-tampered": _approve_then_tamper_with_the_mirror,
}


@pytest.mark.parametrize("arrange", list(UNAPPROVED_CASES.values()), ids=list(UNAPPROVED_CASES))
def test_an_unapproved_baseline_suppresses_nothing_and_the_failing_exit_stays(
    env: Env, arrange: Arrange
) -> None:
    plain = scan(BAD)
    path = medium_baseline(env.cwd / "baseline.json", plain)
    tier = arrange(env, path)
    run = scan(BAD, *baseline_options(path, tier, env))
    assert run.exit_code == plain.exit_code == 1, run.stderr
    assert run.suppressed == 0
    assert run.issue(MEDIUM_RULE)["suppressed"] is False
    assert run.stdout == plain.stdout
    assert UNAPPROVED in run.stderr
    short = digest_of(path)[:SHORT_HASH_CHARS]
    assert f"note: baseline {short} has no verified approval for tier {tier}" in run.stderr
    assert (TAMPERED in run.stderr) is (arrange is _approve_then_tamper_with_the_mirror)


@pytest.mark.parametrize("arrange", list(UNAPPROVED_CASES.values()), ids=list(UNAPPROVED_CASES))
def test_an_unapproved_baseline_makes_a_clean_scan_exit_3_with_the_reason(
    env: Env, arrange: Arrange
) -> None:
    plain = scan(CLEAN)
    path = medium_baseline(env.cwd / "baseline.json", scan(BAD))
    tier = arrange(env, path)
    run = scan(CLEAN, *baseline_options(path, tier, env))
    assert (plain.exit_code, run.exit_code) == (0, 3)
    assert run.stdout == plain.stdout
    assert UNAPPROVED in run.stderr
    assert "partial_coverage" not in run.stderr


# --- tiers, staleness and the need for a tier ---------------------------------------------------


@pytest.mark.parametrize("tier", ["always-on", "core"])
def test_the_tiers_always_on_and_core_ignore_the_baseline_even_when_it_is_approved(
    env: Env, tier: str
) -> None:
    plain = scan(BAD)
    path = medium_baseline(env.cwd / "baseline.json", plain)
    approve(env.state, path)
    run = scan(BAD, *baseline_options(path, tier, env))
    assert run.exit_code == 1, run.stderr
    assert run.suppressed == 0
    assert run.stdout == plain.stdout
    assert IGNORED in run.stderr
    assert UNAPPROVED not in run.stderr
    clean = scan(CLEAN, *baseline_options(path, tier, env))
    assert clean.exit_code == 0, clean.stderr
    assert IGNORED in clean.stderr


@pytest.mark.parametrize("tier", ["always-on", "core"])
def test_an_ignored_baseline_is_not_even_read(env: Env, tier: str) -> None:
    missing = env.cwd / "missing.json"
    run = scan(CLEAN, *baseline_options(missing, tier, env))
    assert run.exit_code == 0, run.stderr
    assert IGNORED in run.stderr


def test_a_stale_baseline_suppresses_nothing_and_ends_with_3_only_when_nothing_fails(
    env: Env,
) -> None:
    plain_bad, plain_clean = scan(BAD), scan(CLEAN)
    path = medium_baseline(env.cwd / "baseline.json", plain_bad, ruleset=OTHER_RULESET)
    approve(env.state, path, ruleset=OTHER_RULESET)
    bad = scan(BAD, *baseline_options(path, "domain", env))
    assert bad.exit_code == 1, bad.stderr
    assert bad.suppressed == 0
    assert bad.stdout == plain_bad.stdout
    clean = scan(CLEAN, *baseline_options(path, "domain", env))
    assert clean.exit_code == 3, clean.stderr
    assert clean.stdout == plain_clean.stdout
    for each in (bad, clean):
        assert STALE in each.stderr
        assert UNAPPROVED not in each.stderr


@pytest.mark.parametrize("with_home", [True, False], ids=["with-home", "default-home"])
def test_a_baseline_without_a_tier_is_a_usage_error_that_scans_and_writes_nothing(
    env: Env, with_home: bool
) -> None:
    path = medium_baseline(env.cwd / "baseline.json", scan(BAD))
    options = ["--baseline", str(path)] + (["--home", str(env.state)] if with_home else [])
    run = scan(BAD, *options)
    assert run.exit_code == 2
    assert run.stdout == ""
    assert "baseline_needs_tier" in run.stderr
    assert not (env.state / "yakiire.db").exists()


# --- where the file lives ------------------------------------------------------------------------


def test_the_baseline_can_live_in_the_working_folder_or_at_the_repository_root(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    plain = scan(BAD)
    repo = env.root / "repo"
    (repo / ".git").mkdir(parents=True)
    deeper = repo / "sub" / "deeper"
    deeper.mkdir(parents=True)
    path = medium_baseline(repo / ".yakiire" / "scan-baseline.json", plain)
    approve(env.state, path)
    monkeypatch.chdir(deeper)
    from_below = scan(BAD, "--baseline", str(path), "--tier", "domain")
    monkeypatch.chdir(repo)
    from_the_root = scan(BAD, "--baseline", ".yakiire/scan-baseline.json", "--tier", "domain")
    for run in (from_below, from_the_root):
        assert run.exit_code == 1, run.stderr
        assert run.suppressed == 1
        assert run.stderr == ""


# --- a file that cannot be used is refused ------------------------------------------------------


def _a_link(env: Env) -> Path:
    real = medium_baseline(env.cwd / "real.json", scan(BAD))
    approve(env.state, real)
    link = env.cwd / "link.json"
    link.symlink_to(real)
    return link


def _a_folder(env: Env) -> Path:
    folder = env.cwd / "folder.json"
    folder.mkdir()
    return folder


def _a_missing_file(env: Env) -> Path:
    return env.cwd / "missing.json"


def _over_one_mib(env: Env) -> Path:
    path = env.cwd / "big.json"
    path.write_bytes(b" " * (ONE_MIB + 1))
    return path


type Make = Callable[[Env], Path]

REFUSED: Final[dict[str, tuple[Make, str]]] = {
    "symlink": (_a_link, "baseline_unreadable"),
    "folder": (_a_folder, "baseline_unreadable"),
    "missing": (_a_missing_file, "baseline_unreadable"),
    "over-one-mib": (_over_one_mib, "baseline_unreadable"),
}


@pytest.mark.parametrize("case", list(REFUSED), ids=list(REFUSED))
def test_a_baseline_that_cannot_be_read_is_exit_2_before_anything_is_scanned(
    env: Env, case: str
) -> None:
    make, reason = REFUSED[case]
    run = scan(CLEAN, *baseline_options(make(env), "domain", env))
    assert run.exit_code == 2
    assert run.stdout == ""
    assert reason in run.stderr


@pytest.mark.parametrize(
    "text",
    [
        f"{CANARY} is not json",
        f'{{"schema": "{SCHEMA}", "note": "{CANARY}"}}',
        " " * ONE_MIB,
    ],
    ids=["not-json", "unknown-key", "exactly-one-mib-of-blanks"],
)
def test_text_that_is_no_baseline_is_exit_2_and_the_text_is_never_echoed(
    env: Env, text: str
) -> None:
    path = env.cwd / "baseline.json"
    path.write_text(text, encoding="utf-8")
    run = scan(CLEAN, *baseline_options(path, "domain", env))
    assert run.exit_code == 2
    assert run.stdout == ""
    assert "baseline_invalid" in run.stderr
    assert CANARY not in run.stderr
