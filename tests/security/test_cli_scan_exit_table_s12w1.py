"""The exit table of `scan skill` and `scan plugin` over real runs (S12-B, contract section 9).

Precedence 2 over 1 over 3 over 0. 0: no result reaches `--fail-on`, every file was read and no
floor applies. 1: a result reaches `--fail-on` (a merged SkillSpector recommendation counts). 2: a
usage error or a refusal (`--home` alone, an unsafe home, SkillSpector requested while the HOME
config does not enable it, a bad output destination, a report that cannot be written, a path that
cannot be scanned). 3: partial coverage, a stale baseline or a requested SkillSpector run that
failed, only when nothing fails. SkillSpector is a stand-in script first (and alone) on PATH; it
runs only with `--skillspector` and only when the `config.yaml` of the yakiire HOME has both
`scanner.skillspector.enabled` and `scanner.skillspector.osv_ack` true. `--record` stores the final
exit code, and `scan plugin` starts the scanner once, on the plugin root.
"""

import json
import sqlite3
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import (
    Run,
    as_dict,
    as_list,
    as_str,
    first_line_object,
    invoke,
    skill_md,
    write_plugin,
)
from tests.security.cli_helpers import build_all
from tests.supplychain.test_skillspector_run_s12p2 import Fake, good_report, install, issue

PRIVATE_HOME_MODE: Final = 0o700
OPEN_HOME_MODE: Final = 0o755
SCHEMA: Final = "yakiire.security.baseline/1"
ENABLING: Final = "scanner:\n  skillspector:\n    enabled: true\n    osv_ack: true\n"
HOME_ALONE: Final = "--home needs --record, --baseline or --skillspector"
PARTIAL_NOTE: Final = "reason: partial_coverage"
STALE_RULESET: Final = "0.0.1"
COUNTER: Final = (
    "#!{python}\n"
    "import os\n"
    "import sys\n"
    "with open({counter!r}, 'a', encoding='utf-8') as handle:\n"
    "    handle.write('run\\n')\n"
    "os.execv({real!r}, [{real!r}, *sys.argv[1:]])\n"
)


@dataclass(frozen=True, slots=True, eq=False)
class Env:
    """Fresh folders: `home` (HOME), `state` (YAKIIRE_HOME, mode 0700), `cwd`, `targets` (where the
    scanned folders are built) and `root` (the folder that holds all of them)."""

    root: Path
    home: Path
    state: Path
    cwd: Path
    targets: Path


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Env:
    folders = {name: tmp_path / name for name in ("home", "state", "cwd", "tmp", "targets")}
    for folder in folders.values():
        folder.mkdir()
    folders["state"].chmod(PRIVATE_HOME_MODE)
    for name, key in (("home", "HOME"), ("state", "YAKIIRE_HOME"), ("tmp", "TMPDIR")):
        monkeypatch.setenv(key, str(folders[name]))
    monkeypatch.chdir(folders["cwd"])
    return Env(tmp_path, folders["home"], folders["state"], folders["cwd"], folders["targets"])


@pytest.fixture
def skills(env: Env) -> dict[str, str]:
    """The folders clean, caution, bad (a critical finding) and partial (a file too large)."""
    return build_all(env.targets)


def run_skill(*args: str) -> Run:
    return invoke("scan", "skill", *args, "--json")


def document(run: Run) -> dict[str, object]:
    return first_line_object(run.stdout)


def static_part(report: Mapping[str, object]) -> dict[str, object]:
    """The report without `external` and without `report_sha256`, the hash of the whole body."""
    return {key: value for key, value in report.items() if key not in ("external", "report_sha256")}


def recommendation_of(report: Mapping[str, object]) -> str:
    return as_str(as_dict(report["risk_assessment"])["recommendation"])


def score_of(report: Mapping[str, object]) -> object:
    return as_dict(report["risk_assessment"])["score"]


def verdict_of(report: Mapping[str, object]) -> dict[str, object] | None:
    found = as_dict(report["external"])["skillspector"]
    return None if found is None else as_dict(found)


def plant(
    env: Env,
    monkeypatch: pytest.MonkeyPatch,
    *,
    report: bytes | Mapping[str, object] | None = None,
    exit_code: int = 0,
    config: str | None = ENABLING,
    executable: bool = True,
) -> Fake:
    """A stand-in `skillspector` first (and alone) on PATH and a HOME config (None: no file)."""
    folder = env.root / "fake"
    folder.mkdir()
    fake = install(folder, report=good_report() if report is None else report, exit_code=exit_code)
    if not executable:
        (fake.bin_dir / "skillspector").unlink()
    if config is not None:
        (env.state / "config.yaml").write_text(config, encoding="utf-8")
    monkeypatch.setenv("PATH", str(fake.bin_dir))
    return fake


def count_runs(fake: Fake, counter: Path) -> None:
    """Put a script in front of the stand-in that notes each start in `counter`, then runs it."""
    start = fake.bin_dir / "skillspector"
    moved = fake.bin_dir / "skillspector-real"
    start.rename(moved)
    text = COUNTER.format(python=sys.executable, counter=str(counter), real=str(moved))
    start.write_text(text, encoding="utf-8")
    start.chmod(0o755)


def runs_of(counter: Path) -> int:
    return len(counter.read_text(encoding="utf-8").splitlines()) if counter.exists() else 0


def stale_baseline(path: Path) -> Path:
    entries = [
        {
            "fingerprint": "ab" * 32,
            "rule_id": "SCAN-DOC-001",
            "file": "SKILL.md",
            "reason": "reviewed by hand",
            "approved_by": "alice",
        }
    ]
    path.write_text(
        json.dumps({"schema": SCHEMA, "ruleset_version": STALE_RULESET, "entries": entries}),
        encoding="utf-8",
    )
    return path


def recorded_exit_codes(state: Path) -> list[int]:
    conn = sqlite3.connect(f"file:{state / 'yakiire.db'}?mode=ro", uri=True)
    try:
        rows = conn.execute("SELECT exit_code FROM sec_scan_run ORDER BY id").fetchall()
    finally:
        conn.close()
    return [int(row[0]) for row in rows]


# --- 0 and 1 -------------------------------------------------------------------------------------


def test_0_for_a_clean_scan_and_the_new_options_change_neither_the_report_nor_the_exit(
    env: Env, skills: dict[str, str]
) -> None:
    plain = run_skill(skills["clean"])
    assert plain.exit_code == 0, plain.stderr
    assert list(env.state.iterdir()) == []
    tiered = run_skill(skills["clean"], "--tier", "domain")
    assert (tiered.exit_code, tiered.stdout, tiered.stderr) == (0, plain.stdout, "")
    assert list(env.state.iterdir()) == []
    recorded = run_skill(skills["clean"], "--record", "--tier", "domain", "--home", str(env.state))
    assert (recorded.exit_code, recorded.stdout) == (0, plain.stdout)
    assert "note: recorded run " in recorded.stderr


def test_1_when_a_result_reaches_fail_on_with_and_without_the_new_options(
    env: Env, skills: dict[str, str]
) -> None:
    assert run_skill(skills["bad"]).exit_code == 1
    assert run_skill(skills["caution"]).exit_code == 0
    assert run_skill(skills["caution"], "--fail-on", "caution").exit_code == 1
    recorded = run_skill(skills["bad"], "--record", "--home", str(env.state))
    assert recorded.exit_code == 1, recorded.stderr


# --- 2 -------------------------------------------------------------------------------------------


def test_2_for_home_alone_before_anything_is_scanned_even_for_a_failing_scan(
    env: Env, skills: dict[str, str]
) -> None:
    run = run_skill(skills["bad"], "--home", str(env.state))
    assert run.exit_code == 2
    assert run.stdout == ""
    assert HOME_ALONE in run.stderr


@pytest.mark.parametrize("option", ["--record", "--skillspector"])
@pytest.mark.parametrize("how", ["open-mode", "symlink"])
def test_2_for_an_unsafe_home_and_nothing_is_scanned_or_written(
    env: Env, skills: dict[str, str], how: str, option: str
) -> None:
    if how == "open-mode":
        env.state.chmod(OPEN_HOME_MODE)
        home, reason = env.state, "home_mode_open"
    else:
        home, reason = env.root / "linked", "home_is_symlink"
        home.symlink_to(env.state)
    run = run_skill(skills["bad"], option, "--home", str(home))
    assert run.exit_code == 2, run.stderr
    assert run.stdout == ""
    assert reason in run.stderr
    assert list(env.state.iterdir()) == []


def _a_link_to_nothing(env: Env) -> Path:
    link = env.cwd / "report.json"
    link.symlink_to(env.root / "elsewhere.json")
    return link


def _a_link_to_a_file(env: Env) -> Path:
    target = env.root / "victim.txt"
    target.write_text("keep me", encoding="utf-8")
    link = env.cwd / "report.json"
    link.symlink_to(target)
    return link


def _a_folder(env: Env) -> Path:
    folder = env.cwd / "report.json"
    folder.mkdir()
    return folder


@pytest.mark.parametrize("make", [_a_link_to_nothing, _a_link_to_a_file, _a_folder])
def test_2_for_a_bad_output_destination_before_anything_is_scanned(
    env: Env, skills: dict[str, str], make: Callable[[Env], Path]
) -> None:
    destination = make(env)
    run = run_skill(skills["bad"], "--output", str(destination))
    assert run.exit_code == 2, run.stderr
    assert run.stdout == ""
    assert not (env.root / "elsewhere.json").exists()
    victim = env.root / "victim.txt"
    assert not victim.exists() or victim.read_text(encoding="utf-8") == "keep me"


def test_2_when_the_report_cannot_be_written_even_though_the_scan_failed_with_1(
    env: Env, skills: dict[str, str]
) -> None:
    blocker = env.cwd / "blocker"
    blocker.write_text("a file, not a folder", encoding="utf-8")
    run = run_skill(skills["bad"], "--output", str(blocker / "report.json"))
    assert run.exit_code == 2, run.stderr
    assert run.stdout == ""
    assert "cannot write" in run.stderr


@pytest.mark.parametrize("other", ["bad", "partial", "clean"])
def test_2_for_a_path_that_cannot_be_scanned_beats_1_and_3(
    env: Env, skills: dict[str, str], other: str
) -> None:
    run = run_skill(str(env.cwd / "missing"), skills[other])
    assert run.exit_code == 2, run.stderr
    assert "error:" in run.stderr


DISABLED: Final[dict[str, str | None]] = {
    "no-config": None,
    "enabled-only": "scanner:\n  skillspector:\n    enabled: true\n",
    "osv-ack-only": "scanner:\n  skillspector:\n    osv_ack: true\n",
    "both-false": "scanner:\n  skillspector:\n    enabled: false\n    osv_ack: false\n",
}


@pytest.mark.parametrize("config", list(DISABLED.values()), ids=list(DISABLED))
def test_2_when_skillspector_is_requested_and_the_home_config_does_not_enable_both_keys(
    env: Env, skills: dict[str, str], monkeypatch: pytest.MonkeyPatch, config: str | None
) -> None:
    fake = plant(env, monkeypatch, config=config)
    run = run_skill(skills["clean"], "--skillspector")
    assert run.exit_code == 2, run.stderr
    assert run.stdout == ""
    assert "skillspector_disabled" in run.stderr
    assert not fake.ran


def test_2_a_config_of_the_project_or_of_the_scanned_folder_never_enables_it(
    env: Env, skills: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = plant(env, monkeypatch, config=None)
    places = (env.cwd / "config.yaml", env.cwd / ".yakiire" / "config.yaml")
    for place in (*places, Path(skills["clean"]) / "config.yaml"):
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_text(ENABLING, encoding="utf-8")
    run = run_skill(skills["clean"], "--skillspector")
    assert run.exit_code == 2, run.stderr
    assert "skillspector_disabled" in run.stderr
    assert not fake.ran


# --- 3 -------------------------------------------------------------------------------------------


def test_3_for_an_incomplete_scan(env: Env, skills: dict[str, str]) -> None:
    run = run_skill(skills["partial"])
    assert run.exit_code == 3, run.stderr
    assert PARTIAL_NOTE in run.stderr


def test_3_for_a_stale_baseline_only_when_nothing_fails(env: Env, skills: dict[str, str]) -> None:
    path = stale_baseline(env.cwd / "baseline.json")
    options = ["--baseline", str(path), "--tier", "domain", "--home", str(env.state)]
    clean = run_skill(skills["clean"], *options)
    assert clean.exit_code == 3, clean.stderr
    assert "reason: baseline_stale" in clean.stderr
    assert PARTIAL_NOTE not in clean.stderr
    assert run_skill(skills["bad"], *options).exit_code == 1


# exit status of the stand-in, the report it writes (None: a valid one), whether it is installed
# and the reason that must come back
FAILURES: Final[dict[str, tuple[int, bytes | None, bool, str]]] = {
    "exit-status-2": (2, None, True, "skillspector_exit_2"),
    "report-is-no-json": (0, b"not json", True, "skillspector_report_invalid"),
    "not-installed": (0, None, False, "skillspector_not_found"),
}


@pytest.mark.parametrize("case", list(FAILURES), ids=list(FAILURES))
def test_a_failed_skillspector_leaves_the_static_result_and_exit_3_when_nothing_fails(
    env: Env, skills: dict[str, str], monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    status, report_bytes, installed, token = FAILURES[case]
    plant(env, monkeypatch, report=report_bytes, exit_code=status, executable=installed)
    plain = document(run_skill(skills["clean"]))
    run = run_skill(skills["clean"], "--skillspector")
    assert run.exit_code == 3, run.stderr
    report = document(run)
    assert static_part(report) == static_part(plain)
    assert verdict_of(report) == {"error": token}
    assert f"reason: {token}" in run.stderr
    assert PARTIAL_NOTE not in run.stderr


def test_a_failed_skillspector_does_not_lower_a_failing_exit_and_loses_to_a_usage_error(
    env: Env, skills: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    plant(env, monkeypatch, exit_code=2)
    failing = run_skill(skills["bad"], "--skillspector")
    assert failing.exit_code == 1, failing.stderr
    assert "reason: skillspector_exit_2" in failing.stderr
    unusable = run_skill(str(env.cwd / "missing"), skills["clean"], "--skillspector")
    assert unusable.exit_code == 2, unusable.stderr


# --- SkillSpector: when it runs and what it changes ---------------------------------------------


def test_it_runs_only_with_the_flag_and_only_then_is_a_verdict_in_the_report(
    env: Env, skills: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = plant(env, monkeypatch)
    plain = run_skill(skills["clean"])
    assert plain.exit_code == 0, plain.stderr
    assert not fake.ran
    assert verdict_of(document(plain)) is None
    flagged = run_skill(skills["clean"], "--skillspector")
    assert flagged.exit_code == 0, flagged.stderr
    assert fake.ran
    assert verdict_of(document(flagged)) is not None


def test_the_verdict_raises_the_recommendation_and_fail_on_sees_it(
    env: Env, skills: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    report = good_report(recommendation="CAUTION", score=40, severity="MEDIUM", issues=[issue()])
    plant(env, monkeypatch, report=report)
    plain = document(run_skill(skills["clean"]))
    assert recommendation_of(plain) == "SAFE"
    run = run_skill(skills["clean"], "--skillspector")
    assert run.exit_code == 0, run.stderr
    merged = document(run)
    assert recommendation_of(merged) == "CAUTION"
    assert score_of(merged) == score_of(plain)
    verdict = verdict_of(merged)
    assert verdict is not None
    assert verdict["recommendation"] == "CAUTION"
    assert len(as_list(verdict["issues"])) == 1
    assert run_skill(skills["clean"], "--fail-on", "caution").exit_code == 0
    strict = run_skill(skills["clean"], "--skillspector", "--fail-on", "caution")
    assert strict.exit_code == 1, strict.stderr


def test_a_do_not_install_verdict_fails_the_default_gate_of_a_clean_skill(
    env: Env, skills: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    report = good_report(recommendation="DO_NOT_INSTALL", score=90, severity="HIGH")
    plant(env, monkeypatch, report=report, exit_code=1)
    run = run_skill(skills["clean"], "--skillspector")
    assert run.exit_code == 1, run.stderr
    assert recommendation_of(document(run)) == "DO_NOT_INSTALL"


def test_a_safe_verdict_never_lowers_our_recommendation_or_the_exit(
    env: Env, skills: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    plant(env, monkeypatch, report=good_report(recommendation="SAFE"))
    plain = document(run_skill(skills["bad"]))
    run = run_skill(skills["bad"], "--skillspector")
    assert run.exit_code == 1, run.stderr
    merged = document(run)
    assert recommendation_of(merged) == recommendation_of(plain) == "DO_NOT_INSTALL"
    assert score_of(merged) == score_of(plain)


# --- --record and scan plugin --------------------------------------------------------------------

RECORDED: Final = {
    "clean": ([], 0),
    "bad": ([], 1),
    "partial": ([], 3),
    "clean-with-a-failed-skillspector": (["--skillspector"], 3),
}


@pytest.mark.parametrize("case", list(RECORDED), ids=list(RECORDED))
def test_record_stores_the_final_exit_code(
    env: Env, skills: dict[str, str], monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    extra, expected = RECORDED[case]
    if extra:
        plant(env, monkeypatch, exit_code=2)
    folder = skills[case.split("-")[0]]
    run = run_skill(folder, "--record", "--home", str(env.state), *extra)
    assert run.exit_code == expected, run.stderr
    assert recorded_exit_codes(env.state) == [expected]


def test_scan_plugin_starts_the_scanner_once_on_the_plugin_root(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    more = {"skills/two/SKILL.md": skill_md("two").encode("utf-8")}
    plugin = write_plugin(env.targets, files=more)
    fake = plant(env, monkeypatch, report=good_report(recommendation="CAUTION", score=40))
    counter = env.root / "starts.txt"
    count_runs(fake, counter)
    run = invoke("scan", "plugin", str(plugin), "--skillspector", "--json")
    assert run.exit_code == 0, run.stderr
    assert runs_of(counter) == 1
    assert Path(str(fake.seen()["argv"][2])).resolve() == plugin.resolve()
    report = first_line_object(run.stdout)
    assert verdict_of(as_dict(report["plugin"])) is not None
    skills = as_list(report["skills"])
    assert len(skills) == 2
    assert [verdict_of(as_dict(each)) for each in skills] == [None, None]
    assert recommendation_of(as_dict(report["plugin"])) == "CAUTION"


def test_scan_skill_starts_the_scanner_once_for_each_path(
    env: Env, skills: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = plant(env, monkeypatch)
    counter = env.root / "starts.txt"
    count_runs(fake, counter)
    run = run_skill(skills["clean"], skills["caution"], "--skillspector")
    assert run.exit_code == 0, run.stderr
    assert runs_of(counter) == 2
