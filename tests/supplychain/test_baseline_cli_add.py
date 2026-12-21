"""`scan baseline add` (wave 2, S12-C, U10): the baseline file and the ledger event it records.

End to end with the real consumer: after `add`, `SupplychainScanExtension.prepare` (the code behind
`scan --baseline`) must honour the file for the tier and ruleset it was approved for and for no
other, and every refusal must leave no file, no ledger row and no event. The app is built with
`build_baseline_app(deps)`, so the terminal, the clock and the current folder are scripted and the
real terminal is never touched. The code under test is imported inside the helpers.
"""

import dataclasses
import hashlib
import json
import os
import stat
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
from typer.testing import CliRunner, Result

from tests.supplychain.lock_cli_support import (
    Answer,
    FakeTerminal,
    RecordingSink,
    challenge_from_writes,
    loaded_after_import,
    make_home,
)
from tests.supplychain.lock_write_support import FIXED_MS, FIXTURES, detail_of, stored_rows_of

if TYPE_CHECKING:
    from yakiire.security.baseline import Tier
    from yakiire.security.extension import Prepared

RULESET = "1.0.0"
REASON = "reviewed by hand"
REPORT_SCHEMA = "yakiire.security.scan-report/1"
DEFAULT_NAME = ".yakiire/scan-baseline.json"
UNAPPROVED = "reason: baseline_unapproved"
HEAVY = ("typer", "sqlite3", "ruamel")
CHANNEL_PREFIX = "[tty_challenge] "


def _issue(
    number: int,
    *,
    file: str | None = None,
    severity: str = "medium",
    suppressed: bool = False,
    rule_id: str = "SCAN-EXEC-001",
) -> dict[str, object]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "file": file if file is not None else f"scripts/f{number}.sh",
        "line": number,
        "suppressed": suppressed,
        "fingerprint": f"{number:02x}" * 32,
    }


def _report(
    issues: Sequence[object], *, ruleset: str = RULESET, schema: str = REPORT_SCHEMA
) -> dict[str, object]:
    return {
        "schema": schema,
        "scanner": {"name": "yakiire-scan", "version": "1.0.0", "ruleset_version": ruleset},
        "issues": list(issues),
    }


class Harness:
    """One home, one scripted terminal and one recording sink behind one way to run `add`."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        stdin_tty: bool = True,
        stdout_tty: bool = True,
        answers: Sequence[Answer] | None = None,
        environ: dict[str, str] | None = None,
        git_marker: bool = True,
    ) -> None:
        self.home = make_home(tmp_path)
        self.cwd = tmp_path / "cwd"
        self.cwd.mkdir()
        if git_marker:
            (self.cwd / ".git").mkdir()
        self.terminal = FakeTerminal(
            stdin_tty=stdin_tty,
            stdout_tty=stdout_tty,
            answers=[challenge_from_writes] if answers is None else answers,
        )
        self.sink = RecordingSink()
        self.environ = {} if environ is None else environ
        self.report_path = self.write_report([_issue(1)])
        self.initial_home = self.home_names()
        self.initial_cwd = self.cwd_names()

    def write_report(self, issues: Sequence[object], name: str = "report.json", **kw: Any) -> Path:
        path = self.cwd / name
        path.write_text(json.dumps(_report(issues, **kw)))
        return path

    def home_names(self) -> list[str]:
        return sorted(each.name for each in self.home.iterdir())

    def cwd_names(self) -> list[str]:
        return sorted(each.name for each in self.cwd.iterdir())

    def rows(self) -> list[dict[str, Any]]:
        return stored_rows_of(self.home)

    @property
    def baseline_file(self) -> Path:
        return self.cwd / DEFAULT_NAME

    def invoke(self, *args: str) -> Result:
        from yakiire.core.clock import FixedClock
        from yakiire.supplychain.cli_baseline import build_baseline_app
        from yakiire.supplychain.lock_context import default_deps

        deps = dataclasses.replace(
            default_deps(),
            clock=FixedClock(FIXED_MS),
            environ=self.environ,
            terminal=self.terminal,
            sink=self.sink,
            cwd=self.cwd,
        )
        return CliRunner().invoke(
            build_baseline_app(deps), ["add", *args, "--home", str(self.home)]
        )

    def add(
        self,
        *extra: str,
        tier: str = "domain",
        reason: str = REASON,
        report: str = "report.json",
    ) -> Result:
        return self.invoke("--from-report", report, "--tier", tier, "--reason", reason, *extra)


def _reasons(result: Result) -> list[str]:
    return result.stderr.splitlines()


def _prepare(home: Path, baseline: Path, tier: str) -> "Prepared":
    from yakiire.security.extension import ScanExtras
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

    extras = ScanExtras(baseline=baseline, tier=cast("Tier | None", tier), home=home)
    return SupplychainScanExtension({}).prepare(extras, ruleset_version=RULESET)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _assert_refused(harness: Harness, result: Result, reason: str) -> None:
    assert result.exit_code == 2, result.stderr
    assert f"reason: {reason}" in _reasons(result)
    assert harness.rows() == []
    assert harness.sink.events == []
    assert harness.home_names() == harness.initial_home
    assert not (harness.cwd / ".yakiire").exists()
    assert harness.cwd_names() == harness.initial_cwd


# --- the approved path, with the real consumer --------------------------------------------------


def test_add_of_a_real_report_is_honoured_by_scan_baseline_for_its_tier_only(
    tmp_path: Path,
) -> None:
    from yakiire.security.baseline import load_baseline
    from yakiire.security.scanner import scan_skill

    harness = Harness(tmp_path)
    report = scan_skill(FIXTURES / "f02-curlbash").to_dict()
    (harness.cwd / "real.json").write_text(json.dumps(report))
    issues = cast("list[dict[str, Any]]", report["issues"])
    medium = [each for each in issues if each["severity"] == "medium"]
    assert len(medium) == 1

    result = harness.add("--as", "alice", report="real.json")

    assert result.exit_code == 0, result.stderr
    baseline = load_baseline(harness.baseline_file)
    assert [each.fingerprint for each in baseline.entries] == [medium[0]["fingerprint"]]
    assert baseline.entries[0].approved_by == "alice"
    assert baseline.entries[0].reason == REASON
    honoured = _prepare(harness.home, harness.baseline_file, "domain")
    assert honoured.baseline is not None
    assert honoured.baseline_sha256 == _sha(harness.baseline_file)
    assert honoured.exit_floor == 0
    refused = _prepare(harness.home, harness.baseline_file, "external")
    assert refused.baseline is None
    assert refused.exit_floor == 3
    assert UNAPPROVED in refused.notes


def test_an_external_baseline_is_honoured_for_external_and_not_for_domain(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    result = harness.add(tier="external")

    assert result.exit_code == 0, result.stderr
    assert _prepare(harness.home, harness.baseline_file, "external").baseline is not None
    other = _prepare(harness.home, harness.baseline_file, "domain")
    assert other.baseline is None
    assert UNAPPROVED in other.notes


def test_the_event_names_the_hash_of_the_bytes_written_and_keeps_the_channel_in_the_reason(
    tmp_path: Path,
) -> None:
    harness = Harness(tmp_path)

    result = harness.add("--as", "alice")

    assert result.exit_code == 0, result.stderr
    (row,) = harness.rows()
    digest = _sha(harness.baseline_file)
    assert row["event"] == "baseline"
    assert row["subject_key"] == f"baseline:{digest}"
    assert row["actor"] == "alice"
    assert detail_of(row) == {
        "baseline_sha256": digest,
        "tier": "domain",
        "ruleset_version": RULESET,
        "entries": 1,
        "reason": f"{CHANNEL_PREFIX}{REASON}",
    }
    assert harness.sink.events == []


def test_json_output_is_one_line_with_the_frozen_keys(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    result = harness.add("--json")

    assert result.exit_code == 0, result.stderr
    assert result.stdout.count("\n") == 1
    digest = _sha(harness.baseline_file)
    assert json.loads(result.stdout) == {
        "ok": True,
        "action": "baseline",
        "key": f"baseline:{digest}",
        "folder_hash": digest,
        "tier": "domain",
    }
    assert list(json.loads(result.stdout)) == ["ok", "action", "key", "folder_hash", "tier"]


def test_the_entries_leave_out_suppressed_critical_and_repeated_findings(tmp_path: Path) -> None:
    from yakiire.security.baseline import load_baseline

    harness = Harness(tmp_path)
    harness.write_report(
        [
            _issue(3, file="b.sh"),
            _issue(1, file="a.sh"),
            _issue(2, file="a.sh", suppressed=True),
            _issue(4, file="c.sh", severity="critical"),
            _issue(1, file="a.sh"),
        ]
    )

    result = harness.add()

    assert result.exit_code == 0, result.stderr
    entries = load_baseline(harness.baseline_file).entries
    assert [(each.file, each.fingerprint) for each in entries] == [
        ("a.sh", "01" * 32),
        ("b.sh", "03" * 32),
    ]


def test_a_second_add_with_a_changed_report_gives_a_second_event_and_another_hash(
    tmp_path: Path,
) -> None:
    harness = Harness(tmp_path, answers=[challenge_from_writes, challenge_from_writes])
    assert harness.add().exit_code == 0
    first = _sha(harness.baseline_file)
    harness.write_report([_issue(1), _issue(2)])

    second = harness.add()

    assert second.exit_code == 0, second.stderr
    changed = _sha(harness.baseline_file)
    assert changed != first
    hashes = [detail_of(row)["baseline_sha256"] for row in harness.rows()]
    assert hashes == [first, changed]
    assert _prepare(harness.home, harness.baseline_file, "domain").baseline is not None


def test_the_screen_shows_the_facts_five_pairs_and_the_challenge_of_the_hash(
    tmp_path: Path,
) -> None:
    harness = Harness(tmp_path)
    harness.write_report([_issue(number) for number in range(1, 8)])

    result = harness.add()

    assert result.exit_code == 0, result.stderr
    text = "".join(harness.terminal.writes)
    digest = _sha(harness.baseline_file)
    assert "tier: domain" in text
    assert f"ruleset: {RULESET}" in text
    assert "entries: 7, showing the 5 most severe" in text
    assert "severities: medium 7" in text
    assert text.count("\n  - SCAN-EXEC-001 medium scripts/f") == 5
    assert f"hash: {digest[:12]}" in text
    assert digest[12:] not in text
    assert f"Type {digest[:8]}-" in text
    assert harness.terminal.read_limits == [1024]


def test_the_screen_counts_the_severities_and_shows_the_most_severe_entries_first(
    tmp_path: Path,
) -> None:
    """The five entries on the screen are the most severe ones, whatever order the report lists
    them in, and a tally says how many entries of each severity the approval covers (M2)."""
    harness = Harness(tmp_path)
    issues = [_issue(number, severity="low") for number in range(1, 7)]
    issues += [_issue(7, severity="high", file="z/last.sh"), _issue(8, severity="medium")]
    harness.write_report(issues)

    result = harness.add()

    assert result.exit_code == 0, result.stderr
    lines = "".join(harness.terminal.writes).splitlines()
    assert "severities: high 1, medium 1, low 6" in lines
    shown = [line for line in lines if line.startswith("  - ")]
    assert len(shown) == 5
    assert shown[0] == "  - SCAN-EXEC-001 high z/last.sh"
    assert shown[1].startswith("  - SCAN-EXEC-001 medium ")
    assert all(" low " in line for line in shown[2:])
    assert "entries: 8, showing the 5 most severe" in lines


def test_a_severity_word_that_is_not_known_is_counted_last_and_shown_escaped(
    tmp_path: Path,
) -> None:
    harness = Harness(tmp_path)
    harness.write_report([_issue(1, severity="odd\x1b[2Jword"), _issue(2, severity="low")])

    result = harness.add()

    assert result.exit_code == 0, result.stderr
    text = "".join(harness.terminal.writes)
    assert "\x1b" not in text
    assert "severities: low 1, odd\\x1b[2Jword 1" in text.splitlines()


def test_a_file_name_that_could_drive_a_display_is_shown_escaped(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    harness.write_report([_issue(1, file="evil\u202egnp.sh")])

    result = harness.add()

    assert result.exit_code == 0, result.stderr
    text = "".join(harness.terminal.writes)
    assert "\u202e" not in text
    assert "evil" in text


def test_the_path_of_the_baseline_file_is_shown_escaped_on_the_screen(tmp_path: Path) -> None:
    """The `file:` line of the screen is the one place the operator's own --file text is shown: a
    folder name that holds an escape byte must not reach the terminal as a control sequence."""
    harness = Harness(tmp_path)
    (harness.cwd / "out").mkdir()
    name = "out/ba\x1b[2Jse.json"

    result = harness.add("--file", name)

    assert result.exit_code == 0, result.stderr
    text = "".join(harness.terminal.writes)
    assert "\x1b" not in text
    shown = [line for line in text.splitlines() if line.startswith("file: ")]
    assert len(shown) == 1
    assert shown[0].endswith("ba\\x1b[2Jse.json")


# --- where the file goes ------------------------------------------------------------------------


def test_the_default_path_is_in_the_repository_root_found_from_a_deeper_folder(
    tmp_path: Path,
) -> None:
    harness = Harness(tmp_path, git_marker=False)
    repo = tmp_path / "repo"
    deep = repo / "a" / "b"
    deep.mkdir(parents=True)
    (repo / ".git").write_text("gitdir: elsewhere")
    harness.cwd = deep
    harness.write_report([_issue(1)])

    result = harness.add()

    assert result.exit_code == 0, result.stderr
    assert (repo / DEFAULT_NAME).is_file()
    assert not (deep / ".yakiire").exists()


def test_without_a_git_entry_the_default_path_is_in_the_current_folder(tmp_path: Path) -> None:
    harness = Harness(tmp_path, git_marker=False)
    assert not any(os.path.lexists(each / ".git") for each in (harness.cwd, *harness.cwd.parents))

    result = harness.add()

    assert result.exit_code == 0, result.stderr
    assert harness.baseline_file.is_file()


def test_the_file_option_chooses_the_path_and_makes_no_project_folder(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    (harness.cwd / "out").mkdir()

    result = harness.add("--file", "out/base.json")

    assert result.exit_code == 0, result.stderr
    assert (harness.cwd / "out" / "base.json").is_file()
    assert not (harness.cwd / ".yakiire").exists()
    assert _prepare(harness.home, harness.cwd / "out" / "base.json", "domain").baseline is not None


def test_a_file_path_that_cannot_be_written_is_lock_write_failed_and_records_nothing(
    tmp_path: Path,
) -> None:
    harness = Harness(tmp_path)

    result = harness.add("--file", "no-such-folder/base.json")

    assert result.exit_code == 2
    assert "reason: lock_write_failed" in _reasons(result)
    assert harness.rows() == []
    assert not (harness.cwd / "no-such-folder").exists()


@pytest.mark.parametrize(("umask", "mode"), [(0o022, 0o644), (0o002, 0o664), (0o000, 0o666)])
def test_the_file_mode_is_0666_minus_the_umask(tmp_path: Path, umask: int, mode: int) -> None:
    harness = Harness(tmp_path)
    previous = os.umask(umask)
    try:
        result = harness.add()
    finally:
        os.umask(previous)

    assert result.exit_code == 0, result.stderr
    assert stat.S_IMODE(harness.baseline_file.stat().st_mode) == mode


# --- the refusals: no file, no row, no event ----------------------------------------------------


@pytest.mark.parametrize(
    ("flags", "reason"),
    [
        ({"stdin_tty": False}, "approval_requires_terminal"),
        ({"stdout_tty": False}, "approval_requires_terminal"),
        ({"stdin_tty": False, "stdout_tty": False}, "approval_requires_terminal"),
        ({"answers": ["not-the-challenge"]}, "approval_challenge_failed"),
        ({"answers": [None]}, "approval_challenge_failed"),
        ({"answers": [""]}, "approval_challenge_failed"),
        ({"answers": ["\u00e9" * 14]}, "approval_challenge_failed"),
        ({"answers": ["x" * 3000]}, "approval_challenge_failed"),
    ],
)
def test_a_refused_approval_writes_no_file_no_row_and_no_event(
    tmp_path: Path, flags: dict[str, Any], reason: str
) -> None:
    harness = Harness(tmp_path, **flags)

    result = harness.add()

    _assert_refused(harness, result, reason)
    if reason == "approval_requires_terminal":
        assert harness.terminal.events == []


def test_the_challenge_is_new_at_each_call_and_an_old_answer_does_not_pass(tmp_path: Path) -> None:
    (tmp_path / "one").mkdir()
    (tmp_path / "two").mkdir()
    first = Harness(tmp_path / "one")
    assert first.add().exit_code == 0
    old = "".join(first.terminal.writes)
    challenge = old[old.rindex("Type ") + 5 :].split(" ", 1)[0]
    second = Harness(tmp_path / "two", answers=[challenge])

    result = second.add()

    assert result.exit_code == 2
    assert "reason: approval_challenge_failed" in _reasons(result)
    assert second.rows() == []


def test_an_unsafe_home_is_refused_before_the_report_is_read(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    (harness.cwd / "report.json").write_text("not json at all")
    harness.home.chmod(0o755)

    result = harness.add()

    assert result.exit_code == 2
    assert "reason: unsafe_home" in _reasons(result)
    assert "detail: home_mode_open" in _reasons(result)
    assert harness.terminal.events == []
    assert harness.rows() == []
    assert not (harness.cwd / ".yakiire").exists()


@pytest.mark.parametrize("tier", ["core", "always-on", "Domain", "", "nonsense"])
def test_a_tier_that_cannot_honour_a_baseline_is_bad_usage(tmp_path: Path, tier: str) -> None:
    harness = Harness(tmp_path)

    result = harness.add(tier=tier)

    _assert_refused(harness, result, "bad_usage")
    assert harness.terminal.events == []


@pytest.mark.parametrize("missing", ["--from-report", "--tier", "--reason"])
def test_a_missing_required_option_is_bad_usage(tmp_path: Path, missing: str) -> None:
    harness = Harness(tmp_path)
    options = {"--from-report": "report.json", "--tier": "domain", "--reason": REASON}
    args = [part for name, value in options.items() if name != missing for part in (name, value)]

    result = harness.invoke(*args)

    _assert_refused(harness, result, "bad_usage")


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("ab", "bad_usage"),
        ("   ", "bad_usage"),
        ("a\x1bb", "bad_text"),
        ("a\u202eb", "bad_text"),
        ("x" * 201, "bad_text"),
    ],
)
def test_a_reason_that_is_not_3_to_200_plain_characters_is_refused(
    tmp_path: Path, reason: str, expected: str
) -> None:
    harness = Harness(tmp_path)

    result = harness.add(reason=reason)

    _assert_refused(harness, result, expected)
    assert harness.terminal.events == []


def test_an_actor_with_a_control_character_is_bad_text(tmp_path: Path) -> None:
    harness = Harness(tmp_path)

    result = harness.add("--as", "al\x1bice")

    _assert_refused(harness, result, "bad_text")


def test_an_actor_from_the_environment_with_a_control_character_is_bad_text(
    tmp_path: Path,
) -> None:
    harness = Harness(tmp_path, environ={"YAKIIRE_ACTOR": "al\x1bice"})

    result = harness.add()

    _assert_refused(harness, result, "bad_text")


def _plugin_report() -> dict[str, object]:
    return {
        "is_complete": True,
        "plugin": _report([_issue(1)]),
        "recommendation": "ok",
        "skills": [],
    }


@pytest.mark.parametrize(
    ("document", "reason"),
    [
        ("not json at all", "bad_usage"),
        (json.dumps(_report([_issue(1)], schema="other/1")), "bad_usage"),
        (json.dumps(_plugin_report()), "bad_usage"),
        (json.dumps({"schema": REPORT_SCHEMA, "findings": []}), "bad_usage"),
        (json.dumps([1, 2]), "bad_usage"),
        (json.dumps(_report([])), "bad_usage"),
        (
            json.dumps(_report([_issue(1, suppressed=True), _issue(2, severity="critical")])),
            "bad_usage",
        ),
        (json.dumps(_report(["no"])), "bad_usage"),
        (json.dumps(_report([{**_issue(1), "suppressed": None}])), "bad_usage"),
        (json.dumps(_report([{**_issue(1), "fingerprint": 7}])), "bad_usage"),
        (json.dumps({"schema": REPORT_SCHEMA, "scanner": {}, "issues": []}), "bad_usage"),
        (json.dumps(_report([{**_issue(1), "fingerprint": "xyz"}])), "baseline_invalid"),
        (json.dumps(_report([_issue(1, rule_id="NO-SUCH-RULE")])), "baseline_invalid"),
        (json.dumps(_report([_issue(1, file="../outside.sh")])), "baseline_invalid"),
        (json.dumps(_report([_issue(1)], ruleset="not a version!")), "baseline_invalid"),
    ],
)
def test_a_report_that_cannot_become_a_baseline_is_refused_before_the_prompt(
    tmp_path: Path, document: str, reason: str
) -> None:
    harness = Harness(tmp_path)
    (harness.cwd / "report.json").write_text(document)

    result = harness.add()

    _assert_refused(harness, result, reason)
    assert harness.terminal.events == []


def test_a_report_that_is_missing_or_a_link_is_refused(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    (harness.cwd / "link.json").symlink_to(harness.report_path)
    harness.initial_cwd = harness.cwd_names()

    for name in ("missing.json", "link.json"):
        result = harness.add(report=name)
        assert result.exit_code == 2
        assert any(line.startswith("reason: ") for line in _reasons(result))
        assert harness.rows() == []
        assert not (harness.cwd / ".yakiire").exists()
    assert harness.terminal.events == []


def test_a_report_over_4_mib_is_refused(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    (harness.cwd / "report.json").write_text(" " * ((4 << 20) + 1))

    result = harness.add()

    assert result.exit_code == 2
    assert harness.rows() == []
    assert harness.terminal.events == []


@pytest.mark.parametrize("option", ["--yes", "--force", "--approve", "--output"])
def test_no_option_can_approve_or_force(tmp_path: Path, option: str) -> None:
    harness = Harness(tmp_path)

    result = harness.add(option)

    assert result.exit_code == 2
    assert "No such option" in result.output
    assert harness.rows() == []
    assert not (harness.cwd / ".yakiire").exists()
    assert harness.terminal.events == []


def test_a_configuration_switch_in_the_home_or_the_project_cannot_turn_the_approval_off(
    tmp_path: Path,
) -> None:
    harness = Harness(tmp_path, stdin_tty=False)
    switch = "scanner:\n  approve_without_tty: true\n"
    (harness.home / "config.yaml").write_text(switch)
    (harness.cwd / "config.yaml").write_text(switch)
    harness.initial_home = harness.home_names()
    harness.initial_cwd = harness.cwd_names()

    result = harness.add()

    _assert_refused(harness, result, "approval_requires_terminal")
    assert harness.terminal.events == []


# --- the ledger fails after the file is written -------------------------------------------------


def test_a_ledger_that_cannot_be_written_leaves_a_file_that_approves_nothing(
    tmp_path: Path,
) -> None:
    harness = Harness(tmp_path)
    folder = harness.home / "security"
    folder.mkdir(mode=0o700)
    folder.chmod(0o500)
    try:
        assert not os.access(folder, os.W_OK), "run this test as a user that is not root"
        result = harness.add()
    finally:
        folder.chmod(0o700)

    assert result.exit_code == 2
    assert "reason: ledger_write_failed" in _reasons(result)
    assert harness.baseline_file.is_file()
    assert harness.rows() == []
    refused = _prepare(harness.home, harness.baseline_file, "domain")
    assert refused.baseline is None
    assert refused.baseline_sha256 is None
    assert UNAPPROVED in refused.notes
    assert refused.exit_floor == 3


# --- the import rule ----------------------------------------------------------------------------


def test_importing_the_module_loads_no_typer_sqlite_or_ruamel(tmp_path: Path) -> None:
    loaded = loaded_after_import("yakiire.supplychain.cli_baseline", cwd=tmp_path)

    heavy = sorted(
        name
        for name in loaded
        if any(name == each or name.startswith(f"{each}.") for each in HEAVY)
    )
    assert heavy == []
