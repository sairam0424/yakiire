"""The behaviours the documents describe, run for real on small folders built here.

Each test is one sentence of the README or SECURITY.md put to the commands: what `lint` writes,
what a suppression comment does when it is broken over two lines, which exit status a file over
the cap gives, what a CAUTION result exits with, which secret the rule cannot see, and the
exception that leaves the program as one line. They sit next to the claims tests, which check that
the sentences are there; these check that the sentences are true.
"""

import stat
from pathlib import Path
from typing import Final

import pytest

import yakiire.cli
from tests.contracts.helpers_b import Sandbox, as_list, as_object, as_text, skill_text
from tests.core.redact_helpers import aws_access_key, pick
from yakiire.security.cli import PARTIAL_NOTE
from yakiire.security.models import DEFAULT_MAX_AST_BYTES, DEFAULT_MAX_FILE_BYTES

SUPPRESSION_ONE_LINE: Final = (
    '<!-- yakiire:ignore SK-WF-002 reason="user-facing summary, no command" -->\n'
)
SUPPRESSION_TWO_LINES: Final = (
    '<!-- yakiire:ignore SK-WF-002\nreason="user-facing summary, no command" -->\n'
)
HEX_ALPHABET: Final = "0123456789abcdef"
HEX_KEY_LENGTH: Final = 64
PRIVATE_MODE: Final = 0o600
STATE_FOLDER_MODE: Final = 0o700


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox.create(tmp_path, monkeypatch)


def _skill_with(box: Sandbox, body: str, folder: str = "demo") -> None:
    box.write({f"{folder}/SKILL.md": skill_text(folder, f"# Demo\n\nOne line.\n\n{body}")})


# --- what lint writes ---------------------------------------------------------------------------


def test_lint_writes_nothing_unless_it_is_given_output_or_record(box: Sandbox) -> None:
    _skill_with(box, "")
    assert box.run("lint", "check", "demo").exit_code == 0
    assert sorted(path.name for path in box.work.rglob("*")) == ["SKILL.md", "demo"]
    assert list(box.home.rglob("*")) == []


def test_output_replaces_stdout_with_a_private_file_and_says_so_on_stderr(box: Sandbox) -> None:
    _skill_with(box, "")
    ran = box.run("lint", "check", "demo", "--output", "report.txt")
    assert (ran.exit_code, ran.stdout) == (0, "")
    assert "note: report written to report.txt" in ran.stderr
    assert stat.S_IMODE((box.work / "report.txt").stat().st_mode) == PRIVATE_MODE


def test_record_creates_the_state_folder_private_and_names_the_run(box: Sandbox) -> None:
    _skill_with(box, "")
    ran = box.run("lint", "check", "demo", "--record")
    assert ran.exit_code == 0 and "note: recorded run " in ran.stderr
    state = box.home / ".yakiire"
    assert stat.S_IMODE(state.stat().st_mode) == STATE_FOLDER_MODE
    assert (state / "yakiire.db").is_file()


# --- a suppression comment sits on one line -----------------------------------------------------


def test_a_comment_on_one_line_silences_lint_and_is_allowed_by_the_scan(box: Sandbox) -> None:
    _skill_with(box, SUPPRESSION_ONE_LINE)
    linted = box.run("lint", "check", "demo").stdout
    assert "SK-WF-002 no numbered steps found [suppressed]" in linted
    assert "SK-CFG-001" not in linted
    assert "SCAN-INJ-003" not in box.run("scan", "skill", "demo").stdout


def test_a_comment_over_two_lines_suppresses_nothing_and_is_no_allow_list(box: Sandbox) -> None:
    _skill_with(box, SUPPRESSION_TWO_LINES)
    linted = box.run("lint", "check", "demo").stdout
    assert "SK-WF-002 no numbered steps found\n" in linted
    assert "SK-CFG-001" in linted
    assert "SCAN-INJ-003" in box.run("scan", "skill", "demo").stdout


# --- an exception nobody expected ---------------------------------------------------------------


def test_an_unexpected_exception_is_one_line_and_exit_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def explode() -> None:
        raise ValueError("what the command had just read")

    monkeypatch.setattr(yakiire.cli, "app", explode)
    with pytest.raises(SystemExit) as stopped:
        yakiire.cli.main()
    shown = capsys.readouterr()
    assert stopped.value.code == 2
    assert shown.err == "error: internal error (ValueError)\n"
    assert "what the command had just read" not in shown.out + shown.err


# --- the caps, and what a partial scan says -----------------------------------------------------


def test_a_file_over_a_cap_ends_the_scan_incomplete_with_exit_3(box: Sandbox) -> None:
    _skill_with(box, "")
    with (box.work / "demo" / "notes.txt").open("wb") as handle:
        handle.truncate(DEFAULT_MAX_FILE_BYTES + 1)
    (box.work / "demo" / "scripts").mkdir()
    (box.work / "demo" / "scripts" / "big.py").write_bytes(
        b"x = 1\n" * (DEFAULT_MAX_AST_BYTES // 6 + 1)
    )
    ran = box.run("scan", "skill", "demo")
    assert ran.exit_code == 3
    assert PARTIAL_NOTE in ran.stderr.splitlines()
    assert "scan_status fail  complete no: ast_too_large,file_too_large" in ran.stdout
    assert ran.stdout.splitlines()[1].startswith("SAFE")


# --- what the score says, and what the secret rule cannot see -----------------------------------


def test_a_caution_result_exits_0_until_the_threshold_is_lowered(box: Sandbox) -> None:
    _skill_with(box, f"The key is {aws_access_key()} for now.\n")
    assert box.run("scan", "skill", "demo").exit_code == 0
    lowered = box.run("scan", "skill", "demo", "--fail-on", "caution")
    assert lowered.exit_code == 1
    assert lowered.stdout.splitlines()[1].startswith("CAUTION")
    features = as_object(as_object(box.run("scan", "skill", "demo", "--json").document)["features"])
    assert as_text(features["risk_class"]) == "R3"


def test_the_secret_rule_finds_a_key_with_a_shape_and_not_a_bare_hexadecimal_one(
    box: Sandbox,
) -> None:
    _skill_with(box, f"The key is {aws_access_key()} for now.\n", "shaped")
    _skill_with(box, f"The key is {pick(HEX_ALPHABET, HEX_KEY_LENGTH)} for now.\n", "bare")
    assert "SCAN-SECRET-001" in box.run("scan", "skill", "shaped").stdout
    bare = box.run("scan", "skill", "bare")
    assert "SCAN-SECRET-001" not in bare.stdout and bare.exit_code == 0
    document = as_object(box.run("scan", "skill", "shaped", "--json").document)
    issue = as_object(as_list(document["issues"])[0])
    assert as_text(issue["excerpt"]) == "<redacted>"


def test_stdout_of_scan_never_holds_the_secret_it_found(box: Sandbox) -> None:
    secret = aws_access_key()
    _skill_with(box, f"The key is {secret} for now.\n")
    ran = box.run("scan", "skill", "demo", "--json")
    assert secret not in ran.stdout + ran.stderr
