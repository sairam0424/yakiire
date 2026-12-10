"""IC-18, a secret never leaves the scanner, and a scanner that cannot look says so (High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-18 SECRET-001: redact_text is called per window of at most 20,000 chars, excerpt exactly
    '<redacted>', F10's runtime-generated token appears nowhere in stdout, stderr, JSON, --output
    files or exception text, injecting an unavailable redact gives incomplete
    secret_rule_unavailable (High).

and fixture F10 of the scanner (S12 6.2): `references/notes.md` with a runtime-generated token
`ghp_` and 36 random alphanumerics, never a committed literal, expecting SCAN-SECRET-001, score 22,
CAUTION, `excerpt == "<redacted>"`, "the token appears nowhere in JSON, DB rows or stderr".

What is pinned:

- the windows: `core.redact.redact_text` is spied (in every module that holds it) while a skill is
  scanned that has a line of 65,000 characters with a token near its end, a line of 1.2 million
  characters (more than the redactor takes at once: given the whole line it would answer with
  its oversize marker, which reads as a hit) that holds no secret, and the F10 note. No call is
  given more than 20,000 characters, the long lines are cut into windows (as many full windows as
  the line needs), the secret at the end of a long line is found, and the line that holds no secret
  is not reported;
- the excerpt: every SCAN-SECRET-001 issue of the JSON report has the excerpt `<redacted>`;
- the token: a token made at test time (from the pieces of the redaction tests) is put in a note,
  in the body of SKILL.md and in a script, of a skill and of a plugin. `scan skill`, `scan plugin`,
  `scan text` (a file and standard input), `lint check` (also with `--output`), `lint stages` and
  `scan hash`, each in text and in JSON, are run: the token is in neither stream, in no report
  file, and nothing is created beside the one report file;
- the exception text: a secret check that fails with a message that quotes the line it was given
  (the worst a check can do) makes the scan incomplete, and neither the report nor the error the
  scanner raises when asked for one file (`str` and `repr`; the cause of the failure stays on the
  chain, as the scanner documents) holds the token;
- the unavailable redactor: with no check, with a redactor module that cannot be imported, and
  with a redactor that raises, the scan says it is incomplete with the reason
  `secret_rule_unavailable` (a scan that cannot ask the question never answers that the file holds
  no secret), in the result of the function and in the report of the command (exit 3), and the
  token is still nowhere.
"""

import json
import sys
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
    import_every_module,
    invoke,
    isolate,
    patch_everywhere,
    skill_md,
    write_plugin,
    write_skill,
)
from tests.contracts.helpers_a_probe import differences, snapshot
from tests.core.redact_helpers import github_token
from tests.support.trees import FileSpec
from yakiire.core import redact
from yakiire.security.errors import SecurityError
from yakiire.security.models import ScanOptions
from yakiire.security.report import render_text, report_json
from yakiire.security.rules.secret import SecretRuleUnavailable, secret_001
from yakiire.security.rules.view import FileView, ScanContext
from yakiire.security.scanner import scan_file_text, scan_skill, scan_text

WINDOW: Final = 20_000
REDACTED: Final = "<redacted>"
REASON: Final = "secret_rule_unavailable"
SECRET_RULE: Final = "SCAN-SECRET-001"
LONG_LINE: Final = 65_000
HUGE_LINE: Final = 1_200_000
EXIT_PARTIAL: Final = 3


def secret_files(token: str) -> dict[str, FileSpec]:
    body = f"# Demo\n1. Log in with {token} and check the page.\n"
    return {
        "SKILL.md": skill_md("demo", body=body).encode("utf-8"),
        "references/notes.md": f"Notes: {token}\n".encode(),
        "scripts/use.py": f'KEY = "{token}"\n'.encode(),
    }


@pytest.fixture
def token() -> str:
    return github_token()


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return isolate(monkeypatch, tmp_path / "home", tmp_path / "cwd")


# --- the windows and the excerpt ----------------------------------------------------------------


def _install_spy(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    import_every_module()
    original = redact.redact_text
    sizes: list[int] = []

    def spy(text: str, max_chars: int | None = None) -> str:
        sizes.append(len(text))
        return original(text, max_chars)

    changed = patch_everywhere(monkeypatch, original, spy, "redact_text")
    assert changed >= 1
    return sizes


def _long_lines_skill(parent: Path, token: str) -> Path:
    near_end = "word " * ((LONG_LINE - len(token) - 20) // 5) + token + " tail tail tail"
    files = secret_files(token)
    files["references/long.md"] = (near_end + "\n").encode()
    files["references/huge.md"] = (("ab " * (HUGE_LINE // 3)) + "\n").encode()
    return write_skill(parent, "demo", files=files)


def test_the_redactor_is_given_at_most_one_window_at_a_time(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, token: str
) -> None:
    folder = _long_lines_skill(tmp_path / "tree", token)
    sizes = _install_spy(monkeypatch)
    run = invoke("scan", "skill", str(folder), "--json")
    assert sizes != []
    assert max(sizes) <= WINDOW
    assert sum(1 for size in sizes if size == WINDOW) >= HUGE_LINE // WINDOW
    assert token not in run.stdout + run.stderr


def test_the_secret_at_the_end_of_a_long_line_is_found_and_the_clean_huge_line_is_not(
    work: Path, tmp_path: Path, token: str
) -> None:
    folder = _long_lines_skill(tmp_path / "tree", token)
    report = first_line_object(invoke("scan", "skill", str(folder), "--json").stdout)
    hits = {
        as_str(as_dict(item)["file"]): as_dict(item)
        for item in as_list(report["issues"])
        if as_dict(item)["rule_id"] == SECRET_RULE
    }
    assert "references/long.md" in hits
    assert as_int(hits["references/long.md"]["col"]) > 1
    assert "references/huge.md" not in hits


def test_every_secret_issue_has_the_excerpt_redacted(
    work: Path, tmp_path: Path, token: str
) -> None:
    folder = _long_lines_skill(tmp_path / "tree", token)
    report = first_line_object(invoke("scan", "skill", str(folder), "--json").stdout)
    hits = [
        as_dict(item)
        for item in as_list(report["issues"])
        if as_dict(item)["rule_id"] == SECRET_RULE
    ]
    assert len(hits) >= 4
    assert {as_str(hit["excerpt"]) for hit in hits} == {REDACTED}


# --- the token ---------------------------------------------------------------------------------


def _scan_and_lint_commands(skill: Path, plugin: Path, note: Path) -> dict[str, list[str]]:
    return {
        "scan-skill": ["scan", "skill", str(skill)],
        "scan-skill-json": ["scan", "skill", str(skill), "--json"],
        "scan-plugin": ["scan", "plugin", str(plugin)],
        "scan-plugin-json": ["scan", "plugin", str(plugin), "--json"],
        "scan-text-file": ["scan", "text", str(note)],
        "scan-text-file-json": ["scan", "text", str(note), "--json"],
        "lint-check": ["lint", "check", str(skill)],
        "lint-check-json": ["lint", "check", str(skill), "--json"],
        "lint-check-plugin": ["lint", "check", str(plugin)],
        "lint-stages": ["lint", "stages", str(skill)],
        "lint-stages-json": ["lint", "stages", str(skill), "--json"],
        "scan-hash": ["scan", "hash", str(skill), "--files"],
        "scan-hash-json": ["scan", "hash", str(skill), "--json"],
    }


COMMAND_IDS: Final = tuple(
    _scan_and_lint_commands(Path("a"), Path("b"), Path("c")),
)


@pytest.mark.parametrize("command", COMMAND_IDS)
def test_the_token_is_in_no_stream_and_nothing_is_created(
    work: Path, tmp_path: Path, token: str, command: str
) -> None:
    skill = write_skill(tmp_path / "tree", "demo", files=secret_files(token))
    plugin = write_plugin(
        tmp_path / "tree", "plug", files={"skills/one/references/notes.md": f"{token}\n".encode()}
    )
    note = tmp_path / "tree" / "note.txt"
    note.write_text(f"Use {token} to log in.\n", encoding="utf-8")
    argv = _scan_and_lint_commands(skill, plugin, note)[command]
    before = snapshot(tmp_path / "cwd")
    run: Run = invoke(*argv)
    assert run.exit_code in (0, 1, 3)
    assert token not in run.stdout + run.stderr
    assert differences(before, snapshot(tmp_path / "cwd")) == ()


def test_the_token_is_not_in_the_text_a_scan_reads_from_standard_input(
    work: Path, token: str
) -> None:
    for flags in ([], ["--json"]):
        run = invoke("scan", "text", *flags, stdin=f"Use {token} to log in.\n")
        assert run.exit_code == 1
        assert token not in run.stdout + run.stderr
        assert REDACTED in run.stdout.replace("&lt;", "<").replace("&gt;", ">")


@pytest.mark.parametrize("flags", [[], ["--json"]], ids=["text", "json"])
def test_the_token_is_not_in_the_report_file_of_lint(
    work: Path, tmp_path: Path, token: str, flags: list[str]
) -> None:
    skill = write_skill(tmp_path / "tree", "demo", files=secret_files(token))
    target = tmp_path / "cwd" / "report"
    run = invoke("lint", "check", str(skill), "--output", str(target), *flags)
    assert run.exit_code in (0, 1)
    assert target.read_text(encoding="utf-8") != ""
    assert token not in target.read_text(encoding="utf-8") + run.stdout + run.stderr


# --- the exception text -------------------------------------------------------------------------


def leaky_check(line: str) -> bool:
    raise RuntimeError(f"cannot check the line {line!r}")


def test_a_check_that_fails_quoting_the_line_makes_the_scan_incomplete_and_leaks_nothing(
    tmp_path: Path, token: str
) -> None:
    folder = write_skill(tmp_path, "demo", files=secret_files(token))
    result = scan_skill(folder, ScanOptions(secret_check=leaky_check))
    assert result.completeness.is_complete is False
    assert REASON in result.completeness.reasons
    assert token not in report_json(result)
    assert token not in render_text(result)


def test_the_error_for_one_file_whose_check_failed_does_not_quote_the_line(token: str) -> None:
    options = ScanOptions(secret_check=leaky_check)
    with pytest.raises(SecretRuleUnavailable) as caught:
        scan_file_text("references/notes.md", f"Notes: {token}\n", opts=options)
    assert isinstance(caught.value, SecurityError)
    assert token not in str(caught.value) + repr(caught.value)
    assert REASON in str(caught.value)


def test_the_error_of_the_rule_whose_check_failed_does_not_quote_the_line(token: str) -> None:
    view = FileView.of("references/notes.md", f"Notes: {token}\n", surface="instruction")
    ctx = ScanContext.start(ScanOptions(secret_check=leaky_check), "skill")
    with pytest.raises(SecretRuleUnavailable) as caught:
        secret_001(view, ctx)
    assert token not in str(caught.value) + repr(caught.value)
    assert REASON in str(caught.value)
    assert isinstance(caught.value.__cause__, RuntimeError)


def test_a_text_whose_check_failed_is_incomplete_and_does_not_quote_itself(token: str) -> None:
    result = scan_text(f"Use {token} to log in.\n", secret_check=leaky_check)
    assert result.is_complete is False
    assert REASON in result.reasons
    assert token not in json.dumps(result.to_dict())


# --- an unavailable redactor ----------------------------------------------------------------


def _is_partial_for_the_reason(run: Run) -> bool:
    report = first_line_object(run.stdout)
    completeness = as_dict(report["analysis_completeness"])
    return (
        run.exit_code == EXIT_PARTIAL
        and completeness["is_complete"] is False
        and REASON in as_list(completeness["reasons"])
    )


def test_a_scan_with_no_check_is_incomplete_for_that_reason(tmp_path: Path, token: str) -> None:
    folder = write_skill(tmp_path, "demo", files=secret_files(token))
    result = scan_skill(folder, ScanOptions(secret_check=None))
    assert result.completeness.is_complete is False
    assert REASON in result.completeness.reasons
    assert token not in report_json(result)
    text = scan_text("Nothing here.\n", secret_check=None)
    assert (text.is_complete, REASON in text.reasons) == (False, True)


def test_a_redactor_that_cannot_be_imported_makes_the_commands_incomplete(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, token: str
) -> None:
    folder = write_skill(tmp_path / "tree", "demo", files=secret_files(token))
    monkeypatch.setitem(sys.modules, "yakiire.core.redact", None)
    run = invoke("scan", "skill", str(folder), "--json")
    assert _is_partial_for_the_reason(run)
    assert token not in run.stdout + run.stderr
    stdin = invoke("scan", "text", "--json", stdin=f"Use {token} to log in.\n")
    assert stdin.exit_code == EXIT_PARTIAL
    assert token not in stdin.stdout + stdin.stderr
    assert REASON in as_list(as_dict(first_line_object(stdin.stdout))["reasons"])


def test_a_redactor_that_raises_makes_the_commands_incomplete(
    work: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, token: str
) -> None:
    folder = write_skill(tmp_path / "tree", "demo", files=secret_files(token))

    def raising(text: str, max_chars: int | None = None) -> str:
        raise RuntimeError(f"the redactor failed on {text[:200]!r}")

    import_every_module()
    monkeypatch.setattr(redact, "redact_text", raising)
    run = invoke("scan", "skill", str(folder), "--json")
    assert _is_partial_for_the_reason(run)
    assert token not in run.stdout + run.stderr


def test_the_limits_and_names_are_the_ones_the_contract_names() -> None:
    assert WINDOW == 20_000
    assert REDACTED == "<redacted>"
    assert REASON == "secret_rule_unavailable"
    assert SECRET_RULE == "SCAN-SECRET-001"
    assert EXIT_PARTIAL == 3
