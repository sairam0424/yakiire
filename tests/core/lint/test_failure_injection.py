"""Failure injection (S01 6): a file, a folder or a program that is broken on purpose, one by one.

Each case goes through the command (`yakiire lint check`), so what is pinned is what a user sees:
the exit code, the finding with its place and its words, the notes on standard error and their
order, and the status of every rule that did not run. The broken inputs are a file cut inside its
frontmatter, bytes that are not text, a file over the size cap, a frontmatter nested 64 KiB deep or
built as an alias bomb, links that loop or lead nowhere, a file the system will not let us read,
a folder of a thousand skills, a `claude` that is missing, silent or gives no answer, and a path
that begins with a hyphen. None of them may hang, raise or print a traceback.
"""

import os
import time
from pathlib import Path
from typing import Final

import pytest
from typer.testing import Result

from tests.core.lint.claude_fakes import PRINT_ANSWER, calls, canned, install_fake
from tests.core.lint.cli_helpers import crowded_skills_folder, lint, plain
from tests.core.lint.jsonview import obj, objs, parse, skills_of
from tests.core.lint.property_strategies import lint_folder_all
from tests.support.adversarial import alias_bomb, deep_flow_yaml, run_cli
from tests.support.trees import copy_fixture, write_tree
from yakiire.core.lint.claude_validate import run_validate
from yakiire.core.skillfmt.constants import MAX_SKILL_MD_BYTES

GOOD_FRONT: Final = b"---\nname: x\ndescription: Use when asked.\n---\n"
GOOD_BODY_START: Final = "---\nname: x\ndescription: Use when asked.\n"
RULES_OF_A_SKILL: Final = 44
UNCLOSED: Final = "the frontmatter is never closed: no --- line follows it"
NOT_OPENED: Final = "the file does not start with a --- line, so it has no frontmatter"
LEADING_BLANK: Final = "the first line is blank, so the file has no frontmatter"
SKIPPED_NOTE: Final = (
    "note: plugin: claude plugin validate gave no usable answer, so SK-EXT-001 was skipped"
)
CAP_NOTE: Final = "note: skills: more than 500 skills; only the first 500 were read"
PLUGINS_ONLY_NOTE: Final = (
    "note: --claude-validate checks plugin roots only, and no plugin root was found under the "
    "given paths; claude was not run"
)
CLAUDE_TIMEOUT_S: Final = 1.0
NESTING_BUDGET_S: Final = 1.0
DISCOVERY_CAP: Final = 500

# The rules that pass on a file whose text cannot be used at all, and on one whose frontmatter
# is cut or missing.
PASS_ON_NO_TEXT: Final = (
    "SK-LAY-001",
    "SK-LAY-003",
    "SK-REF-003",
    "SK-SCRIPT-001",
    "SK-SEC-001",
)
PASS_ON_NO_FRONTMATTER: Final = (
    "SK-BODY-001",
    "SK-LAY-001",
    "SK-LAY-002",
    "SK-LAY-003",
    "SK-PORT-002",
    "SK-REF-003",
    "SK-SCRIPT-001",
    "SK-SEC-001",
    "SK-SEC-003",
)


@pytest.fixture
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _skill(parent: Path, data: bytes, name: str = "x") -> Path:
    return write_tree(parent / name, {"SKILL.md": data})


def _checked(args: list[str]) -> tuple[Result, dict[str, object]]:
    result = lint("check", *args, "--json")
    return result, parse(result.stdout)


def _findings(body: dict[str, object]) -> list[tuple[str, str, int, int, str, str]]:
    """(rule, severity, line, column, reason, message) of every finding of a report."""
    found = [item for skill in skills_of(body) for item in objs(skill["findings"])]
    return [
        (
            str(item["rule_id"]),
            str(item["severity"]),
            int(str(item["line"])),
            int(str(item["col"])),
            str(obj(item["data"])["reason"]),
            str(item["message"]),
        )
        for item in found
    ]


def _by_status(root: Path) -> dict[str, list[str]]:
    """Rule ids by status for the one skill of `root`, with every rule of the registry run."""
    (result,) = lint_folder_all(root).skills
    grouped: dict[str, list[str]] = {}
    for row in result.outcomes:
        grouped.setdefault(row.status, []).append(row.spec.id)
    return grouped


# --- a file cut inside its frontmatter ----------------------------------------------------------

CUTS: Final = {
    "mid-line": b"---\nname: x\ndesc",
    "mid-value": b"---\nname: x\ndescription: Use wh",
    "after-a-key": b"---\nname: x\n",
    "after-the-delimiter": b"---\n",
    "the-delimiter-alone": b"---",
    "with-crlf": b"---\r\nname: x\r\n",
}


@pytest.mark.parametrize("data", CUTS.values(), ids=list(CUTS))
def test_a_file_cut_inside_its_frontmatter_is_one_error_at_the_start_of_the_file(
    in_tmp: Path, data: bytes
) -> None:
    _skill(in_tmp, data)
    result, body = _checked(["x"])
    assert result.exit_code == 1 and result.stderr == ""
    assert _findings(body) == [("SK-FM-002", "error", 1, 1, "unclosed", UNCLOSED)]


def test_the_text_of_a_cut_file_is_the_finding_its_hint_and_the_summary(in_tmp: Path) -> None:
    _skill(in_tmp, CUTS["mid-line"])
    result = lint("check", "x")
    assert result.stdout.splitlines() == [
        f"x/SKILL.md:1:1: error SK-FM-002 {UNCLOSED}",
        "  hint: close the frontmatter with a --- line",
        "1 skill, 1 error, 0 warnings, 0 infos; blocking 1; gate FAIL (tier domain)",
    ]
    assert result.stderr == ""


def test_a_cut_file_has_one_failed_rule_eleven_that_pass_and_the_rest_skipped(
    tmp_path: Path,
) -> None:
    grouped = _by_status(_skill(tmp_path, CUTS["mid-line"]))
    assert grouped["fail"] == ["SK-FM-002"]
    assert sorted(grouped["pass"]) == sorted(["SK-FM-001", "SK-FM-003", *PASS_ON_NO_FRONTMATTER])
    assert len(grouped["skipped"]) == RULES_OF_A_SKILL - 1 - 11
    assert set(grouped) == {"fail", "pass", "skipped"}


# --- bytes that are not text ------------------------------------------------------------------


NOT_TEXT: Final = {
    "a lone NUL byte": (b"\x00", "SK-LAY-002", "nul_byte", "SKILL.md contains a NUL byte"),
    "a NUL byte in the frontmatter": (
        b"---\nname: x\n\x00\n---\n",
        "SK-LAY-002",
        "nul_byte",
        "SKILL.md contains a NUL byte",
    ),
    "bytes that are not UTF-8": (
        b"---\nname: \xff\xfe\n---\n",
        "SK-LAY-002",
        "not_utf8",
        "SKILL.md is not valid UTF-8",
    ),
    "bytes that are not UTF-8 and a NUL byte": (
        b"\xff\x00",
        "SK-LAY-002",
        "nul_byte",
        "SKILL.md contains a NUL byte",
    ),
    "a file over the size cap by one byte": (
        b"x" * (MAX_SKILL_MD_BYTES + 1),
        "SK-LAY-002",
        "file_too_large",
        "SKILL.md is larger than 1,048,576 bytes",
    ),
    "a file of 2 MiB": (
        b"x" * (2 * MAX_SKILL_MD_BYTES),
        "SK-LAY-002",
        "file_too_large",
        "SKILL.md is larger than 1,048,576 bytes",
    ),
}


@pytest.mark.parametrize(
    ("data", "rule", "reason", "message"), NOT_TEXT.values(), ids=list(NOT_TEXT)
)
def test_a_file_that_cannot_be_used_as_text_is_one_error_and_no_text_rule_runs(
    in_tmp: Path, data: bytes, rule: str, reason: str, message: str
) -> None:
    _skill(in_tmp, data)
    result, body = _checked(["x"])
    assert result.exit_code == 1 and result.stderr == ""
    assert _findings(body) == [(rule, "error", 1, 1, reason, message)]
    grouped = _by_status(in_tmp / "x")
    assert grouped["fail"] == ["SK-LAY-002"]
    assert grouped["pass"] == list(PASS_ON_NO_TEXT)
    assert len(grouped["skipped"]) == RULES_OF_A_SKILL - 1 - len(PASS_ON_NO_TEXT)
    assert set(grouped) == {"fail", "pass", "skipped"}


def test_a_file_of_2_mib_with_text_that_every_text_rule_would_flag_gets_no_other_finding(
    in_tmp: Path,
) -> None:
    flagged = b"zero\xe2\x80\x8bwidth and C:\\Users\\me\\x.md and /Users/me/x\n"
    text = GOOD_FRONT + flagged * ((2 * MAX_SKILL_MD_BYTES) // len(flagged))
    _skill(in_tmp, text)
    result, body = _checked(["x"])
    assert result.exit_code == 1
    assert [item[0] for item in _findings(body)] == ["SK-LAY-002"]
    skill = skills_of(body)[0]
    rows = {str(row["rule_id"]): str(row["status"]) for row in objs(skill["checks"])}
    assert {rows[rule] for rule in ("SK-SEC-003", "SK-PORT-002", "SK-BODY-001")} == {"skipped"}


def test_a_file_exactly_at_the_size_cap_is_read_and_only_the_workflow_rules_give_up(
    in_tmp: Path,
) -> None:
    _skill(in_tmp, GOOD_FRONT + b"y" * (MAX_SKILL_MD_BYTES - len(GOOD_FRONT)))
    result, body = _checked(["x"])
    body_chars = f"{MAX_SKILL_MD_BYTES - len(GOOD_FRONT):,}"
    cut = (
        f"WorkflowBodyTooLarge: the body has {body_chars} characters; "
        "the workflow rules read at most 65,536"
    )
    assert result.exit_code == 3 and body["coverage"] == "partial"
    assert [item[0] for item in _findings(body)] == ["SK-BODY-002", "SK-DESC-006"]
    errors = objs(body["internal_errors"])
    assert [(item["rule_id"], item["file"], item["exception"]) for item in errors] == [
        (f"SK-WF-00{number}", "x/SKILL.md", cut) for number in (1, 2, 3, 4)
    ]
    assert result.stderr.splitlines() == [
        "note: 1 line(s) over 10,000 characters were not read by the pattern rules",
        *(f"note: rule SK-WF-00{number} failed on x/SKILL.md: {cut}" for number in (1, 2, 3, 4)),
    ]


# --- files with nothing in them ----------------------------------------------------------------

# An empty file has no text at all, so the rules that need text are skipped; a file of one blank
# or one newline has text, and they run.
PASS_ON_EMPTY: Final = sorted([*PASS_ON_NO_TEXT, "SK-LAY-002"])
PASS_ON_BLANKS: Final = sorted(["SK-FM-002", "SK-FM-003", *PASS_ON_NO_FRONTMATTER])
BLANKS: Final = {
    "an empty file": (b"", LEADING_BLANK, "leading_blank_line", PASS_ON_EMPTY),
    "one newline": (b"\n", LEADING_BLANK, "leading_blank_line", PASS_ON_BLANKS),
    "two newlines": (b"\n\n", LEADING_BLANK, "leading_blank_line", PASS_ON_BLANKS),
    "one carriage return and line feed": (
        b"\r\n",
        LEADING_BLANK,
        "leading_blank_line",
        PASS_ON_BLANKS,
    ),
    "one tab": (b"\t", NOT_OPENED, "no_opening_delimiter", PASS_ON_BLANKS),
    "one blank": (b" ", NOT_OPENED, "no_opening_delimiter", PASS_ON_BLANKS),
    "a tab and a newline": (b"\t\n", NOT_OPENED, "no_opening_delimiter", PASS_ON_BLANKS),
}


@pytest.mark.parametrize(
    ("data", "message", "reason", "passing"), BLANKS.values(), ids=list(BLANKS)
)
def test_a_file_of_blanks_has_no_frontmatter_and_is_not_a_cut_one(
    in_tmp: Path, data: bytes, message: str, reason: str, passing: list[str]
) -> None:
    _skill(in_tmp, data)
    result, body = _checked(["x"])
    assert result.exit_code == 1 and result.stderr == ""
    assert _findings(body) == [("SK-FM-001", "error", 1, 1, reason, message)]
    grouped = _by_status(in_tmp / "x")
    assert grouped["fail"] == ["SK-FM-001"]
    assert sorted(grouped["pass"]) == passing
    assert len(grouped["skipped"]) == RULES_OF_A_SKILL - 1 - len(passing)


# --- a frontmatter built to hurt the YAML library -----------------------------------------------


def test_a_frontmatter_nested_64_kib_deep_is_refused_before_the_yaml_library_is_asked(
    in_tmp: Path,
) -> None:
    payload = deep_flow_yaml()
    assert len(payload.encode()) == 65_536
    _skill(in_tmp, f"---\n{payload}---\nbody\n".encode())
    result, body = _checked(["x", "--select", "@spec"])
    assert result.exit_code == 1
    assert _findings(body) == [
        (
            "SK-FM-003",
            "error",
            2,
            36,
            "nesting_too_deep",
            "flow collections are nested more than 32 levels deep",
        )
    ]


@pytest.mark.slow
def test_a_frontmatter_nested_64_kib_deep_is_answered_in_under_a_second(in_tmp: Path) -> None:
    _skill(in_tmp, f"---\n{deep_flow_yaml()}---\nbody\n".encode())
    started = time.monotonic()
    result = lint("check", "x", "--select", "@spec")
    assert time.monotonic() - started < NESTING_BUDGET_S
    assert result.exit_code == 1


def test_the_five_level_alias_bomb_is_refused_at_its_first_alias(in_tmp: Path) -> None:
    text = f"---\nname: x\ndescription: Use when asked.\n{alias_bomb()}---\nbody\n"
    _skill(in_tmp, text.encode())
    result, body = _checked(["x", "--select", "@spec"])
    assert result.exit_code == 1
    assert _findings(body) == [
        ("SK-FM-003", "error", 5, 8, "alias", "YAML aliases are not allowed in the frontmatter")
    ]


# --- the edge of a limit or of a delimiter ----------------------------------------------------

OPENING_SPACE_MESSAGE: Final = (
    "SK-FM-001",
    "error",
    1,
    1,
    "no_opening_delimiter",
    NOT_OPENED,
)
EDGES: Final = {
    "a line indented by 64 spaces": (
        f"{GOOD_BODY_START}metadata:\n{' ' * 64}k: v\n---\nbody\n",
        0,
        [],
    ),
    "a line indented by 65 spaces": (
        f"{GOOD_BODY_START}metadata:\n{' ' * 65}k: v\n---\nbody\n",
        1,
        [
            (
                "SK-FM-003",
                "error",
                5,
                1,
                "indent_too_deep",
                "a line is indented by more than 64 spaces",
            )
        ],
    ),
    "a closing delimiter followed by spaces": (f"{GOOD_BODY_START}---   \nbody\n", 0, []),
    "a closing delimiter followed by a tab": (
        f"{GOOD_BODY_START}---\t\nbody\n",
        1,
        [("SK-FM-002", "error", 1, 1, "unclosed", UNCLOSED)],
    ),
    "an opening delimiter followed by a space": (
        "--- \nname: x\ndescription: Use when asked.\n---\nbody\n",
        1,
        [OPENING_SPACE_MESSAGE],
    ),
    "an opening delimiter indented by a space": (
        " ---\nname: x\ndescription: Use when asked.\n---\nbody\n",
        1,
        [
            (
                "SK-FM-001",
                "error",
                1,
                1,
                "leading_whitespace",
                "the opening --- line is indented, so the file has no frontmatter",
            )
        ],
    ),
}


@pytest.mark.parametrize(("text", "exit_code", "found"), EDGES.values(), ids=list(EDGES))
def test_a_limit_or_a_delimiter_is_judged_exactly_at_its_edge(
    in_tmp: Path, text: str, exit_code: int, found: list[tuple[str, str, int, int, str, str]]
) -> None:
    _skill(in_tmp, text.encode())
    result, body = _checked(["x", "--select", "@spec"])
    assert result.exit_code == exit_code and result.stderr == ""
    assert _findings(body) == found


# --- links that loop or lead nowhere ------------------------------------------------------------


def _link_farm(parent: Path) -> Path:
    skill = _skill(parent, GOOD_FRONT + b"body\n")
    os.symlink("b", skill / "a")
    os.symlink("a", skill / "b")
    os.symlink("loop", skill / "loop")
    os.symlink("nowhere", skill / "gone")
    return skill


def test_links_that_loop_or_lead_nowhere_are_errors_and_the_run_does_not_hang(
    tmp_path: Path,
) -> None:
    _link_farm(tmp_path)
    started = time.monotonic()
    done = run_cli(["lint", "check", "x", "--select", "SK-LAY-003", "--json"], cwd=tmp_path)
    assert time.monotonic() - started < 30
    assert done.returncode == 1 and done.stderr == ""
    found = _findings(parse(done.stdout))
    assert [(item[0], item[1], item[4]) for item in found] == [
        ("SK-LAY-003", "error", "loop"),
        ("SK-LAY-003", "error", "loop"),
        ("SK-LAY-003", "error", "dangling"),
        ("SK-LAY-003", "error", "loop"),
    ]
    assert [item[5] for item in found] == [
        "the link a is part of a loop of links",
        "the link b is part of a loop of links",
        "the link gone points to nothing",
        "the link loop is part of a loop of links",
    ]


def test_a_skills_folder_of_links_that_loop_or_lead_nowhere_gives_five_notes_in_name_order(
    tmp_path: Path,
) -> None:
    skills = tmp_path / "skills"
    write_tree(skills / "good", {"SKILL.md": GOOD_FRONT + b"body\n"})
    for name, target in (
        ("a", "b"),
        ("b", "a"),
        ("dangling", "nowhere"),
        ("self", "."),
        ("up", ".."),
    ):
        os.symlink(target, skills / name)
    done = run_cli(["lint", "check", "skills", "--select", "SK-LAY"], cwd=tmp_path)
    assert done.returncode == 3
    assert done.stdout.splitlines() == [
        "1 skill, 0 errors, 0 warnings, 0 infos; blocking 0; gate PASS (tier domain)"
    ]
    assert done.stderr.splitlines() == [
        "note: skills/a: link does not resolve (loop); skipped",
        "note: skills/b: link does not resolve (loop); skipped",
        "note: skills/dangling: link does not resolve (dangling); skipped",
        "note: skills/self: link leads back into a folder on the way down (link_cycle); skipped",
        "note: SK-LAY-003 escapes_root: skills/up leads outside the repository and was not entered",
    ]


def test_a_skill_file_that_is_a_link_to_itself_is_not_opened_and_is_two_errors(
    in_tmp: Path,
) -> None:
    root = write_tree(in_tmp / "x", {})
    os.symlink("SKILL.md", root / "SKILL.md")
    result, body = _checked(["x", "--select", "SK-LAY"])
    assert result.exit_code == 1
    assert [(item[0], item[4]) for item in _findings(body)] == [
        ("SK-LAY-001", "not_regular_file"),
        ("SK-LAY-003", "loop"),
    ]


# --- a file the system will not let us read -----------------------------------------------------


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a file whose mode is 000")
def test_a_skill_file_that_cannot_be_read_is_exit_two_naming_the_whole_path(
    in_tmp: Path,
) -> None:
    folder = "n" * 200
    skill = _skill(in_tmp, GOOD_FRONT, folder)
    locked = skill / "SKILL.md"
    locked.chmod(0)
    try:
        result = lint("check", folder)
    finally:
        locked.chmod(0o644)
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr == f"error: cannot read {folder}/SKILL.md: Permission denied\n"


# --- a thousand skills --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("count", "exit_code", "coverage"),
    [(499, 0, "complete"), (500, 0, "complete"), (501, 3, "partial"), (1000, 3, "partial")],
)
def test_a_skills_folder_is_read_up_to_the_cap_and_the_rest_makes_the_coverage_partial(
    in_tmp: Path, count: int, exit_code: int, coverage: str
) -> None:
    crowded_skills_folder(in_tmp, count)
    result, body = _checked(["skills", "--select", "SK-LAY-001"])
    kept = skills_of(body)
    assert result.exit_code == exit_code and body["coverage"] == coverage
    assert len(kept) == min(count, DISCOVERY_CAP)
    assert [kept[0]["path"], kept[-1]["path"]] == [
        "skills/s000",
        f"skills/s{min(count, DISCOVERY_CAP) - 1:03d}",
    ]
    expected = [CAP_NOTE] if count > DISCOVERY_CAP else []
    assert result.stderr.splitlines() == expected


def test_the_note_about_a_missing_plugin_comes_before_the_note_about_the_cap(
    in_tmp: Path,
) -> None:
    crowded_skills_folder(in_tmp, 1000)
    result = lint("check", "skills", "--select", "SK-LAY-001", "--claude-validate")
    assert result.exit_code == 3
    assert result.stderr.splitlines() == [PLUGINS_ONLY_NOTE, CAP_NOTE]
    assert result.stdout.splitlines() == [
        "500 skills, 0 errors, 0 warnings, 0 infos; blocking 0; gate PASS (tier domain)"
    ]


# --- a claude that is missing, silent or gives no answer ----------------------------------------


@pytest.fixture
def plugin(in_tmp: Path) -> Path:
    return copy_fixture("plugins/minimal", in_tmp / "plugin")


def _put_first_on_path(folder: Path, monkeypatch: pytest.MonkeyPatch, rest: str = "") -> None:
    """Make `folder` the first place a program is looked for, ahead of `rest` (the PATH of the
    test run when it is not given: the stand-in `claude` is a shell script that needs `cat`)."""
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{rest or os.environ['PATH']}")


def _rule_row(body: dict[str, object], rule: str) -> tuple[str, int] | None:
    """(status, finding count) of `rule` on the plugin result of a report, None when the report
    lists no such row (it lists only the rows that did not pass)."""
    plugin_result = next(item for item in skills_of(body) if item["scope"] == "plugin")
    rows = [row for row in objs(plugin_result["checks"]) if row["rule_id"] == rule]
    return None if not rows else (str(rows[0]["status"]), int(str(rows[0]["finding_count"])))


def test_every_status_of_the_claude_rule_has_its_own_row_and_exit_code(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    system_path = os.environ["PATH"]
    off = lint("check", "plugin", "--json")
    assert off.exit_code == 0 and _rule_row(parse(off.stdout), "SK-EXT-001") is None
    assert parse(off.stdout)["claude_version"] is None

    left_out = lint("check", "plugin", "--claude-validate", "--select", "SK-LAY-001", "--json")
    assert left_out.exit_code == 0
    assert _rule_row(parse(left_out.stdout), "SK-EXT-001") == ("n/a", 0)

    monkeypatch.setenv("PATH", os.fspath(tmp_path / "nothing-here"))
    missing = lint("check", "plugin", "--claude-validate", "--json")
    assert missing.exit_code == 0 and parse(missing.stdout)["coverage"] == "complete"
    assert _rule_row(parse(missing.stdout), "SK-EXT-001") == ("skipped", 0)

    ok = install_fake(tmp_path / "ok", answer=canned("ok", plugin.resolve()))
    _put_first_on_path(ok.parent, monkeypatch, system_path)
    passed = lint("check", "plugin", "--claude-validate", "--json")
    assert passed.exit_code == 0 and _rule_row(parse(passed.stdout), "SK-EXT-001") is None
    assert parse(passed.stdout)["claude_version"] == "2.1.337"

    bad = install_fake(tmp_path / "bad", answer=canned("bad", plugin.resolve()))
    _put_first_on_path(bad.parent, monkeypatch, system_path)
    failed = lint("check", "plugin", "--claude-validate", "--json")
    status = _rule_row(parse(failed.stdout), "SK-EXT-001")
    assert failed.exit_code == 1 and status is not None and status[0] == "fail" and status[1] > 0


def test_a_claude_that_is_not_installed_is_one_note_and_never_a_gate_failure(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", os.fspath(tmp_path / "nothing-here"))
    result = lint("check", "plugin", "--claude-validate")
    assert result.exit_code == 0
    assert result.stderr.splitlines() == [SKIPPED_NOTE]
    assert result.stdout.splitlines()[-1] == (
        "1 skill, 1 plugin, 0 errors, 3 warnings, 0 infos; blocking 0; gate PASS (tier domain)"
    )


@pytest.mark.parametrize(
    ("answer", "validate"),
    [
        ("not json at all", PRINT_ANSWER),
        ("", PRINT_ANSWER),
        ("[]", PRINT_ANSWER),
        ('{"success": true}', "exit 7"),
    ],
    ids=["garbage", "nothing", "not an object", "an exit status that is no verdict"],
)
def test_a_claude_that_gives_no_usable_answer_is_one_note_and_never_a_gate_failure(
    plugin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: str, validate: str
) -> None:
    fake = install_fake(tmp_path / "bin", answer=answer, validate=validate)
    _put_first_on_path(fake.parent, monkeypatch)
    result = lint("check", "plugin", "--claude-validate")
    assert result.exit_code == 0
    assert result.stderr.splitlines() == [SKIPPED_NOTE]
    assert "SK-EXT-001" not in result.stdout


def test_a_claude_that_never_answers_is_a_skip_that_names_the_time_it_waited(
    plugin: Path, tmp_path: Path
) -> None:
    fake = install_fake(tmp_path / "bin", validate="exec sleep 30")
    started = time.monotonic()
    outcome = run_validate(plugin, claude_bin=os.fspath(fake), timeout_s=CLAUDE_TIMEOUT_S)
    assert time.monotonic() - started < 20
    assert (outcome.status, outcome.findings) == ("skipped", ())
    assert outcome.reason == "claude timed out after 1 s"


# --- a path that begins with a hyphen -----------------------------------------------------------


@pytest.mark.parametrize("hyphen", ["-x", "-", "--flag", "-rf"])
@pytest.mark.parametrize("validate", [False, True])
def test_a_path_that_begins_with_a_hyphen_is_refused_before_any_program_is_started(
    in_tmp: Path, monkeypatch: pytest.MonkeyPatch, hyphen: str, validate: bool
) -> None:
    fake = install_fake(in_tmp / "bin", answer="{}")
    _put_first_on_path(fake.parent, monkeypatch)
    flags = ["--claude-validate"] if validate else []
    result = lint("check", *flags, "--", hyphen)
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr == f"error: a path must not start with a hyphen: {hyphen}\n"
    assert calls(fake) == ()


def test_a_word_that_begins_with_a_hyphen_is_an_unknown_option_without_the_double_hyphen(
    in_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = install_fake(in_tmp / "bin", answer="{}")
    _put_first_on_path(fake.parent, monkeypatch)
    result = lint("check", "--claude-validate", "-x")
    assert result.exit_code == 2 and "No such option: -x" in plain(result.stderr)
    assert calls(fake) == ()
