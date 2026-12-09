"""`yakiire lint check` and a file of the skill that the system will not let it read (SPEC-1).

Decision OD5 of the B1 plan keeps what the code does today: a file of the skill folder that cannot
be read (here `scripts/x.sh` at mode 000, beside a SKILL.md that passes every rule) ends the whole
run with exit 2 and `error: cannot read <path>: <reason>` on standard error, and nothing on
standard output. The path is the ABSOLUTE path of the file, whereas the one of an unreadable
SKILL.md is shown as the display path the user passed (`test_cli_check.py`): that difference is
what the code does today and is pinned as it is. It is not skipped with exit 3, and the sibling
skills of the run get no verdict.
The plan's sentence "an unreadable optional file -> skipped + exit 3" has no counterpart in S01:
`SkillIOError` is raised for an OS-level read failure and exits 2 with the path (S01 lines 296 and
310), so the plan was wrong and the spec was not.

The engine level is locked by `test_engine.py` (`scripts/locked.txt` at mode 0 raises
`SkillIOError` from `lint_skill`), and SKILL.md itself by `test_cli_check.py`; this is the first
test at the command line for an optional file. It pins behaviour that already exists, so it cannot
be red before a change: the check on it is a mutation that makes the read of an optional file
swallow the error (the test then fails).

A file at mode 000 is only unreadable for a user other than root and on a file system that keeps
modes; the test is skipped, with the reason printed by `pytest -rs`, where either is not so.
"""

import os
from pathlib import Path

import pytest

from tests.core.lint.cli_helpers import good_skill, lint

SKILL = "checking-api-health"
SCRIPT = "scripts/x.sh"
SCRIPT_TEXT = "#!/bin/sh\necho hello\n"
LOCKED = 0o000
UNLOCKED = 0o644


@pytest.fixture
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _locked_script(parent: Path) -> Path:
    """The good skill under `parent` with `scripts/x.sh` made unreadable; the test is skipped when
    that has no effect (root, or a file system that ignores modes)."""
    script = good_skill(parent) / SCRIPT
    script.write_text(SCRIPT_TEXT, encoding="utf-8")
    script.chmod(LOCKED)
    if os.geteuid() == 0:
        script.chmod(UNLOCKED)
        pytest.skip("root reads a file whatever its mode")
    try:
        script.read_bytes()
    except PermissionError:
        return script
    script.chmod(UNLOCKED)
    pytest.skip("this file system ignores file modes: a file at mode 000 can be read")


def test_an_unreadable_optional_file_ends_the_run_with_exit_two_and_the_path(in_tmp: Path) -> None:
    script = _locked_script(in_tmp)
    try:
        result = lint("check", SKILL)
    finally:
        script.chmod(UNLOCKED)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr.strip() == f"error: cannot read {script}: Permission denied"


def test_the_same_skill_with_the_file_readable_passes(in_tmp: Path) -> None:
    script = _locked_script(in_tmp)
    script.chmod(UNLOCKED)
    result = lint("check", SKILL)
    assert result.exit_code == 0
    assert result.stderr == ""
    assert result.stdout.splitlines()[-1].endswith("gate PASS (tier domain)")


def test_the_read_error_ends_the_whole_run_so_a_sibling_skill_gets_no_verdict(
    in_tmp: Path,
) -> None:
    skills = in_tmp / "skills"
    skills.mkdir()
    script = _locked_script(skills)
    sibling = good_skill(skills, "other-skill")
    assert (sibling / "SKILL.md").is_file()
    try:
        result = lint("check", "skills")
    finally:
        script.chmod(UNLOCKED)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr.strip() == f"error: cannot read {script}: Permission denied"
