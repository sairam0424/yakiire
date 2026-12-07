"""Spec parity: what we say of a skill against what the reference validator of the spec says.

`spec_errors` is the verdict of the rules tagged `@spec`, and `skills-ref validate` is the reference
validator of the Agent Skills spec. Twenty-one folders (see `spec_parity_rows`) get the same verdict
from both, for the same reason: each message of the reference is a kind, and `KIND_RULES` names the
rule of ours that reports it. Six more folders get a different verdict on purpose, and each of those
is asserted on its own: a name with an accent (we take ASCII only, D-S01-5), a skill file named
`skill.md`, a key outside the six of the spec (a warning of ours, an error for the target
claude-ai), and two values the reference does not check (the type of `metadata` and the format of
`allowed-tools`).

What the reference says of each row is written down from its documented behaviour. The live
comparison with the real program runs only when `SKILLS_REF_BIN` names one, which needs a skills-ref
install and so a network: one skipped test says so, and the helper it runs is tested against a
stand-in program that answers from the same table.
"""

import os
import stat
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.helpers import lint_folder
from tests.core.lint.spec_parity_rows import (
    AGREEING_ROWS,
    ALL_ROWS,
    CLAUDE_CODE_KEY,
    DIFFERENT_ROWS,
    KIND_RULES,
    LOWERCASE_FILE,
    METADATA_LIST,
    NON_ASCII,
    TOOLS_NUMBER,
    UNKNOWN_KEY,
    Row,
    materialize,
)
from yakiire.core.skillfmt import spec_errors

SKIP_REASON: Final = (
    "SKILLS_REF_BIN not set: live skills-ref comparison skipped "
    "(needs a skills-ref install, which needs network)"
)
LIVE_TIMEOUT_S: Final = 60.0
REFERENCE_VALID: Final = 0
REFERENCE_INVALID: Final = 1
MIN_AGREEING_ROWS: Final = 16


def _rules_of(folder: Path) -> tuple[str, ...]:
    return tuple(text.split(":", 1)[0] for text in spec_errors(folder))


def _ids(rows: Sequence[Row]) -> list[str]:
    return [row.id for row in rows]


# --- the table ---------------------------------------------------------------------------------


def test_there_are_at_least_sixteen_rows_where_the_two_validators_agree() -> None:
    assert len(AGREEING_ROWS) >= MIN_AGREEING_ROWS


def test_every_row_has_its_own_id_and_its_own_folder() -> None:
    assert len(set(_ids(ALL_ROWS))) == len(ALL_ROWS)
    assert len({row.id.casefold() for row in ALL_ROWS}) == len(ALL_ROWS)


def test_every_kind_a_row_names_is_in_the_map_and_every_kind_of_the_map_is_used() -> None:
    used = {kind for row in ALL_ROWS for kind in row.reference}
    assert used == set(KIND_RULES)


def test_the_rows_cover_valid_and_invalid_skills_on_both_sides_of_each_limit() -> None:
    valid = {row.id for row in AGREEING_ROWS if row.reference_is_valid}
    assert {
        "name-64-characters",
        "description-1024-characters",
        "compatibility-500-characters",
    } <= valid
    invalid = {row.id for row in AGREEING_ROWS if not row.reference_is_valid}
    assert {
        "name-65-characters",
        "description-1025-characters",
        "compatibility-501-characters",
    } <= invalid


# --- the rows on which the verdicts agree -------------------------------------------------------


@pytest.mark.parametrize("row", AGREEING_ROWS, ids=_ids(AGREEING_ROWS))
def test_both_validators_give_the_same_verdict(row: Row, tmp_path: Path) -> None:
    errors = spec_errors(materialize(row, tmp_path))
    assert (not errors) == row.reference_is_valid


@pytest.mark.parametrize("row", AGREEING_ROWS, ids=_ids(AGREEING_ROWS))
def test_the_rules_that_report_a_row_are_those_of_the_kinds_of_the_reference(
    row: Row, tmp_path: Path
) -> None:
    rules = _rules_of(materialize(row, tmp_path))
    assert rules == row.ours
    allowed = {rule for kind in row.reference for rule in KIND_RULES[kind]}
    assert set(rules) <= allowed
    for kind in row.reference:
        assert set(KIND_RULES[kind]) & set(rules), kind


@pytest.mark.parametrize("row", AGREEING_ROWS, ids=_ids(AGREEING_ROWS))
def test_the_gate_of_the_spec_rules_passes_exactly_where_the_reference_accepts(
    row: Row, tmp_path: Path
) -> None:
    result = lint_folder(materialize(row, tmp_path), "@spec")
    assert result.summary.gate == ("pass" if row.reference_is_valid else "fail")


# --- the rows on which they differ, one by one --------------------------------------------------


def test_the_reference_accepts_a_name_with_an_accent_and_we_do_not(tmp_path: Path) -> None:
    folder = materialize(NON_ASCII, tmp_path)
    assert NON_ASCII.reference_is_valid
    assert spec_errors(folder) == [
        'SK-NAME-001: name "café" is not valid: it has a character outside ASCII'
    ]


def test_the_reference_accepts_a_skill_file_in_lower_case_and_we_do_not(tmp_path: Path) -> None:
    folder = materialize(LOWERCASE_FILE, tmp_path)
    assert LOWERCASE_FILE.reference_is_valid
    assert spec_errors(folder) == ["SK-LAY-001: the skill file must be named SKILL.md, in capitals"]


def test_a_key_outside_the_six_of_the_spec_is_an_error_for_the_reference_and_a_warning_for_us(
    tmp_path: Path,
) -> None:
    folder = materialize(UNKNOWN_KEY, tmp_path)
    assert UNKNOWN_KEY.reference == ("unexpected_field",)
    assert spec_errors(folder) == []
    found = lint_folder(folder, "SK-FM-005", "SK-PORT-001")
    assert [(item.rule_id, item.severity, item.data["reason"]) for item in found.findings] == [
        ("SK-FM-005", "warn", "unknown_key"),
        ("SK-PORT-001", "warn", "key_not_allowed"),
    ]
    assert found.summary.gate == "pass"


def test_a_key_of_claude_code_only_is_a_warning_of_the_port_rule_and_not_of_the_unknown_rule(
    tmp_path: Path,
) -> None:
    folder = materialize(CLAUDE_CODE_KEY, tmp_path)
    assert CLAUDE_CODE_KEY.reference == ("unexpected_field",)
    assert spec_errors(folder) == []
    found = lint_folder(folder, "SK-FM-005", "SK-PORT-001")
    assert [(item.rule_id, item.severity) for item in found.findings] == [("SK-PORT-001", "warn")]


def test_an_unexpected_key_blocks_at_core_for_the_unknown_rule_and_for_claude_ai_at_domain(
    tmp_path: Path,
) -> None:
    folder = materialize(UNKNOWN_KEY, tmp_path)
    assert lint_folder(folder, "SK-FM-005", "SK-PORT-001", tier="core").summary.blocking == 1
    assert lint_folder(folder, "SK-FM-005", "SK-PORT-001").summary.blocking == 0
    on_claude_ai = lint_folder(folder, "SK-PORT-001", targets=("claude-ai",))
    assert [(item.rule_id, item.severity) for item in on_claude_ai.findings] == [
        ("SK-PORT-001", "error")
    ]
    assert on_claude_ai.summary.gate == "fail"


def test_the_reference_does_not_look_at_the_type_of_metadata_and_we_do(tmp_path: Path) -> None:
    folder = materialize(METADATA_LIST, tmp_path)
    assert METADATA_LIST.reference_is_valid
    assert spec_errors(folder) == ["SK-FM-006: metadata must be a mapping, found a list"]


def test_the_reference_does_not_look_at_the_format_of_allowed_tools_and_we_do(
    tmp_path: Path,
) -> None:
    folder = materialize(TOOLS_NUMBER, tmp_path)
    assert TOOLS_NUMBER.reference_is_valid
    assert spec_errors(folder) == [
        "SK-FM-006: allowed-tools must be text or a list of text, found a number"
    ]


def test_every_row_of_difference_is_asserted_by_a_test_of_its_own() -> None:
    asserted = {
        NON_ASCII,
        LOWERCASE_FILE,
        UNKNOWN_KEY,
        CLAUDE_CODE_KEY,
        METADATA_LIST,
        TOOLS_NUMBER,
    }
    assert set(DIFFERENT_ROWS) == asserted
    assert len(DIFFERENT_ROWS) == len(asserted)


# --- the live comparison ------------------------------------------------------------------------


def reference_exit(binary: str, folder: Path) -> int:
    """`<binary> validate <folder>` run as a program with no shell: its exit status, which is 0
    for a valid skill and 1 for an invalid one; anything else is a failure of the program."""
    done = subprocess.run(
        [binary, "validate", os.fspath(folder)],
        capture_output=True,
        timeout=LIVE_TIMEOUT_S,
        check=False,
    )
    if done.returncode not in (REFERENCE_VALID, REFERENCE_INVALID):
        detail = done.stderr.decode("utf-8", "replace").strip()
        raise AssertionError(f"{binary} validate failed with exit {done.returncode}: {detail}")
    return done.returncode


def compare_live(binary: str, rows: Sequence[Row], parent: Path) -> list[str]:
    """The rows on which the program disagrees with the table, one sentence each."""
    mismatches: list[str] = []
    for row in rows:
        status = reference_exit(binary, materialize(row, parent))
        if (status == REFERENCE_VALID) != row.reference_is_valid:
            says = "valid" if status == REFERENCE_VALID else "invalid"
            wanted = "valid" if row.reference_is_valid else "invalid"
            mismatches.append(f"{row.id}: the program says {says}, the table says {wanted}")
    return mismatches


@pytest.mark.skipif(not os.environ.get("SKILLS_REF_BIN"), reason=SKIP_REASON)
def test_the_live_reference_validator_gives_the_verdicts_of_the_table(tmp_path: Path) -> None:
    assert compare_live(os.environ["SKILLS_REF_BIN"], ALL_ROWS, tmp_path) == []


def _stand_in(folder: Path, invalid: Sequence[str], *, status: int | None = None) -> Path:
    """A program that answers `validate <folder>` from the row id in the path (the folder is
    `<row id>/<name>`): 1 for the ids in `invalid`, else 0, or `status` for every call; it notes
    each call in `calls`."""
    folder.mkdir(parents=True, exist_ok=True)
    patterns = "|".join(invalid) or "no-row-has-this-id"
    always = "" if status is None else f"exit {status}\n"
    script = (
        "#!/bin/sh\n"
        f'printf "%s %s\\n" "$1" "$2" >> "{folder}/calls"\n'
        f"{always}"
        'row=$(basename "$(dirname "$2")")\n'
        f'case "$row" in {patterns}) exit 1 ;; esac\n'
        "exit 0\n"
    )
    path = folder / "skills-ref"
    path.write_text(script, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _invalid_ids() -> list[str]:
    return [row.id for row in ALL_ROWS if not row.reference_is_valid]


def test_a_program_that_answers_as_the_table_does_agrees_on_every_row(tmp_path: Path) -> None:
    program = _stand_in(tmp_path / "bin", _invalid_ids())
    assert compare_live(os.fspath(program), ALL_ROWS, tmp_path / "rows") == []


def test_every_row_is_asked_once_as_validate_and_the_folder(tmp_path: Path) -> None:
    program = _stand_in(tmp_path / "bin", _invalid_ids())
    compare_live(os.fspath(program), ALL_ROWS, tmp_path / "rows")
    calls = (tmp_path / "bin" / "calls").read_text(encoding="utf-8").splitlines()
    assert calls == [f"validate {tmp_path / 'rows' / row.id / row.dir_name}" for row in ALL_ROWS]


def test_a_program_that_disagrees_on_a_row_is_named_with_both_verdicts(tmp_path: Path) -> None:
    invalid = [name for name in _invalid_ids() if name != "name-uppercase"]
    program = _stand_in(tmp_path / "bin", [*invalid, "clean-fixture"])
    assert compare_live(os.fspath(program), ALL_ROWS, tmp_path / "rows") == [
        "clean-fixture: the program says invalid, the table says valid",
        "name-uppercase: the program says valid, the table says invalid",
    ]


@pytest.mark.parametrize("status", [2, 3, 127, 255])
def test_a_status_that_is_neither_valid_nor_invalid_is_a_failure_of_the_program(
    tmp_path: Path, status: int
) -> None:
    program = _stand_in(tmp_path / "bin", [], status=status)
    with pytest.raises(AssertionError, match=f"validate failed with exit {status}"):
        compare_live(os.fspath(program), ALL_ROWS, tmp_path / "rows")
