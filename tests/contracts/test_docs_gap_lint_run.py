"""Two things that end a `lint` run, and the sentences of the documents that say so.

Review of the build found two behaviours of `lint check` that the documents did not say:

- a file of a skill folder that the system will not let it read, or a folder it cannot list, ends
  the whole run with status 2 and the path on standard error, and no skill gets a verdict, not even
  a skill that was fine (the build plan said that such a rule would be skipped, with status 3; the
  code and its tests chose 2, and the documents say 2);
- a body of more than 65,536 characters makes the four workflow rules fail with a note, and the run
  ends with status 3 although the report is printed and its last line can say `gate PASS`.

Each is a real run on a small folder built under `tmp_path`, with the control that shows the cause:
the same folder with a file that can be read, and a body of exactly the cap. The documents are held
to the sentences below, the numbers built from the constants of the code.
"""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import Sandbox, skill_text
from tests.contracts.test_docs_exit_causes import ROW
from tests.contracts.test_docs_scoped import (
    CAPS,
    CHANGELOG,
    LINT,
    README,
    SECURITY,
    Scoped,
    check,
    in_bullet,
    in_section,
)
from tests.contracts.test_docs_support import MIB, read_doc, section, squash
from yakiire.core.lint.rules.workflow_steps import MAX_WORKFLOW_BODY_CHARS
from yakiire.core.skillfmt.constants import MAX_SKILL_MD_BYTES

NO_PERMISSION: Final = 0
USAGE_ERROR: Final = 2
PARTIAL: Final = 3
CLEAN: Final = 0
WORKFLOW_RULES: Final = ("SK-WF-001", "SK-WF-002", "SK-WF-003", "SK-WF-004")
BODY_LINE: Final = "This line is plain prose and has no step in it at all, only words.\n"
CHANGELOG_UNREADABLE: Final = "- `lint check`: a file of a skill folder"
CHANGELOG_BODY: Final = "- `lint check`: a skill body over"

needs_permission = pytest.mark.skipif(
    os.geteuid() == 0, reason="the superuser can read a file that has no permission"
)


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox.create(tmp_path, monkeypatch)


@contextmanager
def _no_permission(folder: Path) -> Iterator[None]:
    """`folder` with no permission at all, and its mode given back so the test can be cleaned up."""
    mode = folder.stat().st_mode
    folder.chmod(NO_PERMISSION)
    try:
        yield
    finally:
        folder.chmod(mode)


# --- a file or a folder that cannot be read -----------------------------------------------------

LOCKED_FILES: Final = (
    "demo/scripts/run.sh",
    "demo/references/notes.md",
    "demo/assets/data.bin",
    "demo/LICENSE.txt",
)


@pytest.fixture
def tree(box: Sandbox) -> Sandbox:
    files: dict[str, bytes | tuple[bytes, int]] = {
        "fine/SKILL.md": skill_text("fine").encode(),
        "demo/SKILL.md": skill_text("demo").encode(),
    }
    files.update({path: (b"x\n", NO_PERMISSION) for path in LOCKED_FILES})
    files["demo/scripts/sub/inner.txt"] = b"x\n"
    box.write(files)
    return box


@needs_permission
@pytest.mark.parametrize("locked", LOCKED_FILES)
def test_a_file_of_a_skill_folder_that_cannot_be_read_ends_the_run_with_2_and_names_it(
    tree: Sandbox, locked: str
) -> None:
    for other in LOCKED_FILES:
        if other != locked:
            (tree.work / other).chmod(0o644)
    ran = tree.run("lint", "check", "fine", "demo")
    assert (ran.exit_code, ran.stdout) == (USAGE_ERROR, "")
    assert ran.stderr.startswith("error: cannot read ")
    assert f"{tree.work / locked}: " in ran.stderr


@needs_permission
def test_a_folder_that_cannot_be_listed_ends_the_run_with_2_and_names_it(tree: Sandbox) -> None:
    for each in LOCKED_FILES:
        (tree.work / each).chmod(0o644)
    folder = tree.work / "demo" / "scripts" / "sub"
    with _no_permission(folder):
        ran = tree.run("lint", "check", "fine", "demo")
    assert (ran.exit_code, ran.stdout) == (USAGE_ERROR, "")
    assert ran.stderr.startswith("error: cannot read ") and f"{folder}: " in ran.stderr


@needs_permission
def test_no_skill_gets_a_verdict_not_even_one_that_is_fine_and_is_linted_alone(
    tree: Sandbox,
) -> None:
    alone = tree.run("lint", "check", "fine")
    assert (alone.exit_code, alone.stderr) == (CLEAN, "")
    assert alone.stdout.splitlines()[-1].startswith("1 skill, ")
    together = tree.run("lint", "check", "fine", "demo")
    assert (together.exit_code, together.stdout) == (USAGE_ERROR, "")
    assert tree.run("lint", "check", "fine", "demo", "--json").stdout == ""


def test_the_same_folder_with_files_that_can_be_read_is_linted(tree: Sandbox) -> None:
    for each in LOCKED_FILES:
        (tree.work / each).chmod(0o644)
    ran = tree.run("lint", "check", "fine", "demo")
    assert (ran.exit_code, ran.stderr) == (CLEAN, "")
    assert ran.stdout.splitlines()[-1].startswith("2 skills, ")


def _exit_2_row() -> str:
    rows = ROW.findall(section(read_doc(README), LINT))
    assert len(rows) == 1, rows
    return squash(rows[0])


def test_the_readme_lists_a_file_that_cannot_be_read_among_the_causes_of_exit_2() -> None:
    assert "a file or folder of a skill that cannot be read" in _exit_2_row()


UNREADABLE_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        README,
        LINT,
        "**A file that cannot be read.** When the system refuses `lint` a file of a skill folder "
        f"(up to {MAX_SKILL_MD_BYTES // MIB} MiB) or a folder in it, for example for want "
        "of permission, the whole run ends: standard error says `error: cannot read`, the path "
        "and the reason the system gives, standard output stays empty, the status is 2 and no "
        "skill gets a verdict, not even one that was fine.",
        "what a file that cannot be read does to a lint run",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_UNREADABLE,
        "that the system will not let it read, or a folder in it, ends the whole run with exit "
        "status 2 and names the path; no skill gets a verdict",
        "the changelog line on a file that cannot be read",
    ),
)


@pytest.mark.parametrize("claim", UNREADABLE_CLAIMS, ids=lambda claim: claim.document)
def test_the_documents_say_what_a_file_that_cannot_be_read_does(claim: Scoped) -> None:
    assert check((claim,)) == []


# --- a body that the workflow rules do not read -------------------------------------------------


def _body_of(size: int) -> str:
    """A body of exactly `size` characters: plain prose lines, then the rest of the last line."""
    lines, rest = divmod(size, len(BODY_LINE))
    return BODY_LINE * lines + "x" * (rest - 1) + "\n" if rest else BODY_LINE * lines


def _lint_body(box: Sandbox, size: int) -> tuple[int, str, str]:
    box.write({"demo/SKILL.md": skill_text("demo", _body_of(size))})
    ran = box.run("lint", "check", "demo")
    return ran.exit_code, ran.stdout, ran.stderr


def test_a_body_one_character_over_the_cap_fails_the_four_rules_and_ends_with_3(
    box: Sandbox,
) -> None:
    code, out, err = _lint_body(box, MAX_WORKFLOW_BODY_CHARS + 1)
    assert code == PARTIAL
    notes = err.splitlines()
    assert len(notes) == len(WORKFLOW_RULES)
    for rule, note in zip(WORKFLOW_RULES, notes, strict=True):
        assert note.startswith(f"note: rule {rule} failed on demo/SKILL.md: ")
        assert note.endswith(
            f"the body has {MAX_WORKFLOW_BODY_CHARS + 1:,} characters; "
            f"the workflow rules read at most {MAX_WORKFLOW_BODY_CHARS:,}"
        )
    assert "gate PASS" in out.splitlines()[-1]


def test_a_body_of_exactly_the_cap_is_read_by_the_workflow_rules(box: Sandbox) -> None:
    code, out, err = _lint_body(box, MAX_WORKFLOW_BODY_CHARS)
    assert (code, err) == (CLEAN, "")
    assert all(f" {rule} " in out for rule in WORKFLOW_RULES[:3])


def test_the_body_of_a_test_has_the_size_that_it_is_built_for() -> None:
    for size in (MAX_WORKFLOW_BODY_CHARS, MAX_WORKFLOW_BODY_CHARS + 1, 10):
        assert len(_body_of(size)) == size


BODY_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        README,
        LINT,
        "**A long body.** The four workflow rules (`SK-WF-001` to `SK-WF-004`) read a body of at "
        f"most {MAX_WORKFLOW_BODY_CHARS:,} characters. For a longer one each of them fails with a "
        "note that says how long the body is, the run ends with status 3, and the rest of the "
        "report is printed all the same: its last line can say `gate PASS`, and the result is "
        "still not a pass.",
        "what a body over the cap of the workflow rules does",
    ),
    in_section(
        SECURITY,
        CAPS,
        f"a skill body over {MAX_WORKFLOW_BODY_CHARS:,} characters (the four workflow rules "
        "`SK-WF-001` to `SK-WF-004` fail to run, and a `gate PASS` can still be printed)",
        "the body cap among the causes of partial coverage in lint",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_BODY,
        f"{MAX_WORKFLOW_BODY_CHARS:,} characters makes the four workflow rules `SK-WF-001` to "
        "`SK-WF-004` fail with a note and ends the run with exit status 3, even when the last "
        "line says `gate PASS`",
        "the changelog line on a body over the cap",
    ),
)


@pytest.mark.parametrize("claim", BODY_CLAIMS, ids=lambda claim: f"{claim.document} {claim.why}")
def test_the_documents_say_what_a_body_over_the_cap_does(claim: Scoped) -> None:
    assert check((claim,)) == []
