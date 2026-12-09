"""R2 (SPEC-3): SK-REF-001 says the same on a file system that folds case and on one that does not.

A reference exists only when every name of it is, with exactly the spelling written, an entry of the
folder that holds it (a link counts as there, even one that leads nowhere, as before). Before the
fix the check was an `lstat` on the joined path, so on the macOS default volume
`scripts/CHECK_URL.py` passed for the file `scripts/check_url.py` and a Linux CI then failed the
same skill. The files and the wrong-case references are built here, under `tmp_path`: the tests
that name a wrong spelling are red before the fix on a volume that folds case, and they hold, in
the same words, on a case-sensitive one (where the old check already said `absent`).

`_before_the_fix` is `locate` as it was. On every file system the new `locate` must agree with it
for a reference spelled exactly as on disk, and on a file system that tells case apart it must
agree with it for every reference at all: the verdict of a case-sensitive file system does not
change. The second comparison is skipped, with its reason printed, on a volume that folds case.
"""

import errno
import os
import posixpath
from pathlib import Path, PurePath
from typing import Any, Final

import pytest

from tests.core.lint.folders import BODY_START, Files, lint_body
from tests.core.lint.helpers import shape, write_files
from yakiire.core.lint.rules.paths import ROOT, Presence, Resolved, locate, resolve

MISSING_HINT: Final = "create the file, or correct the path"
CHECK_URL: Final = "scripts/check_url.py"
ENDPOINTS: Final = "references/endpoints.md"
DEFAULT_FILES: Final[Files] = {CHECK_URL: "x", ENDPOINTS: "x"}
NFD_NAME: Final = "cafe\u0301.md"  # an e and a combining accent
NFC_NAME: Final = "caf\u00e9.md"  # the same word with one letter

# A path in running text is found only when it starts with scripts/, references/ or assets/ (or
# with ${CLAUDE_SKILL_DIR}/), in lower case; a wrong-case first folder is seen in a link target.
PLAIN_WRONG_CASE: Final = (
    "scripts/CHECK_URL.py",
    "scripts/Check_url.py",
    "./scripts/CHECK_URL.py",
    "${CLAUDE_SKILL_DIR}/scripts/CHECK_URL.py",
    "${CLAUDE_SKILL_DIR}/Scripts/check_url.py",
)
LINK_WRONG_CASE: Final = (
    "scripts/CHECK_URL.py",
    "Scripts/check_url.py",
    "SCRIPTS/CHECK_URL.PY",
    "./Scripts/check_url.py",
)


def _linked(written: str) -> str:
    return f"read [the script]({written}) now\n"


def _plain(written: str) -> str:
    return f"run {written} now\n"


def _refs_of(body: str, tmp_path: Path, files: Files, rule: str = "SK-REF-001") -> list[str]:
    """The `ref` of every finding the rule gives for `body` on a skill that holds `files`."""
    return [
        str(dict(item.data)["ref"])
        for item in lint_body(tmp_path, body, rule, files=files).findings
    ]


# --- the rule: a file named in the wrong case is missing ----------------------------------------


def _missing_shape(body: str, written: str) -> tuple[object, ...]:
    return (
        "SK-REF-001",
        "error",
        f"{written} does not exist in the skill folder",
        BODY_START,
        body.index(written) + 1,
        MISSING_HINT,
        {"reason": "missing_target", "ref": written},
    )


@pytest.mark.parametrize("written", PLAIN_WRONG_CASE)
def test_a_path_in_the_wrong_case_is_a_missing_file_on_every_file_system(
    tmp_path: Path, written: str
) -> None:
    body = _plain(written)
    (item,) = lint_body(tmp_path, body, "SK-REF-001", files=DEFAULT_FILES).findings
    assert shape(item) == _missing_shape(body, written)
    assert item.blocking is True


@pytest.mark.parametrize("written", LINK_WRONG_CASE)
def test_a_link_target_in_the_wrong_case_is_a_missing_file(tmp_path: Path, written: str) -> None:
    body = _linked(written)
    (item,) = lint_body(tmp_path, body, "SK-REF-001", files=DEFAULT_FILES).findings
    assert shape(item) == _missing_shape(body, written)


def test_the_example_of_the_review_is_missing_in_both_forms(tmp_path: Path) -> None:
    body = "run scripts/CHECK_URL.py then read [x](References/Endpoints.md)\n"
    assert _refs_of(body, tmp_path, DEFAULT_FILES) == [
        "scripts/CHECK_URL.py",
        "References/Endpoints.md",
    ]


@pytest.mark.parametrize(
    "body",
    [
        _plain("references/Deep/b.md"),
        _plain("references/deep/B.md"),
        _linked("References/deep/b.md"),
        _linked("references/Deep/B.md"),
    ],
)
def test_a_wrong_case_in_any_part_of_a_deep_path_is_missing(tmp_path: Path, body: str) -> None:
    assert len(_refs_of(body, tmp_path, {"references/deep/b.md": "x"})) == 1


def test_a_folder_named_in_the_wrong_case_is_missing(tmp_path: Path) -> None:
    body = _plain("references/DEEP")
    assert _refs_of(body, tmp_path, {"references/deep/b": "x"}) == ["references/DEEP"]


@pytest.mark.parametrize(
    "body",
    [
        _plain(CHECK_URL),
        _plain(f"./{CHECK_URL}"),
        _plain(f"${{CLAUDE_SKILL_DIR}}/{CHECK_URL}"),
        _plain(ENDPOINTS),
        _linked(CHECK_URL),
        _linked(ENDPOINTS),
        _linked(f"./{ENDPOINTS}"),
    ],
)
def test_the_exact_spelling_of_the_same_files_passes(tmp_path: Path, body: str) -> None:
    assert lint_body(tmp_path, body, "SK-REF-001", files=DEFAULT_FILES).findings == ()


def test_a_name_kept_with_capitals_on_disk_must_be_written_with_them(tmp_path: Path) -> None:
    files: Files = {"Docs/Guide.md": "x"}
    assert _refs_of(_linked("Docs/Guide.md"), tmp_path / "right", files) == []
    for written in ("docs/Guide.md", "Docs/guide.md", "DOCS/GUIDE.MD"):
        assert _refs_of(_linked(written), tmp_path / written.replace("/", "-"), files) == [written]


def test_only_the_wrong_name_of_two_is_reported_at_its_own_place(tmp_path: Path) -> None:
    body = f"first {CHECK_URL}\nsecond scripts/Check_Url.py\n"
    (item,) = lint_body(tmp_path, body, "SK-REF-001", files=DEFAULT_FILES).findings
    assert dict(item.data)["ref"] == "scripts/Check_Url.py"
    assert (item.line, item.col) == (BODY_START + 1, len("second ") + 1)


def test_sk_ref_004_does_not_find_a_file_under_the_wrong_case_either(tmp_path: Path) -> None:
    there = lint_body(
        tmp_path / "a", "run scripts\\check_url.py\n", "SK-REF-004", files=DEFAULT_FILES
    )
    wrong = lint_body(
        tmp_path / "b", "run scripts\\CHECK_URL.py\n", "SK-REF-004", files=DEFAULT_FILES
    )
    assert [item.severity for item in there.findings] == ["error"]
    assert [item.severity for item in wrong.findings] == ["warn"]


# --- locate: every part of a path is compared with the entries of its folder ----------------------


def _tree(parent: Path) -> Path:
    root = write_files(
        parent / "skill",
        {
            "SKILL.md": "x",
            CHECK_URL: "x",
            ENDPOINTS: "x",
            "references/a.md": "x",
            "references/deep/b.md": "x",
            "Docs/Guide.md": "x",
        },
    )
    write_files(parent / "elsewhere", {"secret.md": "x", "inner/x.md": "x"})
    return root


@pytest.mark.parametrize(
    "rel",
    [
        "SKILL.md",
        CHECK_URL,
        "references",
        "references/deep",
        "references/deep/b.md",
        "Docs",
        "Docs/Guide.md",
    ],
)
def test_a_path_spelled_as_on_disk_is_present(tmp_path: Path, rel: str) -> None:
    assert locate(_tree(tmp_path), resolve(rel)) == "present"


@pytest.mark.parametrize(
    "rel",
    [
        "skill.md",
        "Skill.md",
        "Scripts",
        "scripts/CHECK_URL.py",
        "Scripts/check_url.py",
        "References/endpoints.md",
        "references/Endpoints.md",
        "references/Deep",
        "references/Deep/b.md",
        "references/deep/B.md",
        "docs",
        "docs/Guide.md",
        "Docs/guide.md",
        "DOCS/GUIDE.MD",
    ],
)
def test_a_path_that_differs_from_the_disk_by_case_in_any_part_is_absent(
    tmp_path: Path, rel: str
) -> None:
    assert locate(_tree(tmp_path), resolve(rel)) == "absent"


@pytest.mark.parametrize(
    "rel",
    ["Scripts/SKILL.md", "docs/SKILL.md", "references/Deep/a.md", "references/Deep/Deep/a.md"],
)
def test_the_last_name_is_not_looked_for_in_the_folder_where_the_walk_stopped(
    tmp_path: Path, rel: str
) -> None:
    """`SKILL.md` is in the skill folder and `a.md` in `references`, where the walk of each path
    stops at a name that is not listed: the leaf must not be found there instead."""
    assert locate(_tree(tmp_path), resolve(rel)) == "absent"


def test_a_name_is_not_taken_for_a_longer_name_that_starts_or_ends_with_it(
    tmp_path: Path,
) -> None:
    files: Files = {CHECK_URL: "x", "Scripts-old/readme.md": "x", "old-Scripts": "x"}
    root = write_files(tmp_path / "skill", files)
    assert locate(root, resolve(CHECK_URL)) == "present"
    assert locate(root, resolve("Scripts/check_url.py")) == "absent"
    assert locate(root, resolve("Scripts")) == "absent"


def test_a_link_on_the_way_that_leads_nowhere_outside_the_folder_is_outside(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path)
    os.symlink(tmp_path / "missing", root / "references" / "gone")
    assert locate(root, resolve("references/gone")) == "present"
    assert locate(root, resolve("references/gone/x.md")) == "outside"
    assert locate(root, resolve("references/gone/deep/x.md")) == "outside"


def test_each_name_of_a_plain_path_is_looked_for_in_one_listing_of_its_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _tree(tmp_path)
    listed: list[str] = []
    real_scandir = os.scandir

    def scandir_spy(path: str) -> Any:
        listed.append(path)
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir_spy)
    assert locate(root, resolve("references/deep/b.md")) == "present"
    assert len(listed) == 3
    listed.clear()
    assert locate(root, resolve("references/Deep/b.md")) == "absent"
    # the walk stops at the first name that is not listed: where `Deep` is found by the system
    # (it folds case) that name has been listed and no name after it, and where it is not found
    # the walk has not got as far as a listing for it
    assert len(listed) <= 2


def test_a_name_is_compared_as_it_is_without_the_normalisation_of_the_system(
    tmp_path: Path,
) -> None:
    root = write_files(tmp_path / "skill", {f"references/{NFD_NAME}": "x"})
    assert locate(root, resolve(f"references/{NFD_NAME}")) == "present"
    assert locate(root, resolve(f"references/{NFC_NAME}")) == "absent"


def test_a_wrong_case_before_a_link_that_leaves_the_folder_is_absent_not_outside(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path)
    os.symlink(tmp_path / "elsewhere", root / "references" / "escape")
    assert locate(root, resolve("references/escape/secret.md")) == "outside"
    for rel in ("references/Escape/secret.md", "References/escape/secret.md"):
        assert locate(root, resolve(rel)) == "absent"


def test_a_name_missing_after_a_link_that_leaves_the_folder_is_still_outside(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path)
    os.symlink(tmp_path / "elsewhere", root / "references" / "escape")
    for rel in (
        "references/escape/Inner/x.md",
        "references/escape/nothing/x.md",
        "references/escape/inner/X.md",
    ):
        assert locate(root, resolve(rel)) == "outside"


def test_a_link_to_a_folder_is_followed_by_the_spelling_of_its_target(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    os.symlink("deep", root / "references" / "right")
    os.symlink("DEEP", root / "references" / "wrong")
    assert locate(root, resolve("references/right/b.md")) == "present"
    assert locate(root, resolve("references/wrong/b.md")) == "absent"
    assert locate(root, resolve("references/Right/b.md")) == "absent"


def test_a_link_as_the_last_name_is_there_whatever_it_points_at(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    os.symlink("A.MD", root / "references" / "alias.md")
    os.symlink("gone.md", root / "dangling.md")
    assert locate(root, resolve("references/alias.md")) == "present"
    assert locate(root, resolve("dangling.md")) == "present"
    assert locate(root, resolve("references/Alias.md")) == "absent"


def test_a_path_that_leaves_the_folder_and_comes_back_is_followed_to_the_end(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path)
    os.symlink(tmp_path / "elsewhere", root / "references" / "escape")
    os.symlink(root / "references", tmp_path / "elsewhere" / "back")
    assert locate(root, resolve("references/escape/back/a.md")) == "present"
    assert locate(root, resolve("references/escape/back/A.md")) == "absent"
    # the name that is not listed leaves the rest as written, which is outside the folder
    assert locate(root, resolve("references/escape/Back/a.md")) == "outside"


@pytest.mark.parametrize(
    "written",
    ["../elsewhere/secret.md", "scripts/../../elsewhere/secret.md", "../elsewhere/Inner/x.md"],
)
def test_a_path_that_leaves_the_folder_by_its_text_is_outside_whatever_is_there(
    tmp_path: Path, written: str
) -> None:
    assert locate(_tree(tmp_path), resolve(written)) == "outside"


def test_the_root_may_itself_be_a_link_and_the_names_are_still_compared(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    alias = tmp_path / "alias"
    os.symlink(root, alias)
    assert locate(alias, resolve(CHECK_URL)) == "present"
    assert locate(alias, resolve("references/deep/b.md")) == "present"
    assert locate(alias, resolve("scripts/CHECK_URL.py")) == "absent"
    assert locate(alias, resolve("Scripts/check_url.py")) == "absent"


def test_a_folder_that_can_be_searched_but_not_listed_keeps_the_answer_of_lstat(
    tmp_path: Path,
) -> None:
    if os.geteuid() == 0:
        pytest.skip("root lists every folder, so there is nothing the system refuses")
    root = _tree(tmp_path)
    searched = root / "scripts"
    searched.chmod(0o311)
    try:
        assert locate(root, resolve(CHECK_URL)) == "present"
        assert locate(root, resolve("scripts/missing.py")) == "absent"
    finally:
        searched.chmod(0o755)


def test_a_listing_that_fails_for_another_reason_leaves_the_path_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _tree(tmp_path)

    def failing_scandir(path: str) -> Any:
        raise OSError(errno.EIO, "input/output error", path)

    monkeypatch.setattr(os, "scandir", failing_scandir)
    assert locate(root, resolve(CHECK_URL)) == "absent"
    assert locate(root, resolve("scripts")) == "absent"


@pytest.mark.parametrize("written", [".", "./", "references/..", "scripts/../."])
def test_the_skill_folder_itself_is_present(tmp_path: Path, written: str) -> None:
    assert locate(_tree(tmp_path), resolve(written)) == "present"


# --- the verdict of a case-sensitive file system does not change ---------------------------------


def _before_the_fix(root: Path, resolved: Resolved) -> Presence:
    """`locate` as it was: the folder that holds the path is resolved, the last name is asked of
    the system with `lstat`."""
    if resolved.outside:
        return "outside"
    if resolved.rel == ROOT:
        return "present"
    try:
        real_root = os.path.realpath(root)
        holder = os.path.realpath(os.path.join(real_root, posixpath.dirname(resolved.rel)))
        if not PurePath(holder).is_relative_to(real_root):
            return "outside"
        os.lstat(os.path.join(holder, posixpath.basename(resolved.rel)))
    except (OSError, ValueError):
        return "absent"
    return "present"


def _paths_over(names: tuple[str, ...], longest: int) -> list[str]:
    """Every path of one to `longest` names taken from `names`."""
    paths = list(names)
    layer = list(names)
    for _ in range(longest - 1):
        layer = [f"{head}/{name}" for head in layer for name in names]
        paths.extend(layer)
    return paths


def _hostile_tree(parent: Path, extra: dict[str, str]) -> Path:
    """A skill folder of files, folders and every kind of link, and a folder beside it that the
    skill links to; `extra` adds the files that tell case apart."""
    root = write_files(
        parent / "skill",
        {"SKILL.md": "x", "d/f": "x", "d/d/f": "x", "f": "x", **extra},
    )
    write_files(parent / "outside", {"f": "x", "d/f": "x"})
    os.symlink("d", root / "l")
    os.symlink(parent / "outside", root / "e")
    os.symlink("x", root / "x")
    os.symlink("nowhere", root / "g")
    os.symlink(parent / "missing", root / "o")  # leads nowhere, outside the folder
    os.symlink(root, parent / "outside" / "back")
    return root


EXACT_NAMES: Final = ("d", "f", "l", "e", "x", "g", "o", "back", "SKILL.md", "nothing")
EXTRA_PATHS: Final = (
    "e/back/d/f",
    "e/back/e/back/d/f",
    "l/d/f",
    "l/f",
    "e/d/f",
    "x/x",
    "SKILL.md/f",
    "d/" + "n" * 300,
    "d/f\x00",
    "d/\x00/f",
    "e/\x00/f",
    "e/\x00",
)


def test_every_path_spelled_as_on_disk_has_the_verdict_it_had(tmp_path: Path) -> None:
    root = _hostile_tree(tmp_path, {})
    asked = [*_paths_over(EXACT_NAMES, 3), *EXTRA_PATHS]
    changed = [
        (
            rel,
            _before_the_fix(root, Resolved(rel, outside=False)),
            locate(root, Resolved(rel, False)),
        )
        for rel in asked
        if locate(root, Resolved(rel, outside=False)) != _before_the_fix(root, Resolved(rel, False))
    ]
    assert changed == []
    assert len(asked) > 1000


def _folds_case(folder: Path) -> bool:
    (folder / "probe").write_text("x", encoding="utf-8")
    return (folder / "PROBE").exists()


CASED_NAMES: Final = ("d", "D", "f", "F", "l", "L", "e", "E", "x", "back", "Back")
CASED_FILES: Final = {"D/f": "x", "D/F": "x", "d/F": "x", "F": "x"}


def test_on_a_file_system_that_tells_case_apart_no_verdict_changes_for_any_path(
    tmp_path: Path,
) -> None:
    if _folds_case(tmp_path):
        pytest.skip("this file system folds case (the macOS default): the files D and d are one")
    root = _hostile_tree(tmp_path, CASED_FILES)
    os.symlink("D", root / "L")
    asked = _paths_over(CASED_NAMES, 3)
    changed = [
        (
            rel,
            _before_the_fix(root, Resolved(rel, outside=False)),
            locate(root, Resolved(rel, False)),
        )
        for rel in asked
        if locate(root, Resolved(rel, outside=False)) != _before_the_fix(root, Resolved(rel, False))
    ]
    assert changed == []
    assert {locate(root, Resolved(rel, outside=False)) for rel in asked} == {
        "present",
        "absent",
        "outside",
    }
