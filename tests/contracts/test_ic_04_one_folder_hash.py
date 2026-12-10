"""IC-04, one folder hash (priority High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-04 One folder hash: folder_hash == FolderHasher().hash == `scan hash --json` == lint
    skills[].skill_sha256 == scan target.folder_hash for plug-skill, checking-api-health,
    f01-clean, f02-curlbash, bare 64 lowercase hex (High).

Five ways to ask for the identity of a folder must give one answer, spelled as 64 lowercase hex
characters with no `sha256:` prefix (the prefix exists only in JSON files that add and strip it at
their own boundary): the function `core.folderhash.folder_hash`, `FolderHasher().hash`, the field
`folder_hash` of `yakiire scan hash --json`, the field `skill_sha256` of the skill in the report of
`yakiire lint check --json`, and the field `target.folder_hash` of `yakiire scan skill --json`.

The four committed fixtures are checked against the digests the plan states (`tests/support/
goldens.py` for the two skill fixtures, the S12 fixture oracles of the plan for F01 and F02), so
five wrong answers that agree with each other still fail. The same five are then compared on
trees built here, where the identity must follow the content and the execute bit (and nothing
else: not the place of the folder, not a symlink beside the files). A plugin root has the same
identity in `scan hash`, in the plugin result of `lint check` and in the plugin of `scan plugin`.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import (
    HASH_RE,
    add_symlink,
    as_dict,
    as_list,
    as_str,
    invoke,
    isolate,
    lint_report,
    parse_object,
    scan_report,
    skill_md,
)
from tests.support.goldens import CHECKING_API_HEALTH_HASH, PLUG_SKILL_HASH
from tests.support.paths import FIXTURES
from tests.support.trees import FileSpec, write_tree
from yakiire.core.folderhash import FolderHasher, folder_hash

F01_HASH: Final = "6cf57afd081f7810623fbd7ed2c348c585126aa3d29162311f74d8722ff8a6b9"
F02_HASH: Final = "8250908da2550d16b0e55c6e0ee0024b21d6d2552875fcbc2b052f4348343312"
EXECUTABLE: Final = 0o755

FIXTURE_HASHES: Final = (
    ("plug-skill", FIXTURES / "skills" / "plug-skill", PLUG_SKILL_HASH),
    ("checking-api-health", FIXTURES / "skills" / "checking-api-health", CHECKING_API_HEALTH_HASH),
    ("f01-clean", FIXTURES / "security" / "f01-clean", F01_HASH),
    ("f02-curlbash", FIXTURES / "security" / "f02-curlbash", F02_HASH),
)


@dataclass(frozen=True, slots=True)
class Hashes:
    """The five answers for one folder, in the order the contract names them."""

    function: str
    hasher: str
    scan_hash: str
    lint: str
    scan: str

    def distinct(self) -> frozenset[str]:
        return frozenset((self.function, self.hasher, self.scan_hash, self.lint, self.scan))


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    return isolate(monkeypatch, tmp_path / "home", tmp_path / "work")


def scan_hash_of(path: Path) -> str:
    run = invoke("scan", "hash", str(path), "--json")
    assert run.exit_code == 0, run.stderr
    return as_str(parse_object(run.stdout)["folder_hash"])


def skill_hashes(path: Path) -> Hashes:
    _, lint_doc = lint_report(str(path))
    (result,) = [as_dict(item) for item in as_list(lint_doc["skills"])]
    _, scan_doc = scan_report("skill", str(path))
    return Hashes(
        folder_hash(path),
        FolderHasher().hash(path),
        scan_hash_of(path),
        as_str(result["skill_sha256"]),
        as_str(as_dict(scan_doc["target"])["folder_hash"]),
    )


def plugin_hashes(path: Path) -> Hashes:
    _, lint_doc = lint_report(str(path))
    plugin_results = [
        as_dict(item) for item in as_list(lint_doc["skills"]) if as_dict(item)["scope"] == "plugin"
    ]
    (result,) = plugin_results
    _, scan_doc = scan_report("plugin", str(path))
    plugin = as_dict(as_dict(scan_doc["plugin"])["target"])
    return Hashes(
        folder_hash(path),
        FolderHasher().hash(path),
        scan_hash_of(path),
        as_str(result["skill_sha256"]),
        as_str(plugin["folder_hash"]),
    )


BASE_FILES: Final[Mapping[str, FileSpec]] = {
    "SKILL.md": skill_md("demo").encode("utf-8"),
    "references/a.md": b"alpha\n",
    "scripts/run.sh": (b"#!/bin/sh\necho ok\n", EXECUTABLE),
}


@pytest.mark.parametrize(
    ("name", "path", "golden"), FIXTURE_HASHES, ids=[row[0] for row in FIXTURE_HASHES]
)
def test_the_five_answers_for_a_committed_fixture_are_one_hash(
    name: str, path: Path, golden: str, work: Path
) -> None:
    answers = skill_hashes(path)
    assert answers.distinct() == {golden}, f"{name}: {answers}"
    assert HASH_RE.fullmatch(golden) is not None


@pytest.mark.parametrize(
    ("name", "path", "golden"), FIXTURE_HASHES, ids=[row[0] for row in FIXTURE_HASHES]
)
def test_the_hash_is_bare_lowercase_hex_everywhere_it_is_printed(
    name: str, path: Path, golden: str, work: Path
) -> None:
    answers = skill_hashes(path)
    for answer in answers.distinct():
        assert HASH_RE.fullmatch(answer) is not None, f"{name}: {answer!r}"
        assert not answer.startswith("sha256:")


def test_a_tree_built_here_has_one_hash_in_the_five_places(work: Path) -> None:
    answers = skill_hashes(write_tree(work / "demo", BASE_FILES))
    assert len(answers.distinct()) == 1


def test_the_place_of_the_folder_does_not_change_the_hash(work: Path) -> None:
    first = skill_hashes(write_tree(work / "one" / "demo", BASE_FILES))
    second = skill_hashes(write_tree(work / "two" / "deeper" / "demo", BASE_FILES))
    assert first.distinct() == second.distinct()
    assert len(first.distinct()) == 1


def test_the_execute_bit_changes_the_hash_in_all_five_places(work: Path) -> None:
    plain = {**BASE_FILES, "references/a.md": (b"alpha\n", 0o644)}
    flagged = {**BASE_FILES, "references/a.md": (b"alpha\n", EXECUTABLE)}
    before = skill_hashes(write_tree(work / "plain" / "demo", plain))
    after = skill_hashes(write_tree(work / "flagged" / "demo", flagged))
    assert len(before.distinct()) == len(after.distinct()) == 1
    assert before.distinct() != after.distinct()


def test_a_changed_byte_changes_the_hash_in_all_five_places(work: Path) -> None:
    before = skill_hashes(write_tree(work / "a" / "demo", BASE_FILES))
    after = skill_hashes(
        write_tree(work / "b" / "demo", {**BASE_FILES, "references/a.md": b"alpha!\n"})
    )
    assert len(after.distinct()) == 1
    assert before.distinct() != after.distinct()


def test_a_symlink_beside_the_files_changes_no_hash(work: Path) -> None:
    root = write_tree(work / "linked" / "demo", BASE_FILES)
    before = skill_hashes(root)
    add_symlink(root, "references/link.md", "a.md")
    after = skill_hashes(root)
    assert len(after.distinct()) == 1
    assert after.distinct() == before.distinct()


def test_a_plugin_root_has_one_hash_in_the_five_places(work: Path) -> None:
    answers = plugin_hashes(FIXTURES / "plugins" / "minimal")
    assert len(answers.distinct()) == 1
    (only,) = answers.distinct()
    assert HASH_RE.fullmatch(only) is not None
    assert only != PLUG_SKILL_HASH  # the root holds the manifest too


def test_the_skill_inside_a_plugin_keeps_the_hash_of_its_folder(work: Path) -> None:
    skill = FIXTURES / "plugins" / "minimal" / "skills" / "plug-skill"
    _, scan_doc = scan_report("plugin", str(FIXTURES / "plugins" / "minimal"))
    (inner,) = [as_dict(item) for item in as_list(scan_doc["skills"])]
    assert as_str(as_dict(inner["target"])["folder_hash"]) == folder_hash(skill) == PLUG_SKILL_HASH
