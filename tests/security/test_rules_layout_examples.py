"""The catalogue's examples of the tree-level rules, run through `layout_findings`.

The regexes of the text rules are run by `test_catalog.py` and their rule functions by
`test_rules_regression.py`; SCAN-AST-001 to SCAN-AST-006 have no regex and read a folder, so each
example is one entry of a folder (notation in `catalog_examples`), built here as a real tree under
`tmp_path` and scanned as a plugin (the kind that runs every one of the six rules).
"""

import os
import stat
from pathlib import Path
from typing import Final

import pytest

from tests.security.example_trees import CONTENT_PHRASES, NAMED_PIPE, build_example_tree
from tests.security.layout_helpers import scan_tree
from yakiire.security.catalog import CATALOG
from yakiire.security.catalog_examples import EXAMPLES
from yakiire.security.models import RawFinding

TREE_RULES: Final = tuple(f"SCAN-AST-00{number}" for number in range(1, 7))
# What the positive examples of each rule show, as the excerpts of their findings: every case the
# detection sentence of the rule names that a folder entry can stand for.
SHOWN_CASES: Final = {
    "SCAN-AST-001": {"BAN-1 mcp-json", "BAN-2 mcp-json-nodot", "BAN-3 manifest-mcpservers"},
    "SCAN-AST-002": {"pyc", "pycache", "zip", "elf"},
    "SCAN-AST-003": {"symlink", "special file"},
    "SCAN-AST-004": {"contains_nul", "not_utf8"},
    "SCAN-AST-005": {
        "hooks/hooks.json",
        ".lsp.json",
        "workflows/*.js",
        "bin/",
        "plugin.json: hooks",
    },
    "SCAN-AST-006": {".DS_Store", "Thumbs.db", "*~", "*.swp", ".git/"},
}
POSITIVES = [(rule, text) for rule in TREE_RULES for text in EXAMPLES.get(rule, ((), ()))[0]]
NEGATIVES = [(rule, text) for rule in TREE_RULES for text in EXAMPLES.get(rule, ((), ()))[1]]


def _scan(tmp_path: Path, example: str) -> tuple[RawFinding, ...]:
    if example.endswith(f"[{NAMED_PIPE}]") and not hasattr(os, "mkfifo"):
        pytest.skip("no named pipes on this system")
    return scan_tree(build_example_tree(tmp_path, example), "plugin")


@pytest.mark.parametrize("rule_id", TREE_RULES)
def test_each_tree_rule_has_examples_of_both_kinds(rule_id: str) -> None:
    positive, negative = EXAMPLES.get(rule_id, ((), ()))
    assert len(positive) >= 2, rule_id
    assert len(negative) >= 2, rule_id


def test_the_catalogue_carries_the_examples_of_the_tree_rules() -> None:
    for spec in CATALOG:
        if spec.id in TREE_RULES:
            assert (spec.positive, spec.negative) == EXAMPLES[spec.id], spec.id


@pytest.mark.parametrize(("rule_id", "example"), POSITIVES)
def test_a_positive_example_is_a_finding_of_its_rule_alone(
    tmp_path: Path, rule_id: str, example: str
) -> None:
    found = _scan(tmp_path, example)
    assert {each.rule_id for each in found} == {rule_id}


@pytest.mark.parametrize(("rule_id", "example"), NEGATIVES)
def test_a_negative_example_is_not_a_finding_of_its_rule(
    tmp_path: Path, rule_id: str, example: str
) -> None:
    assert rule_id not in {each.rule_id for each in _scan(tmp_path, example)}


@pytest.mark.parametrize("rule_id", TREE_RULES)
def test_the_positive_examples_of_a_rule_show_different_cases_of_it(
    tmp_path: Path, rule_id: str
) -> None:
    """Each example is a case of the rule's detection sentence, so two of them that give the same
    note and excerpt would be one case shown twice."""
    cases = []
    for index, example in enumerate(EXAMPLES[rule_id][0]):
        found = _scan(tmp_path / str(index), example)
        cases.append(frozenset((each.note, each.excerpt) for each in found))
    assert all(cases)
    assert len(set(cases)) == len(cases), cases


@pytest.mark.parametrize("rule_id", TREE_RULES)
def test_the_positive_examples_of_a_rule_show_every_case_listed_for_it(
    tmp_path: Path, rule_id: str
) -> None:
    shown = set()
    for index, example in enumerate(EXAMPLES[rule_id][0]):
        shown |= {each.excerpt for each in _scan(tmp_path / str(index), example)}
    assert shown == SHOWN_CASES[rule_id]


def test_every_content_phrase_of_an_example_is_one_the_builder_knows() -> None:
    """A phrase the builder does not list would make its example impossible to run."""
    phrases = {
        text.rsplit("[", 1)[1].rstrip("]")
        for rule in TREE_RULES
        for text in (*EXAMPLES.get(rule, ((), ()))[0], *EXAMPLES.get(rule, ((), ()))[1])
        if text.endswith("]")
    }
    assert phrases and phrases <= set(CONTENT_PHRASES) | {NAMED_PIPE}


# --- the builder of the examples ---------------------------------------------------------------


def test_a_plain_entry_is_a_file_of_one_line_of_text_and_the_folder_has_a_skill_file(
    tmp_path: Path,
) -> None:
    root = build_example_tree(tmp_path, "docs/guide.md")
    assert (root / "docs" / "guide.md").read_bytes() == b"x\n"
    assert (root / "SKILL.md").is_file()


def test_an_entry_with_a_phrase_holds_what_the_phrase_says(tmp_path: Path) -> None:
    root = build_example_tree(tmp_path, "data/blob.dat [holds a NUL byte]")
    assert b"\x00" in (root / "data" / "blob.dat").read_bytes()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this system")
def test_an_entry_that_is_a_named_pipe_is_a_pipe_and_nothing_else(tmp_path: Path) -> None:
    root = build_example_tree(tmp_path, f"queue [{NAMED_PIPE}]")
    assert stat.S_ISFIFO((root / "queue").lstat().st_mode)


def test_an_entry_with_an_arrow_is_a_symbolic_link_that_is_not_followed(tmp_path: Path) -> None:
    root = build_example_tree(tmp_path, "refs/latest -> ../nowhere")
    assert os.readlink(root / "refs" / "latest") == "../nowhere"


@pytest.mark.parametrize(
    "example",
    ["a/b [is a mystery]", "a b", "../escape.md", "/abs.md", "a/../../b -> c"],
    ids=["unknown-phrase", "space", "climbing", "absolute", "link-climbing"],
)
def test_a_notation_the_builder_does_not_know_is_refused(tmp_path: Path, example: str) -> None:
    with pytest.raises(ValueError, match=r"not an? (path|phrase|entry)"):
        build_example_tree(tmp_path, example)
