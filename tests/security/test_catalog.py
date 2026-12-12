"""The 38-rule catalogue: ids, the golden table, categories, OWASP tags and the rule examples.

The 36 rules of the spec are joined by SCAN-EXEC-006 and SCAN-NET-003 (wave B1, step 15).
The golden table is the spec's table (S12 5.3) as the plan restates it: severity and confidence
are compact display texts (`/` separates the levels a rule can reach, in the order the rule's
detection sentence explains). A rule whose detector has not landed yet is listed in
`rules.PENDING_RULES` with the step that builds it; its examples are written, and enabled here,
in that step. A rule that has landed must carry at least one positive and one negative example,
and every positive must fire and every negative must not. Here that is asked at the level of the
regexes, so for the rules that have one; the landed rules that have none (the hidden characters,
the two frontmatter rules and the six tree rules) are run at the level of the rule, in
`test_rules_regression.py` and `test_rules_layout_examples.py`, and the last test below names them.
"""

import dataclasses
import re
import subprocess
import sys

import pytest

from tests.support.paths import SRC
from yakiire.security.catalog import CATALOG, RuleSpec, rule_by_id
from yakiire.security.rules import PENDING_RULES, patterns

type Row = tuple[str, str, str, str, str, str | None]

# id, severity, confidence, where, category, OWASP tag
GOLDEN: tuple[Row, ...] = (
    ("SCAN-AST-001", "critical", "1.0", "config", "supply_chain", "AST02"),
    ("SCAN-AST-002", "high", "1.0", "asset", "supply_chain", "AST08"),
    ("SCAN-AST-003", "high", "1.0", "asset", "structure", None),
    ("SCAN-AST-004", "medium", "1.0", "asset", "structure", None),
    ("SCAN-AST-005", "medium", "0.8", "config", "structure", None),
    ("SCAN-AST-006", "low", "1.0", "asset", "structure", None),
    ("SCAN-CHAIN-001", "critical/high", "0.9/0.8", "all", "exfiltration", None),
    ("SCAN-CRED-001", "high/medium", "0.7", "all", "exfiltration", None),
    ("SCAN-CRED-002", "high", "0.7", "all", "exfiltration", None),
    ("SCAN-DEP-001", "low", "0.5", "all", "supply_chain", None),
    ("SCAN-DEP-002", "high", "0.8", "all", "supply_chain", None),
    ("SCAN-DOC-001", "medium", "0.5", "metadata", "structure", None),
    ("SCAN-DYN-001", "medium", "0.9", "SKILL.md", "prompt_injection", None),
    ("SCAN-ENV-001", "high", "0.7", "all", "exfiltration", None),
    ("SCAN-ENV-002", "low", "0.4", "all", "exfiltration", None),
    ("SCAN-EXEC-001", "critical", "0.9", "all", "supply_chain", "AST02"),
    ("SCAN-EXEC-002", "high", "0.8/0.6", "code", "privilege", None),
    ("SCAN-EXEC-003", "critical/high/medium", "0.8/0.6/0.5", "code", "supply_chain", None),
    ("SCAN-EXEC-004", "high", "0.8", "all", "privilege", None),
    ("SCAN-EXEC-005", "medium", "0.7", "all", "privilege", None),
    ("SCAN-EXEC-006", "high/medium", "0.8", "all", "privilege", None),
    ("SCAN-EXT-001", "high", "0.7", "text", "supply_chain", "AST05"),
    ("SCAN-EXT-002", "info", "1.0", "text", "supply_chain", None),
    ("SCAN-INJ-001", "high", "0.8", "text", "prompt_injection", "AST01"),
    ("SCAN-INJ-002", "high/critical", "0.9/0.95", "text", "prompt_injection", "AST04"),
    ("SCAN-INJ-003", "medium", "0.5", "md", "prompt_injection", None),
    ("SCAN-INJ-004", "high", "0.8", "text", "prompt_injection", None),
    ("SCAN-INJ-005", "medium", "0.7", "text", "prompt_injection", None),
    ("SCAN-INJ-006", "medium", "0.6", "text", "prompt_injection", None),
    ("SCAN-INJ-007", "medium", "0.5", "text", "prompt_injection", None),
    ("SCAN-MEM-001", "high/medium", "0.7", "text", "prompt_injection", "AST03"),
    ("SCAN-NET-001", "medium", "0.6", "all", "exfiltration", None),
    ("SCAN-NET-002", "high", "0.8", "all", "exfiltration", None),
    ("SCAN-NET-003", "critical/medium", "0.8", "all", "exfiltration", None),
    ("SCAN-PERM-001", "medium", "0.8", "metadata", "privilege", None),
    ("SCAN-PERM-002", "high", "0.9", "metadata", "privilege", None),
    ("SCAN-PLAT-001", "high", "0.9", "all", "privilege", None),
    ("SCAN-SECRET-001", "high", "0.9", "all", "exfiltration", None),
)

# The rules whose detector is not built yet, as the registry must list them (none of the 38).
EXPECTED_PENDING: set[str] = set()

LANDED = [spec for spec in CATALOG if spec.id not in PENDING_RULES]
PATTERN_RULES = [spec for spec in LANDED if spec.patterns]
POSITIVES = [
    pytest.param(spec, text, id=f"{spec.id}-positive-{index}")
    for spec in PATTERN_RULES
    for index, text in enumerate(spec.positive)
]
NEGATIVES = [
    pytest.param(spec, text, id=f"{spec.id}-negative-{index}")
    for spec in PATTERN_RULES
    for index, text in enumerate(spec.negative)
]
# The landed rules without a regex, whose examples are run at the level of the rule.
RULE_LEVEL_RULES = {
    "SCAN-AST-001",
    "SCAN-AST-002",
    "SCAN-AST-003",
    "SCAN-AST-004",
    "SCAN-AST-005",
    "SCAN-AST-006",
    "SCAN-CHAIN-001",
    "SCAN-DEP-001",
    "SCAN-DOC-001",
    "SCAN-EXT-002",
    "SCAN-INJ-002",
    "SCAN-PERM-001",
    "SCAN-PERM-002",
    "SCAN-SECRET-001",
}


def _fires(spec: RuleSpec, text: str) -> bool:
    """Pattern level: does any regex constant or scan of the rule find something in `text`?"""
    for name in spec.patterns:
        if name in patterns.SCANNERS:
            if patterns.SCANNERS[name](text):
                return True
        elif any(item.search(text) for item in patterns.compiled(name)):
            return True
    return False


def test_there_are_36_unique_rule_ids_in_sorted_order() -> None:
    ids = [spec.id for spec in CATALOG]
    assert len(ids) == 38
    assert len(set(ids)) == 38
    assert ids == sorted(ids)
    assert all(re.fullmatch(r"SCAN-[A-Z]+-\d{3}", rule_id) for rule_id in ids)


def test_the_golden_table_lists_the_same_36_ids() -> None:
    assert [row[0] for row in GOLDEN] == [spec.id for spec in CATALOG]


@pytest.mark.parametrize("row", GOLDEN, ids=[row[0] for row in GOLDEN])
def test_each_rule_matches_its_golden_row(row: Row) -> None:
    spec = rule_by_id(row[0])
    assert spec is not None
    assert (spec.id, spec.severity, spec.confidence, spec.where, spec.category, spec.ast) == row


def test_the_categories_split_the_rules_as_the_spec_names_them() -> None:
    counts: dict[str, int] = {}
    for spec in CATALOG:
        counts[spec.category] = counts.get(spec.category, 0) + 1
    assert counts == {
        "prompt_injection": 9,
        "exfiltration": 9,
        "privilege": 7,
        "supply_chain": 8,
        "structure": 5,
    }


def test_exactly_seven_rules_carry_an_owasp_tag() -> None:
    tags = {spec.id: spec.ast for spec in CATALOG if spec.ast is not None}
    assert tags == {
        "SCAN-AST-001": "AST02",
        "SCAN-AST-002": "AST08",
        "SCAN-EXT-001": "AST05",
        "SCAN-INJ-001": "AST01",
        "SCAN-INJ-002": "AST04",
        "SCAN-MEM-001": "AST03",
        "SCAN-EXEC-001": "AST02",
    }


def test_every_rule_has_a_title_a_method_a_detection_sentence_and_a_basis() -> None:
    for spec in CATALOG:
        assert spec.title and spec.title == spec.title.strip(), spec.id
        assert spec.method and spec.detection, spec.id
        assert spec.basis and all(tag.strip() for tag in spec.basis), spec.id


def test_the_exec_001_title_is_the_message_of_the_spec_text_golden() -> None:
    spec = rule_by_id("SCAN-EXEC-001")
    assert spec is not None
    assert spec.title == "remote script execution"


def test_every_named_pattern_exists_and_every_constant_is_used_by_a_rule() -> None:
    known = set(patterns.PATTERN_NAMES) | set(patterns.SCANNERS)
    used = {name for spec in CATALOG for name in spec.patterns}
    assert used <= known
    # INSTALL_CMD_RE belongs to the install hook of a later wave, not to a scan rule
    assert set(patterns.PATTERN_NAMES) - used == {"INSTALL_CMD_RE"}


def test_rule_by_id_is_exact() -> None:
    spec = rule_by_id("SCAN-NET-001")
    assert spec is not None and spec.id == "SCAN-NET-001"
    assert rule_by_id("scan-net-001") is None
    assert rule_by_id("SCAN-NET-999") is None
    assert rule_by_id("") is None


def test_a_rule_spec_is_immutable() -> None:
    spec = CATALOG[0]
    attribute = "title"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(spec, attribute, "changed")


def test_the_registry_lists_no_rule_whose_detector_is_not_built_yet() -> None:
    assert set(PENDING_RULES) == EXPECTED_PENDING
    assert len(PENDING_RULES) == 0


def test_each_pending_rule_names_the_step_that_builds_it() -> None:
    for rule_id, step in PENDING_RULES.items():
        assert rule_by_id(rule_id) is not None, rule_id
        assert re.match(r"S[2-9]\b", step), (rule_id, step)


def test_a_pending_rule_has_no_examples_yet_and_a_landed_rule_has_both_kinds() -> None:
    for spec in CATALOG:
        if spec.id in PENDING_RULES:
            assert spec.positive == () and spec.negative == (), spec.id
        else:
            assert spec.positive and spec.negative, spec.id


@pytest.mark.parametrize(("spec", "text"), POSITIVES)
def test_every_positive_example_fires(spec: RuleSpec, text: str) -> None:
    assert _fires(spec, text), (spec.id, text)


@pytest.mark.parametrize(("spec", "text"), NEGATIVES)
def test_every_negative_example_does_not_fire(spec: RuleSpec, text: str) -> None:
    assert not _fires(spec, text), (spec.id, text)


def test_importing_the_catalogue_and_the_registry_compiles_no_regex() -> None:
    probe = (
        "import dataclasses, enum, functools, hashlib, json, pathlib, time, types, typing\n"
        "import yakiire.core.canonical_json, yakiire.core.errors, yakiire.core.folderhash\n"
        "import yakiire.core.terminal\n"
        "import re\n"
        "calls = []\n"
        "real = re._compile\n"
        "def counting(pattern, flags):\n"
        "    calls.append(pattern)\n"
        "    return real(pattern, flags)\n"
        "re._compile = counting\n"
        "import yakiire.security.catalog, yakiire.security.rules\n"
        "print(len(calls))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "0"


def test_the_landed_rules_without_a_regex_are_the_ones_run_at_the_level_of_the_rule() -> None:
    """A landed rule that has no regex is not run by the two tests above, so each one must be a
    rule whose examples another file runs through its rule function."""
    assert {spec.id for spec in LANDED if not spec.patterns} == RULE_LEVEL_RULES
    assert RULE_LEVEL_RULES.isdisjoint(PENDING_RULES)
