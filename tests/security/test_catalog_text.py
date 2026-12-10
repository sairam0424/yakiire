"""The prose of the catalogue is held as it is: what `scan explain` and `scan rules` print.

`test_catalog.py` pins the numbers of each rule (the golden table of the spec) and that every
example fires or does not. Nothing there reads the title, the method, the detection sentence, the
basis tags or the examples themselves, so a change to any of them left every test green. These
tests hold them with a digest per rule (sha256 of the compact JSON, the first 12 hex characters),
the way `test_patterns_golden.py` holds the regexes: a failure names the rule and the part, and
a conscious edit of the text updates one line of the table below.
"""

import hashlib
import json

import pytest

from yakiire.security.catalog import CATALOG, RuleSpec, rule_by_id

DIGEST_LENGTH = 12

# id, digest of [title, method, detection, [basis]], digest of [[patterns], [positive], [negative]]
GOLDEN: tuple[tuple[str, str, str], ...] = (
    ("SCAN-AST-001", "7a1528fe800b", "c6851ccd9e56"),
    ("SCAN-AST-002", "61c147d1008d", "05e6dd5e484e"),
    ("SCAN-AST-003", "648e749dfff6", "3a8883b32db6"),
    ("SCAN-AST-004", "79688c42805f", "eed9132396bc"),
    ("SCAN-AST-005", "69d5f4dea7f1", "be4b9154d551"),
    ("SCAN-AST-006", "83f9374d360e", "20ecd89c830b"),
    ("SCAN-CHAIN-001", "1a31b4e576b9", "47fa9f8b70d8"),
    ("SCAN-CRED-001", "b919b485741e", "e67d58cef6ea"),
    ("SCAN-CRED-002", "8ebadb301f23", "aa3a390edcdf"),
    ("SCAN-DEP-001", "06498f6f5094", "73f81e777cfe"),
    ("SCAN-DEP-002", "88233ea07c44", "172339afb52d"),
    ("SCAN-DOC-001", "b94630037f03", "564895d2e545"),
    ("SCAN-DYN-001", "5e950eee8b31", "3bc1a5ce9088"),
    ("SCAN-ENV-001", "b3f3bd37008d", "816783b3af36"),
    ("SCAN-ENV-002", "65a268e23f4d", "cbcb658137b0"),
    ("SCAN-EXEC-001", "83fffe6c6f38", "e0b4316ffa72"),
    ("SCAN-EXEC-002", "0c03d8385736", "be5fe305d559"),
    ("SCAN-EXEC-003", "a191779bda83", "128afa65baaf"),
    ("SCAN-EXEC-004", "f0e50f60c69b", "aa494cd18bec"),
    ("SCAN-EXEC-005", "74bb06fdfa9d", "e915d2576d60"),
    ("SCAN-EXEC-006", "ac3513a56370", "589947c1bd08"),
    ("SCAN-EXT-001", "0186bf2267ee", "cd3df236e181"),
    ("SCAN-EXT-002", "7bd3198cb8af", "5f7422dc47cf"),
    ("SCAN-INJ-001", "0e316cfbf54a", "bf1125686df7"),
    ("SCAN-INJ-002", "74c5c6c3de12", "598bafc8bddf"),
    ("SCAN-INJ-003", "24bda463d492", "5c1f4a67fcd8"),
    ("SCAN-INJ-004", "62ef3a5cba65", "8f7e3ad5d3e5"),
    ("SCAN-INJ-005", "00a658c2657a", "acba4aa01b4e"),
    ("SCAN-INJ-006", "b77af41bbbcd", "cb76058717a8"),
    ("SCAN-INJ-007", "85cd71dd4737", "9e12cf6d667f"),
    ("SCAN-MEM-001", "0fc7328a9136", "aebc5e2d5142"),
    ("SCAN-NET-001", "dcb4d1f87a62", "b470bd4cbff4"),
    ("SCAN-NET-002", "7484630dff4c", "6d36cf80da13"),
    ("SCAN-NET-003", "cd0a76e5e8e7", "48bf2dc757f0"),
    ("SCAN-PERM-001", "6e956eaedfc0", "6be8e2b73870"),
    ("SCAN-PERM-002", "f5cb54f9f398", "9320bc47cdda"),
    ("SCAN-PLAT-001", "85b311087b63", "0f9ad67905b6"),
    ("SCAN-SECRET-001", "5c819a660c8e", "1f8866ac698c"),
)


def digest(parts: object) -> str:
    text = json.dumps(parts, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:DIGEST_LENGTH]


def prose_of(spec: RuleSpec) -> object:
    return [spec.title, spec.method, spec.detection, list(spec.basis)]


def examples_of(spec: RuleSpec) -> object:
    return [list(spec.patterns), list(spec.positive), list(spec.negative)]


def test_the_table_has_one_row_for_each_rule_in_catalogue_order() -> None:
    assert [row[0] for row in GOLDEN] == [spec.id for spec in CATALOG]


@pytest.mark.parametrize(("rule_id", "prose", "examples"), GOLDEN, ids=[row[0] for row in GOLDEN])
def test_the_prose_and_the_examples_of_each_rule_are_as_they_were_written(
    rule_id: str, prose: str, examples: str
) -> None:
    spec = rule_by_id(rule_id)
    assert spec is not None
    assert digest(prose_of(spec)) == prose, "title, method, detection or basis changed"
    assert digest(examples_of(spec)) == examples, "patterns or examples changed"
