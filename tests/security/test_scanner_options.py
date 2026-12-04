"""The options of a scan (`ScanOptions`) as `scan_skill` uses them: sizes, the secret check, the
clock. Each limit is held at its edge: a file of exactly the limit is scanned, one byte more is not.
"""

import hashlib
from dataclasses import replace
from pathlib import Path

from tests.security.fixtures import EXECUTABLE, skill
from tests.security.scan_helpers import INJECTION
from tests.support.trees import FileSpec, write_tree
from yakiire.security.models import ScanOptions, ScanResult
from yakiire.security.scanner import DEFAULT_OPTIONS, scan_skill
from yakiire.security.score import fingerprint

TEXT = (INJECTION + "\n").encode()
HUNDRED_BYTES = INJECTION.encode().ljust(99, b" ") + b"\n"


def make(tmp_path: Path, files: dict[str, FileSpec]) -> Path:
    return write_tree(tmp_path / "skill", {"SKILL.md": skill("# Demo\n"), **files})


def notes_of(result: ScanResult, rule_id: str) -> list[tuple[str, str]]:
    return [(each.file, each.note) for each in result.findings if each.rule_id == rule_id]


# --- the size of a file ---------------------------------------------------------------------------


def test_a_file_of_exactly_the_size_limit_is_scanned(tmp_path: Path) -> None:
    root = make(tmp_path, {"a.md": HUNDRED_BYTES})
    result = scan_skill(root, replace(DEFAULT_OPTIONS, max_file_bytes=100))
    assert result.completeness.is_complete
    assert notes_of(result, "SCAN-AST-004") == []
    assert [each.file for each in result.findings if each.rule_id == "SCAN-INJ-001"] == ["a.md"]


def test_a_file_one_byte_over_the_size_limit_is_a_gap_and_is_not_scanned(tmp_path: Path) -> None:
    root = make(tmp_path, {"a.md": HUNDRED_BYTES})
    result = scan_skill(root, replace(DEFAULT_OPTIONS, max_file_bytes=99))
    assert result.completeness.reasons == ("file_too_large",)
    assert notes_of(result, "SCAN-AST-004") == [("a.md", "file_too_large")]
    assert "SCAN-INJ-001" not in {each.rule_id for each in result.findings}


# --- the size of a Python file --------------------------------------------------------------------


def test_a_python_file_over_the_tree_limit_is_a_gap_of_the_scan_with_the_digest_of_its_bytes(
    tmp_path: Path,
) -> None:
    source = b"import sys\neval(sys.argv[1])\n"
    root = make(tmp_path, {"scripts/r.py": source})
    result = scan_skill(root, replace(DEFAULT_OPTIONS, max_ast_bytes=len(source) - 1))
    assert result.completeness.reasons == ("ast_too_large",)
    assert not result.completeness.is_complete
    (gap,) = [each for each in result.findings if each.rule_id == "SCAN-AST-004"]
    assert (gap.file, gap.note, gap.executable) == ("scripts/r.py", "ast_too_large", True)
    digest = hashlib.sha256(source).hexdigest()
    assert gap.fingerprint == fingerprint("SCAN-AST-004", "scripts/r.py", digest, "ast_too_large")
    (hit,) = [each for each in result.findings if each.rule_id == "SCAN-EXEC-002"]
    assert hit.confidence == 0.6


def test_a_python_file_of_exactly_the_tree_limit_is_parsed(tmp_path: Path) -> None:
    source = b"import sys\neval(sys.argv[1])\n"
    root = make(tmp_path, {"scripts/r.py": source})
    result = scan_skill(root, replace(DEFAULT_OPTIONS, max_ast_bytes=len(source)))
    assert result.completeness.is_complete
    (hit,) = [each for each in result.findings if each.rule_id == "SCAN-EXEC-002"]
    assert hit.confidence == 0.8


# --- the secret check -----------------------------------------------------------------------------


def test_a_scan_without_a_secret_check_is_incomplete_whatever_it_finds(tmp_path: Path) -> None:
    root = make(tmp_path, {})
    result = scan_skill(root, replace(DEFAULT_OPTIONS, secret_check=None))
    assert result.findings == ()
    assert result.completeness.reasons == ("secret_rule_unavailable",)
    assert (result.risk.score, result.risk.recommendation.value) == (0, "SAFE")
    assert result.risk.scan_status == "fail"


def test_a_check_that_fails_is_asked_once_and_not_again_for_the_other_files(
    tmp_path: Path,
) -> None:
    asked: list[str] = []

    def failing(line: str) -> bool:
        asked.append(line)
        raise RuntimeError(line)

    root = make(tmp_path, {"a.md": TEXT, "b.md": TEXT, "scripts/c.sh": (b"id\n", EXECUTABLE)})
    result = scan_skill(root, ScanOptions(secret_check=failing))
    assert len(asked) == 1
    assert result.completeness.reasons == ("secret_rule_unavailable",)
    assert [each.file for each in result.findings if each.rule_id == "SCAN-INJ-001"] == [
        "a.md",
        "b.md",
    ]
    assert result.completeness.scanned_files == result.completeness.total_files == 4


def test_a_check_that_is_given_decides_which_lines_are_secrets(tmp_path: Path) -> None:
    root = make(tmp_path, {"references/a.md": b"fine\na HIT here\n"})
    result = scan_skill(root, ScanOptions(secret_check=lambda line: "HIT" in line))
    assert [(each.file, each.line) for each in result.findings] == [("references/a.md", 2)]
    assert result.findings[0].rule_id == "SCAN-SECRET-001"
    assert result.completeness.is_complete
