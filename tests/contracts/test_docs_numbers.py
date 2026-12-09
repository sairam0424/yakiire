"""Every number in the documents about `lint` and `scan` is the number the code uses.

The caps, the counts of rules and the time limits are read from the constants that set them and
written into the phrase a document has to hold, so a constant that changes without its sentence is
a red test. The phrases are the ones that say what the number limits (`a file over 8 MiB`, `a run
longer than 60 seconds`), not the bare number, since `8 MiB` and `60 seconds` are also in other
sentences of the same documents that are about something else.
"""

import json
import re
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.test_docs_support import (
    KIB,
    MIB,
    Claim,
    missing_claims,
    read_docs,
    run_in_repo,
)
from yakiire.core.folderhash import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES
from yakiire.core.lint.claude_validate import (
    MAX_OUTPUT_BYTES,
    VALIDATE_TIMEOUT_S,
    VERSION_TIMEOUT_S,
)
from yakiire.core.lint.cli_lint import DEFAULT_MAX_FINDINGS
from yakiire.core.lint.config import MAX_CONFIG_BYTES
from yakiire.core.mcpsurfaces import MAX_MANIFEST_BYTES
from yakiire.core.skillfmt.constants import (
    DISCOVERY_ENTRY_CAP,
    LINT_TIME_BUDGET_S,
    MAX_FINDINGS_PER_SKILL,
    MAX_FLOW_DEPTH,
    MAX_FRONTMATTER_BYTES,
    MAX_REGEX_LINE_CHARS,
    MAX_SKILL_MD_BYTES,
)
from yakiire.core.skillfmt.discovery import MAX_LINK_HOPS, WALK_ENTRY_CAP
from yakiire.core.skillfmt.tree import READ_BUDGET_BYTES, READ_BUDGET_FILES
from yakiire.security.cli import DEFAULT_MAX_CHARS
from yakiire.security.models import (
    DEFAULT_MAX_AST_BYTES,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_TIME_BUDGET_S,
    EXCERPT_MAX,
    LINE_WINDOW,
    MAX_BLOB_DEPTH,
    MAX_DECODED_BYTES,
    MAX_FINDINGS,
    MAX_SKILLS_PER_DIR,
    RULESET_VERSION,
    WINDOW_OVERLAP,
)
from yakiire.security.rules.patterns import B64_BLOB
from yakiire.security.tree import MAX_ENTRIES

README: Final = "README.md"
CHANGELOG: Final = "CHANGELOG.md"
SECURITY: Final = "SECURITY.md"
SCAN_SECONDS: Final = int(DEFAULT_TIME_BUDGET_S)
BLOB_QUANTIFIER: Final = re.compile(r"\{(\d+),\}")


def _blob_minimum() -> int:
    """The number of base64 characters in a row that make a blob, read from the pattern."""
    found = BLOB_QUANTIFIER.search(B64_BLOB)
    assert found is not None, B64_BLOB
    return int(found.group(1))


def _count(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *arguments: str) -> int:
    rows = json.loads(run_in_repo(monkeypatch, tmp_path, *arguments).stdout)
    return len(rows["rules"] if isinstance(rows, dict) else rows)


def _readme(lint_rules: int, scan_rules: int) -> tuple[Claim, ...]:
    return (
        Claim(README, f"against {lint_rules} format rules", "the number of lint rules"),
        Claim(README, f"Check skills against the {lint_rules} format rules", "the lint help"),
        Claim(README, f"{scan_rules} static rules of ruleset {RULESET_VERSION}", "the scan rules"),
        Claim(
            README, f"not mean that the {scan_rules} rules found nothing", "what SAFE does not say"
        ),
        Claim(README, f"a file over {DEFAULT_MAX_FILE_BYTES // MIB} MiB", "the scan file cap"),
        Claim(README, f"a Python file over {DEFAULT_MAX_AST_BYTES // KIB} KiB", "the tree cap"),
        Claim(README, f"a run longer than {LINT_TIME_BUDGET_S} seconds", "the lint deadline"),
        Claim(README, f"the {SCAN_SECONDS} seconds a scan may take", "the scan deadline"),
        Claim(README, f"more than {DISCOVERY_ENTRY_CAP} skill folders", "the lint walk cap"),
        Claim(README, f"more than {MAX_FINDINGS_PER_SKILL:,} findings for one skill", "lint cap"),
        Claim(README, f"more than {MAX_FINDINGS:,} findings each end in", "the findings caps"),
        Claim(
            README,
            f"more than {MAX_FILES:,} files, {MAX_FILE_BYTES // MIB} MiB for one file, "
            f"{MAX_TOTAL_BYTES // MIB} MiB in all, more than {MAX_ENTRIES:,} entries of any kind",
            "what refuses the folder hash",
        ),
        Claim(README, f"the first {MAX_SKILLS_PER_DIR} by name", "the skills of a plugin"),
        Claim(README, f"is {DEFAULT_MAX_CHARS:,} by default", "the --max-chars default"),
        Claim(README, f"({DEFAULT_MAX_FINDINGS}; the last line still counts all", "max findings"),
        Claim(
            README,
            f"at most {MAX_SKILL_MD_BYTES // MIB} MiB, its frontmatter block at most "
            f"{MAX_FRONTMATTER_BYTES // KIB} KiB",
            "the SKILL.md caps",
        ),
        Claim(README, f"at most {MAX_CONFIG_BYTES // KIB} KiB; `--config FILE`", "the toml cap"),
        Claim(README, f"decoded only to a depth of {MAX_BLOB_DEPTH}", "the base64 depth"),
        Claim(README, f"cut to {EXCERPT_MAX} characters", "the excerpt of a finding"),
        Claim(README, f"at most {EXCERPT_MAX} characters", "the excerpt of a finding"),
    )


def _changelog(lint_rules: int, scan_rules: int) -> tuple[Claim, ...]:
    return (
        Claim(CHANGELOG, f"against {lint_rules} format rules", "the number of lint rules"),
        Claim(CHANGELOG, f"{scan_rules} rules (ruleset {RULESET_VERSION})", "the scan rules"),
        Claim(
            CHANGELOG,
            f"A file over {DEFAULT_MAX_FILE_BYTES // MIB} MiB, a Python file over "
            f"{DEFAULT_MAX_AST_BYTES // KIB} KiB",
            "the scan caps",
        ),
        Claim(CHANGELOG, f"takes more than {SCAN_SECONDS} seconds", "the scan deadline"),
    )


def _security_scan() -> tuple[Claim, ...]:
    hash_caps = f"{MAX_FILES:,} files, {MAX_FILE_BYTES // MIB} MiB a file and "
    return (
        Claim(SECURITY, f"A file over {DEFAULT_MAX_FILE_BYTES // MIB} MiB is not read", "file cap"),
        Claim(
            SECURITY,
            f"A Python file over {DEFAULT_MAX_AST_BYTES // KIB} KiB is not parsed",
            "the tree cap",
        ),
        Claim(SECURITY, f"The tree is listed up to {MAX_ENTRIES:,} entries", "the entries cap"),
        Claim(SECURITY, hash_caps + f"{MAX_TOTAL_BYTES // MIB} MiB in all", "the hash caps"),
        Claim(
            SECURITY,
            f"one with more than {MAX_ENTRIES:,} entries of any kind",
            "the entries that refuse the folder hash",
        ),
        Claim(
            SECURITY,
            f"windows of {LINE_WINDOW:,} characters that overlap by {WINDOW_OVERLAP} characters",
            "the line windows",
        ),
        Claim(SECURITY, f"decoded to a depth of {MAX_BLOB_DEPTH}", "the base64 depth"),
        Claim(SECURITY, f"to at most {MAX_DECODED_BYTES // KIB} KiB", "the decoded size"),
        Claim(SECURITY, f"Only blobs of {_blob_minimum()} or more characters", "the blob size"),
        Claim(
            SECURITY,
            f"At most {MAX_FINDINGS:,} findings are kept for one skill",
            "the scan findings cap",
        ),
        Claim(SECURITY, f"A scan stops after {SCAN_SECONDS} seconds", "the scan deadline"),
        Claim(
            SECURITY, f"A plugin lists at most {MAX_SKILLS_PER_DIR} skill folders", "the plugin cap"
        ),
        Claim(
            SECURITY,
            f"4 x `--max-chars` + 4 bytes ({DEFAULT_MAX_CHARS:,} characters by default)",
            "text cap",
        ),
        Claim(SECURITY, f"cut to {EXCERPT_MAX} characters", "the excerpt of a finding"),
    )


def _security_lint() -> tuple[Claim, ...]:
    return (
        Claim(
            SECURITY,
            f"A `SKILL.md` over {MAX_SKILL_MD_BYTES // MIB} MiB, a frontmatter block over "
            f"{MAX_FRONTMATTER_BYTES // KIB} KiB",
            "the SKILL.md caps",
        ),
        Claim(SECURITY, f"nested deeper than {MAX_FLOW_DEPTH} levels", "the flow depth"),
        Claim(SECURITY, f"A line over {MAX_REGEX_LINE_CHARS:,} characters", "the regex line cap"),
        Claim(
            SECURITY,
            f"A `skills` folder lists at most {DISCOVERY_ENTRY_CAP} skill folders",
            "the lint walk cap",
        ),
        Claim(SECURITY, f"a walk stops at {WALK_ENTRY_CAP:,} entries", "the lint walk entries"),
        Claim(
            SECURITY,
            f"stop at {READ_BUDGET_FILES} files and {READ_BUDGET_BYTES // MIB} MiB",
            "the read budget",
        ),
        Claim(SECURITY, f"read up to {MAX_CONFIG_BYTES // KIB} KiB", "the toml cap"),
        Claim(SECURITY, f"up to {MAX_MANIFEST_BYTES // MIB} MiB", "the manifest cap"),
        Claim(
            SECURITY,
            f"at most {MAX_FINDINGS_PER_SKILL:,} findings are kept for one skill",
            "lint findings cap",
        ),
        Claim(SECURITY, f"a run stops after {LINT_TIME_BUDGET_S} seconds", "the lint deadline"),
        Claim(SECURITY, f"at most {MAX_LINK_HOPS} links", "the links of one way down"),
        Claim(
            SECURITY,
            f"{int(VALIDATE_TIMEOUT_S)} seconds ({int(VERSION_TIMEOUT_S)} for `--version`)",
            "the claude timeouts",
        ),
        Claim(SECURITY, f"output over {MAX_OUTPUT_BYTES // MIB} MiB", "the claude output cap"),
    )


def test_the_numbers_of_the_documents_are_the_numbers_of_the_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    lint_rules = _count(monkeypatch, tmp_path, "lint", "rules", "--json")
    scan_rules = _count(monkeypatch, tmp_path, "scan", "rules", "--json")
    assert lint_rules > 0 and scan_rules > 0
    claims = (
        *_readme(lint_rules, scan_rules),
        *_changelog(lint_rules, scan_rules),
        *_security_scan(),
        *_security_lint(),
    )
    assert not missing_claims(claims, read_docs(README, CHANGELOG, SECURITY))
