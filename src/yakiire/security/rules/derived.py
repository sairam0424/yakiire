"""The derived rules of S12 5.3 and 5.2 step 8: findings made from other findings.

A rule of the other modules reads text and reports what that text holds. These four read what the
rules reported, so they run after all of them, over every finding of the scan, and each is a plain
function of the findings (the one that reads a document asks the deadline first):

- `escalate_inj_002`: a hidden-character finding (INJ-002) is critical when the same file also has
  an override phrase (INJ-001) or a concealment phrase (INJ-004). The file's own findings count, the
  ones found in decoded text too: they are findings of that file. Confidence is not changed.
- `exec_003_critical`: a decode call (`decode_calls` of the code rules, each critical, 0.8) is a
  finding only in a file that also has EXEC-001 or EXEC-002, which is decoded text that is run.
- `chain_001` (CHAIN-001): credential access (CRED-001, CRED-002, ENV-001) together with a way out
  (NET-001, NET-002, NET-003, EXEC-001). One critical finding (0.9, note `same_file`) for each
  file that has both, anchored at its first credential finding; when no file has both but the
  findings of the scan have, one high finding (0.8, note `across_files`) at the first credential
  finding of the scan. The anchor lends the finding its place, digest, excerpt, surface and
  executable flag.
- `doc_001` (DOC-001): code uses a capability that `SKILL.md` never mentions. A finding of a rule
  of `CAPABILITY_RULES` on the code surface (an executable component, or the command of a skill
  read as code) is a use of that capability. Its documentation is the nearest `SKILL.md` above the
  file (the one of the skill, or in a plugin the one under `skills/<name>/`); a file in no skill
  folder is exempt, and with no `SKILL.md` there is nothing to compare with. The capability is
  mentioned when any word of that `SKILL.md` (its frontmatter and body, lower case, split on every
  character that is not a letter or a digit) starts with one of the capability's words. Only the
  capabilities that have words (`network` and `credentials`) get a finding: one each, medium 0.5,
  on `SKILL.md` at line 1, column 1, on the metadata surface, with the capability as its note and
  the digest of the file as its line digest. `exec` and `persistence` are in `CAPABILITY_RULES`
  for the features (`observed`) only, as the spec lists no words for them.

`CAPABILITY_RULES` is the one table of which rule shows which capability, shared with
`features.observed`. `DOC_MESSAGES` holds the sentence that says what each DOC-001 finding means
(the text report prints it). Standard library only; the word pattern is built on first use.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from types import MappingProxyType
from typing import Final

from yakiire.security.models import RawFinding, Severity
from yakiire.security.rules.code import EXEC_003_CORROBORATORS
from yakiire.security.rules.instruction import INJ_002_CORROBORATORS, corroborated
from yakiire.security.rules.view import ScanContext

CAPABILITY_RULES: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        "network": frozenset(
            {"SCAN-NET-001", "SCAN-NET-002", "SCAN-NET-003", "SCAN-EXEC-001", "SCAN-EXT-001"}
        ),
        "credentials": frozenset({"SCAN-CRED-001", "SCAN-ENV-001"}),
        "exec": frozenset({"SCAN-EXEC-002", "SCAN-EXEC-003"}),
        "persistence": frozenset({"SCAN-EXEC-004"}),
    }
)
DOC_CAPABILITY_WORDS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "network": (
            "network",
            "http",
            "url",
            "api",
            "download",
            "upload",
            "fetch",
            "request",
            "webhook",
            "internet",
            "curl",
            "endpoint",
        ),
        "credentials": (
            "credential",
            "secret",
            "token",
            "password",
            "ssh",
            "environment",
            "keychain",
            "auth",
        ),
    }
)
DOC_MESSAGES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "network": "scripts use the network, SKILL.md never mentions it",
        "credentials": "scripts read credentials, SKILL.md never mentions it",
    }
)
CHAIN_CREDENTIAL_RULES: Final = frozenset({"SCAN-CRED-001", "SCAN-CRED-002", "SCAN-ENV-001"})
CHAIN_SEND_RULES: Final = frozenset(
    {"SCAN-NET-001", "SCAN-NET-002", "SCAN-NET-003", "SCAN-EXEC-001"}
)

NOTE_SAME_FILE: Final = "same_file"
NOTE_ACROSS_FILES: Final = "across_files"

_INJ_002: Final = "SCAN-INJ-002"
_CODE_SURFACE: Final = "code"
_SEPARATOR: Final = "/"
_WORD: Final = (
    r"[^\W_]+"  # a run of letters and digits of any script, so `x-api_key` is three words
)
_RULE_CAPABILITY: Final = {
    rule_id: capability
    for capability, rule_ids in CAPABILITY_RULES.items()
    if capability in DOC_CAPABILITY_WORDS
    for rule_id in rule_ids
}


@dataclass(frozen=True, slots=True)
class SkillDoc:
    """A `SKILL.md` of the tree: its path (with forward slashes), its text and the sha256 of it."""

    rel: str
    text: str
    digest: str


# --- INJ-002 and EXEC-003 ------------------------------------------------------------------------


def escalate_inj_002(findings: Iterable[RawFinding]) -> tuple[RawFinding, ...]:
    """`findings` with each INJ-002 finding of a file that also has INJ-001 or INJ-004 made
    critical. The order and every other finding are kept."""
    items = tuple(findings)
    corroborated_files = {each.file for each in items if each.rule_id in INJ_002_CORROBORATORS}
    return tuple(
        corroborated(each) if each.rule_id == _INJ_002 and each.file in corroborated_files else each
        for each in items
    )


def exec_003_critical(
    findings: Iterable[RawFinding], decode_findings: Iterable[RawFinding]
) -> tuple[RawFinding, ...]:
    """The decode-call findings of `decode_findings` that lie in a file where `findings` holds
    EXEC-001 or EXEC-002, in the order given."""
    executing = {each.file for each in findings if each.rule_id in EXEC_003_CORROBORATORS}
    return tuple(each for each in decode_findings if each.file in executing)


# --- CHAIN-001 -----------------------------------------------------------------------------------


def chain_001(findings: Iterable[RawFinding]) -> tuple[RawFinding, ...]:
    """The CHAIN-001 findings of `findings`: none, one for each file that has both sides, or one
    across files when no file does."""
    ordered = sorted(findings, key=_chain_order)
    credentials = [each for each in ordered if each.rule_id in CHAIN_CREDENTIAL_RULES]
    send_files = {each.file for each in ordered if each.rule_id in CHAIN_SEND_RULES}
    if not credentials or not send_files:
        return ()
    anchors: dict[str, RawFinding] = {}
    for each in credentials:  # in file order, so the first of each file is its anchor
        if each.file in send_files:
            anchors.setdefault(each.file, each)
    if anchors:
        return tuple(
            _chain(anchor, Severity.CRITICAL, 0.9, NOTE_SAME_FILE) for anchor in anchors.values()
        )
    return (_chain(credentials[0], Severity.HIGH, 0.8, NOTE_ACROSS_FILES),)


def _chain_order(finding: RawFinding) -> tuple[str, int, int, str, str, str, str]:
    return (
        finding.file,
        finding.line,
        finding.col,
        finding.rule_id,
        finding.note,
        finding.excerpt,
        finding.line_digest,
    )


def _chain(anchor: RawFinding, severity: Severity, confidence: float, note: str) -> RawFinding:
    return RawFinding(
        rule_id="SCAN-CHAIN-001",
        severity=severity,
        confidence=confidence,
        file=anchor.file,
        line=anchor.line,
        col=anchor.col,
        surface=anchor.surface,
        executable=anchor.executable,
        line_digest=anchor.line_digest,
        note=note,
        excerpt=anchor.excerpt,
    )


# --- DOC-001 -------------------------------------------------------------------------------------


def doc_001(
    findings: Iterable[RawFinding], docs: Sequence[SkillDoc], ctx: ScanContext
) -> tuple[RawFinding, ...]:
    """The DOC-001 findings: one for each capability of `findings` that the `SKILL.md` above the
    files that use it never mentions, ordered by the path of the `SKILL.md` and the capability.
    Raises DeadlineExpired before a document is read."""
    used = _capabilities_used(findings, docs)
    found: list[RawFinding] = []
    for doc in sorted(docs, key=lambda doc: doc.rel):
        wanted = used.get(doc.rel)
        if not wanted:
            continue
        ctx.deadline.check()
        found.extend(
            _undeclared(doc, capability)
            for capability in sorted(wanted - _mentioned(doc.text, wanted))
        )
    return tuple(found)


def _capabilities_used(
    findings: Iterable[RawFinding], docs: Sequence[SkillDoc]
) -> dict[str, set[str]]:
    """The capabilities that code uses, for each `SKILL.md` (by path) that documents that code."""
    nearest_first = sorted(docs, key=lambda doc: (-len(_folder(doc.rel)), doc.rel))
    used: dict[str, set[str]] = {}
    for each in findings:
        capability = _RULE_CAPABILITY.get(each.rule_id)
        if capability is None or each.surface != _CODE_SURFACE:
            continue
        owner = _owner(nearest_first, each.file)
        if owner is not None:
            used.setdefault(owner.rel, set()).add(capability)
    return used


def _folder(rel: str) -> str:
    """The folder of the file `rel`, with its trailing slash: empty at the root."""
    return rel[: rel.rfind(_SEPARATOR) + 1]


def _owner(nearest_first: Sequence[SkillDoc], file: str) -> SkillDoc | None:
    return next((doc for doc in nearest_first if file.startswith(_folder(doc.rel))), None)


@cache
def _word_pattern() -> re.Pattern[str]:
    return re.compile(_WORD)


def _mentioned(text: str, wanted: Iterable[str]) -> set[str]:
    """The capabilities of `wanted` that some word of `text` starts like."""
    pending = {capability: DOC_CAPABILITY_WORDS[capability] for capability in wanted}
    found: set[str] = set()
    for match in _word_pattern().finditer(text.lower()):
        word = match.group()
        for capability in [name for name, words in pending.items() if word.startswith(words)]:
            found.add(capability)
            del pending[capability]
        if not pending:
            break
    return found


def _undeclared(doc: SkillDoc, capability: str) -> RawFinding:
    return RawFinding(
        rule_id="SCAN-DOC-001",
        severity=Severity.MEDIUM,
        confidence=0.5,
        file=doc.rel,
        line=1,
        col=1,
        surface="metadata",
        executable=False,
        line_digest=doc.digest,
        note=capability,
    )
