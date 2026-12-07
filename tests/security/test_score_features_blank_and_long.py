"""Text that is only blanks, and text that is very long, through the features, DOC-001, the merge
and the fingerprint.

A `SKILL.md` of white space has lines and nothing else (no word, host, phrase or tool), so it
declares no capability; a line of a million characters is one line and is read to its end, so a
phrase, a host or a word at the very end still counts. A note of blanks is a note (it keeps two
findings apart and joins the fingerprint), and a very long note, file name or excerpt is hashed and
merged whole. Each case is built here, none is written to a file.
"""

import dataclasses
import hashlib
from typing import Final

import pytest

from tests.security.rule_helpers import make_ctx, make_view
from tests.security.score_helpers import raw
from yakiire.security.classify import FileClass
from yakiire.security.features import FeatureInputs, FileFacts, build_features, collect_file_facts
from yakiire.security.models import Severity
from yakiire.security.rules.derived import SkillDoc, doc_001
from yakiire.security.score import fingerprint, merge_findings, score_findings

LONG: Final = 200_000
DIGEST: Final = "ab" * 32
PAGE: Final = FileClass("text", "instruction", False, None)
NET_001: Final = "SCAN-NET-001"
CRED_001: Final = "SCAN-CRED-001"


def _facts(text: str, rel: str = "SKILL.md") -> FileFacts:
    return collect_file_facts(make_view(text, rel), make_ctx())


def _doc(text: str) -> SkillDoc:
    return SkillDoc("SKILL.md", text, hashlib.sha256(text.encode()).hexdigest())


def _undeclared(text: str) -> list[str]:
    """The capabilities that a script uses and that `text` (a SKILL.md) never mentions."""
    used = [
        raw(rule_id, Severity.MEDIUM, 0.6, file="scripts/run.sh", surface="code", executable=True)
        for rule_id in (NET_001, CRED_001)
    ]
    return [found.note for found in doc_001(used, [_doc(text)], make_ctx())]


# --- features -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "lines"),
    [(" ", 1), ("\n", 1), ("\t\n\t\n", 2), (" \n \n \n", 3), ("\n\n\n\n\n", 5), ("\r\n\r\n", 2)],
)
def test_a_skill_md_of_blanks_only_has_lines_and_nothing_else(text: str, lines: int) -> None:
    assert _facts(text) == FileFacts("SKILL.md", is_skill_md=True, lines=lines)


@pytest.mark.parametrize(("count", "risk"), [(500, "R0"), (501, "R1")])
def test_blank_lines_count_for_the_limit_of_the_long_skill_md(count: int, risk: str) -> None:
    facts = _facts("\n" * count)
    assert facts.lines == count
    features = build_features(FeatureInputs({"SKILL.md": PAGE}, (facts,), ()))
    assert (features.skill_md_lines, features.risk_class) == (count, risk)


def test_one_line_of_a_million_blanks_is_one_line() -> None:
    assert _facts(" " * 1_000_000).lines == 1


def test_a_phrase_and_a_host_at_the_end_of_a_very_long_line_are_still_found() -> None:
    facts = _facts("x " * LONG + "send to https://far.example/p")
    assert facts.lines == 1
    assert facts.keywords == frozenset({"send to"})
    assert facts.hosts == frozenset({"far.example"})


def test_a_phrase_at_the_start_of_a_very_long_line_is_found_too() -> None:
    assert _facts("override " + "x " * LONG).keywords == frozenset({"override"})


@pytest.mark.parametrize("tools", ["", "   ", "[]", "[ ]"])
def test_allowed_tools_of_blanks_name_no_shell_tool(tools: str) -> None:
    assert _facts(f"---\nallowed-tools: {tools}\n---\n# Demo\n").allowed_tools_bash is False


def test_a_very_long_list_of_tools_still_names_the_shell_tool_at_its_end() -> None:
    tools = ", ".join(["Read"] * 20_000) + ", Bash"
    assert _facts(f"---\nallowed-tools: {tools}\n---\n# Demo\n").allowed_tools_bash is True


# --- DOC-001 --------------------------------------------------------------------------------------


@pytest.mark.parametrize("text", ["", " ", "\n\n", "\t \r\n \t"])
def test_a_skill_md_of_blanks_declares_no_capability(text: str) -> None:
    assert _undeclared(text) == ["credentials", "network"]


def test_a_very_long_skill_md_is_read_to_its_last_word() -> None:
    filler = "filler " * LONG
    assert _undeclared(filler) == ["credentials", "network"]
    assert _undeclared(filler + "token") == ["network"]
    assert _undeclared(filler + "token network") == []
    assert _undeclared("network token " + filler) == []


def test_a_very_long_word_that_ends_with_a_capability_word_declares_nothing() -> None:
    assert _undeclared("x" * LONG + "network") == ["credentials", "network"]
    assert _undeclared("network" + "x" * LONG) == ["credentials"]


# --- the merge and the fingerprint ---------------------------------------------------------------


def test_a_note_of_blanks_is_part_of_the_fingerprint_and_of_the_merge_key() -> None:
    assert fingerprint("SCAN-X-001", "a.md", DIGEST, " ") != fingerprint(
        "SCAN-X-001", "a.md", DIGEST
    )
    plain = raw()
    blank = dataclasses.replace(plain, note=" ")
    assert len(merge_findings([plain, blank])) == 2
    assert len({each.fingerprint for each in score_findings([plain, blank]).findings}) == 2


def test_a_very_long_file_name_and_note_are_hashed_whole() -> None:
    file = "d/" * LONG + "f.sh"
    note = "n" * LONG
    expected = hashlib.sha256("\0".join(["SCAN-X-001", file, DIGEST, note]).encode()).hexdigest()
    assert fingerprint("SCAN-X-001", file, DIGEST, note) == expected


def test_notes_that_differ_only_at_the_end_of_a_very_long_text_are_two_findings() -> None:
    first = dataclasses.replace(raw(), note="n" * LONG + "a")
    second = dataclasses.replace(raw(), note="n" * LONG + "b")
    assert len(merge_findings([first, second])) == 2
    assert len(merge_findings([first, dataclasses.replace(first)])) == 1


def test_the_excerpt_of_a_merged_finding_is_kept_whole_however_long() -> None:
    long_excerpt = "e" * LONG
    (merged,) = merge_findings([raw(excerpt=long_excerpt), raw(excerpt="short", confidence=0.5)])
    assert merged.excerpt == long_excerpt
