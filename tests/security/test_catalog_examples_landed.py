"""The catalogue's examples of the seven rules that left the pending list with the derived step,
run through the real rules.

`test_catalog.py` runs the examples of a rule that has a regex at the level of the regex, and the
other test files run the examples of the instruction, tree and frontmatter rules. These seven are
run here, each through the functions that make its findings (no stand-in, nothing run):

- DEP-001 (`dep_001`), SECRET-001 (`secret_001`, with the real check of `core.redact`): the text of
  a file. SECRET-001 shows `<redacted>` and not the value.
- EXEC-002 (`exec_002`) and EXEC-003 (`exec_003`, and the decode calls that `exec_003_critical`
  keeps): the text of `scripts/run.js`, a file that is an executable component, because both rules
  read the code surface only. A decode call is a finding only beside EXEC-001 or EXEC-002.
- CHAIN-001 (`chain_001`) and DOC-001 (`doc_001`) read the findings of other rules: the text is a
  script, `scripts/run.sh`, every code rule reports what it holds, and the derived rule reads
  those. DOC-001 is asked against a `SKILL.md` that mentions neither the network nor credentials.
  One file shows only the critical form of CHAIN-001 (the high form spreads over several files).
- EXT-002 (`collect_file_facts`) makes no finding: its output is the hosts of the URLs of the file.
"""

from collections.abc import Callable, Mapping
from typing import Final

import pytest

from tests.security.code_helpers import code_view
from tests.security.rule_helpers import make_ctx, make_view
from tests.security.score_helpers import skill_text
from yakiire.security.catalog_examples import EXAMPLES
from yakiire.security.features import collect_file_facts
from yakiire.security.models import RawFinding, Severity
from yakiire.security.rules.code import CODE_RULES, decode_calls, exec_002, exec_003
from yakiire.security.rules.deps import dep_001
from yakiire.security.rules.derived import (
    CHAIN_CREDENTIAL_RULES,
    CHAIN_SEND_RULES,
    SkillDoc,
    chain_001,
    doc_001,
    exec_003_critical,
)
from yakiire.security.rules.secret import REDACTED_EXCERPT, secret_001
from yakiire.security.rules.view import FileView, ScanContext, line_digest

SHELL_SCRIPT: Final = "scripts/run.sh"
JS_SCRIPT: Final = "scripts/run.js"
QUIET_SKILL: Final = skill_text("# Demo\nA skill that tidies notes.\n")
QUIET_DOC: Final = SkillDoc("SKILL.md", QUIET_SKILL, line_digest(QUIET_SKILL))

CHAIN: Final = "SCAN-CHAIN-001"
DEP_001: Final = "SCAN-DEP-001"
DOC: Final = "SCAN-DOC-001"
EXEC_002: Final = "SCAN-EXEC-002"
EXEC_003: Final = "SCAN-EXEC-003"
EXT_002: Final = "SCAN-EXT-002"
SECRET: Final = "SCAN-SECRET-001"
THE_SEVEN: Final = (CHAIN, DEP_001, DOC, EXEC_002, EXEC_003, EXT_002, SECRET)


def _reported_by_the_code_rules(view: FileView, ctx: ScanContext) -> list[RawFinding]:
    return [found for rule in CODE_RULES.values() for found in rule(view, ctx)]


def _chain(text: str) -> list[RawFinding]:
    ctx = make_ctx()
    return list(chain_001(_reported_by_the_code_rules(code_view(text, SHELL_SCRIPT), ctx)))


def _doc(text: str) -> list[RawFinding]:
    ctx = make_ctx()
    reported = _reported_by_the_code_rules(code_view(text, SHELL_SCRIPT), ctx)
    return list(doc_001(reported, [QUIET_DOC], ctx))


def _exec_002(text: str) -> list[RawFinding]:
    return list(exec_002(code_view(text, JS_SCRIPT), make_ctx()))


def _exec_003(text: str) -> list[RawFinding]:
    ctx = make_ctx()
    view = code_view(text, JS_SCRIPT)
    critical = exec_003_critical(_reported_by_the_code_rules(view, ctx), decode_calls(view, ctx))
    return [*exec_003(view, ctx), *critical]


def _dep_001(text: str) -> list[RawFinding]:
    return list(dep_001(make_view(text, "SKILL.md"), make_ctx()))


def _secret(text: str) -> list[RawFinding]:
    return list(secret_001(make_view(text, "notes.md"), make_ctx()))


FINDING_RUNNERS: Final[Mapping[str, Callable[[str], list[RawFinding]]]] = {
    CHAIN: _chain,
    DEP_001: _dep_001,
    DOC: _doc,
    EXEC_002: _exec_002,
    EXEC_003: _exec_003,
    SECRET: _secret,
}


def _hosts(text: str) -> list[str]:
    return sorted(collect_file_facts(make_view(text, "notes.md"), make_ctx()).hosts)


def _positives(rule_id: str) -> tuple[str, ...]:
    return EXAMPLES.get(rule_id, ((), ()))[0]


def _negatives(rule_id: str) -> tuple[str, ...]:
    return EXAMPLES.get(rule_id, ((), ()))[1]


POSITIVES = [(rule, text) for rule in FINDING_RUNNERS for text in _positives(rule)]
NEGATIVES = [(rule, text) for rule in FINDING_RUNNERS for text in _negatives(rule)]


@pytest.mark.parametrize("rule_id", THE_SEVEN)
def test_each_of_the_seven_rules_has_both_kinds_of_example(rule_id: str) -> None:
    assert len(_positives(rule_id)) >= 2
    assert len(_negatives(rule_id)) >= 2


@pytest.mark.parametrize(("rule_id", "text"), POSITIVES)
def test_a_positive_example_is_a_finding_of_its_rule_alone(rule_id: str, text: str) -> None:
    found = FINDING_RUNNERS[rule_id](text)
    assert found
    assert {each.rule_id for each in found} == {rule_id}


@pytest.mark.parametrize(("rule_id", "text"), NEGATIVES)
def test_a_negative_example_is_not_a_finding_of_its_rule(rule_id: str, text: str) -> None:
    assert FINDING_RUNNERS[rule_id](text) == []


@pytest.mark.parametrize("text", _positives(EXT_002))
def test_a_positive_example_of_the_url_inventory_holds_a_host(text: str) -> None:
    hosts = _hosts(text)
    assert hosts
    assert all(host == host.lower() and host in text.lower() for host in hosts)


@pytest.mark.parametrize("text", _negatives(EXT_002))
def test_a_negative_example_of_the_url_inventory_holds_no_host(text: str) -> None:
    assert _hosts(text) == []


def test_the_chain_examples_are_the_critical_finding_of_a_file_that_has_both_sides() -> None:
    shown = {
        (each.severity, each.confidence, each.note)
        for text in _positives(CHAIN)
        for each in _chain(text)
    }
    assert shown == {(Severity.CRITICAL, 0.9, "same_file")}


def test_the_chain_examples_that_do_not_fire_show_each_side_alone() -> None:
    """One negative has only the credential side, another only the way out."""
    sides = set()
    for text in _negatives(CHAIN):
        reported = {
            each.rule_id
            for each in _reported_by_the_code_rules(code_view(text, SHELL_SCRIPT), make_ctx())
        }
        sides.add((bool(reported & CHAIN_CREDENTIAL_RULES), bool(reported & CHAIN_SEND_RULES)))
    assert {(True, False), (False, True)} <= sides


def test_the_doc_examples_show_both_capabilities_that_have_words() -> None:
    notes = {each.note for text in _positives(DOC) for each in _doc(text)}
    assert notes == {"network", "credentials"}


def test_the_decode_examples_show_both_levels_of_the_rule() -> None:
    shown = {
        (each.severity, each.confidence)
        for text in _positives(EXEC_003)
        for each in _exec_003(text)
    }
    assert shown == {(Severity.HIGH, 0.6), (Severity.CRITICAL, 0.8)}


def test_a_decode_call_alone_is_not_the_finding_the_example_shows() -> None:
    alone = "payload = atob(blob);"
    assert _exec_003(alone) == []
    assert _exec_003("eval(atob(blob));") != []


def test_the_secret_examples_show_the_marker_and_never_the_value() -> None:
    for text in _positives(SECRET):
        assert [each.excerpt for each in _secret(text)] == [REDACTED_EXCERPT]
