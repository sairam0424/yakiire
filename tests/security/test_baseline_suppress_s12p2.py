"""S12 step 7 (lane S12P2): which findings a baseline suppresses (S12 5.2 step 9, D-S12-26, S12G-3).

The set is the fingerprints of the entries, and only when the baseline was written for the ruleset
that is running and the tier is one that honours a baseline. A fingerprint holds the line digest,
so an entry never matches by rule id and file alone.
"""

import json
from pathlib import Path
from typing import Any, Final, cast

import pytest

from tests.security.score_helpers import raw
from yakiire.security.baseline import (
    BASELINE_IGNORED_TIERS,
    BASELINE_SCHEMA,
    TIERS,
    Baseline,
    Tier,
    load_baseline,
    parse_baseline,
    stale,
    suppressed_set,
)
from yakiire.security.catalog import CATALOG
from yakiire.security.models import RULESET_VERSION, RawFinding, Severity
from yakiire.security.rules.view import line_digest
from yakiire.security.score import fingerprint, score_findings

HONOURING: Final[tuple[Tier, ...]] = ("domain", "external")
IGNORING: Final[tuple[Tier, ...]] = ("always-on", "core")
RULE: Final = "SCAN-EXEC-002"
FILE: Final = "tools/run.py"
LINE: Final = "os.system(command)"
OTHER_RULE: Final = next(spec.id for spec in CATALOG if spec.id != RULE)


def baseline_of(*prints: str, version: str = RULESET_VERSION) -> Baseline:
    entries = [
        {
            "fingerprint": each,
            "rule_id": RULE,
            "file": FILE,
            "reason": "reviewed by a person",
            "approved_by": "alice",
        }
        for each in prints
    ]
    return parse_baseline(
        json.dumps({"schema": BASELINE_SCHEMA, "ruleset_version": version, "entries": entries})
    )


def finding(
    *, text: str = LINE, file: str = FILE, line: int = 3, note: str = "", rule: str = RULE
) -> RawFinding:
    return raw(
        rule_id=rule,
        severity=Severity.HIGH,
        file=file,
        line=line,
        surface="code",
        note=note,
        text=text,
    )


def own_print(**changes: Any) -> str:
    one = finding(**changes)
    return fingerprint(one.rule_id, one.file, one.line_digest, one.note)


def is_suppressed(one: RawFinding, names: frozenset[str]) -> bool:
    return score_findings([one], suppressed=names).findings[0].suppressed


# --- the tiers -----------------------------------------------------------------------------------


def test_the_tiers_are_the_four_of_the_policy_and_two_of_them_ignore_a_baseline() -> None:
    assert TIERS == ("always-on", "core", "domain", "external")
    assert frozenset({"always-on", "core"}) == BASELINE_IGNORED_TIERS


@pytest.mark.parametrize("tier", HONOURING)
def test_a_tier_that_honours_a_baseline_gets_exactly_the_fingerprints_of_the_entries(
    tier: Tier,
) -> None:
    prints = [f"{index:064x}" for index in (3, 1, 2)]
    got = suppressed_set(baseline_of(*prints), tier=tier, ruleset_version=RULESET_VERSION)
    assert isinstance(got, frozenset)
    assert got == frozenset(prints)


def test_tier_always_on_ignores_the_baseline() -> None:
    got = suppressed_set(
        baseline_of(own_print()), tier="always-on", ruleset_version=RULESET_VERSION
    )
    assert got == frozenset()


def test_tier_core_ignores_the_baseline_as_well_s12g_3() -> None:
    got = suppressed_set(baseline_of(own_print()), tier="core", ruleset_version=RULESET_VERSION)
    assert got == frozenset()


@pytest.mark.parametrize("tier", TIERS)
def test_no_baseline_suppresses_nothing_at_any_tier(tier: Tier) -> None:
    assert suppressed_set(None, tier=tier, ruleset_version=RULESET_VERSION) == frozenset()


@pytest.mark.parametrize("bad", ["", "External", "always_on", "all", "domain "])
@pytest.mark.parametrize("baseline", [None, "one"])
def test_an_unknown_tier_is_a_bug_of_the_caller_and_is_refused(
    bad: str, baseline: str | None
) -> None:
    held = baseline_of(own_print()) if baseline else None
    with pytest.raises(ValueError, match="tier"):
        suppressed_set(held, tier=cast("Tier", bad), ruleset_version=RULESET_VERSION)


# --- the ruleset binding -------------------------------------------------------------------------


@pytest.mark.parametrize("version", ["0.9.0", "2.0.0", "1.0", "1.0.0.0", "1.0.1", "1.0.0-rc1"])
@pytest.mark.parametrize("tier", TIERS)
def test_a_baseline_of_another_ruleset_is_stale_and_suppresses_nothing(
    version: str, tier: Tier
) -> None:
    held = baseline_of(own_print(), version=version)
    assert stale(held, "1.0.0") is True
    assert suppressed_set(held, tier=tier, ruleset_version="1.0.0") == frozenset()


@pytest.mark.parametrize("tier", TIERS)
def test_a_baseline_of_the_running_ruleset_is_not_stale(tier: Tier) -> None:
    held = baseline_of(own_print(), version="1.0.0")
    assert stale(held, "1.0.0") is False
    expected: frozenset[str] = frozenset() if tier in IGNORING else frozenset({own_print()})
    assert suppressed_set(held, tier=tier, ruleset_version="1.0.0") == expected


def test_the_binding_is_to_the_version_that_is_given_not_to_a_fixed_one() -> None:
    held = baseline_of(own_print(), version="2.0.0")
    assert stale(held, "2.0.0") is False
    assert suppressed_set(held, tier="external", ruleset_version="2.0.0") == {own_print()}
    assert stale(held, "1.0.0") is True
    assert suppressed_set(held, tier="external", ruleset_version="1.0.0") == frozenset()


def test_the_running_ruleset_of_the_scanner_can_be_written_in_a_baseline() -> None:
    held = baseline_of(own_print())
    assert held.ruleset_version == RULESET_VERSION
    assert stale(held, RULESET_VERSION) is False


# --- exact fingerprints --------------------------------------------------------------------------


def test_a_finding_whose_fingerprint_is_listed_is_suppressed_and_scores_nothing() -> None:
    names = suppressed_set(
        baseline_of(own_print()), tier="external", ruleset_version=RULESET_VERSION
    )
    scored = score_findings([finding()], suppressed=names)
    assert scored.findings[0].suppressed is True
    assert scored.findings[0].points == 0.0
    assert scored.score == 0


def test_an_entry_never_matches_by_rule_id_and_file_alone() -> None:
    names = suppressed_set(
        baseline_of(own_print()), tier="external", ruleset_version=RULESET_VERSION
    )
    # the same rule in the same file, on another line of text: the digest differs
    other_line = finding(text="os.system(other)")
    assert (other_line.rule_id, other_line.file) == (RULE, FILE)
    assert is_suppressed(other_line, names) is False
    assert is_suppressed(finding(), names) is True


def test_an_entry_naming_the_rule_and_file_with_another_fingerprint_matches_nothing() -> None:
    wrong = own_print(text="os.system(other)")
    names = suppressed_set(baseline_of(wrong), tier="external", ruleset_version=RULESET_VERSION)
    assert names == frozenset({wrong})
    assert is_suppressed(finding(), names) is False


@pytest.mark.parametrize(
    "changes",
    [{"file": "tools/other.py"}, {"note": "decoded"}, {"rule": OTHER_RULE}],
)
def test_a_finding_that_differs_in_file_note_or_rule_is_not_suppressed(
    changes: dict[str, Any],
) -> None:
    names = suppressed_set(
        baseline_of(own_print()), tier="external", ruleset_version=RULESET_VERSION
    )
    assert is_suppressed(finding(**changes), names) is False


def test_a_listed_finding_that_moved_to_another_line_is_still_suppressed() -> None:
    names = suppressed_set(
        baseline_of(own_print()), tier="external", ruleset_version=RULESET_VERSION
    )
    assert is_suppressed(finding(line=40), names) is True


def test_the_digest_is_the_one_the_rules_make_so_a_listed_line_matches_the_scanner() -> None:
    assert own_print() == fingerprint(RULE, FILE, line_digest(LINE))


def test_a_stale_baseline_leaves_every_finding_unsuppressed() -> None:
    names = suppressed_set(
        baseline_of(own_print(), version="0.9.0"), tier="external", ruleset_version="1.0.0"
    )
    assert is_suppressed(finding(), names) is False


def test_the_set_does_not_depend_on_the_order_of_the_entries() -> None:
    prints = [f"{index:064x}" for index in range(5)]
    forward = suppressed_set(baseline_of(*prints), tier="domain", ruleset_version=RULESET_VERSION)
    backward = suppressed_set(
        baseline_of(*reversed(prints)), tier="domain", ruleset_version=RULESET_VERSION
    )
    assert forward == backward == frozenset(prints)


def test_a_baseline_read_from_a_file_gives_the_same_set(tmp_path: Path) -> None:
    path = tmp_path / "scan-baseline.json"
    path.write_text(
        json.dumps(
            {
                "schema": BASELINE_SCHEMA,
                "ruleset_version": RULESET_VERSION,
                "entries": [
                    {
                        "fingerprint": own_print(),
                        "rule_id": RULE,
                        "file": FILE,
                        "reason": "reviewed by a person",
                        "approved_by": "alice",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    names = suppressed_set(load_baseline(path), tier="external", ruleset_version=RULESET_VERSION)
    assert names == frozenset({own_print()})
