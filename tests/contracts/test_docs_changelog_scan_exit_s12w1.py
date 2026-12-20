"""The CHANGELOG qualifies what the scan sends and labels an exit status no owner answer fixes.

Two sentences of the unreleased section went stale or unlabelled when `scan skill` and `scan plugin`
took `--skillspector` and `--baseline`:

* the scan bullet said the scan "uses no network" and the qualifier (SkillSpector may send hashes
  to OSV) stood two bullets below, so the claim read alone was untrue when `--skillspector` is
  passed; the qualifier now stands inside the same sentence;
* the baseline bullet said that a baseline with no verified approval and a ledger that does not
  verify end the scan with the exit status of an incomplete scan. Only the stale baseline is an
  owner answer for that exit status (OD-W2-18); the others are a proposal and must carry the label.

The facts are read from the code that decides them (`ExitCode.PARTIAL`, the floor of the extension
and the ignored tiers of the baseline), so a doc that drifts from the code fails here as well.
"""

import re
from pathlib import Path
from typing import Final

from yakiire.core.exitcodes import ExitCode
from yakiire.security.baseline import BASELINE_IGNORED_TIERS, TIERS
from yakiire.supplychain.cli_scan_ext import UNAPPROVED_FLOOR

CHANGELOG: Final = Path(__file__).resolve().parents[2] / "CHANGELOG.md"
SCAN_BULLET: Final = "- `yakiire scan skill`, `yakiire scan plugin`"
BASELINE_BULLET: Final = "- A baseline (`--baseline`)"
PROPOSAL: Final = "- Proposal:"
UNHONOURED: Final = "a baseline that the scan does not honour"
INCOMPLETE: Final = "exit status of an incomplete scan"
NETWORK_CLAIM: Final = "uses no network (unless you pass `--skillspector`), calls no model"
UNAPPROVED_TOKENS: Final = ("`baseline_unapproved`", "`ledger_tampered`")


def bullets() -> list[str]:
    """The bullets of the document, each as one line of text."""
    return [line for line in CHANGELOG.read_text(encoding="utf-8").splitlines() if line[:2] == "- "]


def bullet_starting(prefix: str) -> str:
    found = [bullet for bullet in bullets() if bullet.startswith(prefix)]
    assert len(found) == 1, f"{prefix!r} starts {len(found)} bullets, not one"
    return found[0]


def sentences(bullet: str) -> list[str]:
    return [part for part in re.split(r"(?<=\.) ", bullet) if part]


def test_the_incomplete_exit_status_is_the_partial_one_and_the_floor_is_that_status() -> None:
    assert int(ExitCode.PARTIAL) == UNAPPROVED_FLOOR


def test_the_scan_bullet_qualifies_the_network_claim_in_the_sentence_itself() -> None:
    assert NETWORK_CLAIM in bullet_starting(SCAN_BULLET)


def test_the_baseline_bullet_gives_the_incomplete_exit_status_to_the_stale_baseline_only() -> None:
    bullet = bullet_starting(BASELINE_BULLET)
    assert not bullet.startswith(PROPOSAL)
    holders = [sentence for sentence in sentences(bullet) if INCOMPLETE in sentence]
    assert len(holders) == 1, "the stale baseline is an owner answer and is stated once"
    assert "`baseline_stale`" in holders[0]
    for token in UNAPPROVED_TOKENS:
        assert token not in holders[0], holders[0]


def test_no_unlabelled_bullet_gives_the_incomplete_exit_status_to_an_unapproved_baseline() -> None:
    for bullet in bullets():
        if bullet.startswith(PROPOSAL):
            continue
        for sentence in sentences(bullet):
            if INCOMPLETE in sentence:
                for token in UNAPPROVED_TOKENS:
                    assert token not in sentence, bullet[:60]


def test_the_exit_status_of_an_unapproved_baseline_is_a_labelled_proposal() -> None:
    proposal = bullet_starting(f"{PROPOSAL} {UNHONOURED}")
    phrases = (INCOMPLETE, "no verified approval", "does not verify", "when nothing else fails")
    for phrase in phrases:
        assert phrase in proposal, phrase


def test_the_proposal_names_the_tiers_that_the_code_honours_and_the_ones_it_ignores() -> None:
    proposal = bullet_starting(f"{PROPOSAL} {UNHONOURED}")
    honoured = sorted(set(TIERS) - set(BASELINE_IGNORED_TIERS))
    assert honoured == ["domain", "external"]
    head, tail = proposal.split(" while ", maxsplit=1)
    for tier in honoured:
        assert f"`{tier}`" in head, tier
        assert f"`{tier}`" not in tail, tier
    for tier in sorted(BASELINE_IGNORED_TIERS):
        assert f"`{tier}`" in tail, tier
        assert f"`{tier}`" not in head, tier
