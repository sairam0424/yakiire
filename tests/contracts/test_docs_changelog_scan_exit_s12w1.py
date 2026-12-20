"""The CHANGELOG qualifies what the scan sends and writes, and labels what no owner answer fixes.

Sentences of the unreleased section went stale or unlabelled when `scan skill` and `scan plugin`
took `--skillspector` and `--baseline`:

* the scan bullet said the scan "uses no network" and "writes nothing unless" with the qualifiers
  two bullets below, so the sentence read alone was untrue when `--skillspector` is passed (it may
  send hashes to OSV, and SkillSpector writes its report to a temporary folder); the qualifiers now
  stand inside the same sentence;
* the baseline bullet said that a baseline with no verified approval and a ledger that does not
  verify end the scan with the exit status of an incomplete scan. Only the stale baseline is an
  owner answer for that exit status (OD-W2-18); the others are a proposal and must carry the label;
* the check of the state folder (who owns it, which permissions it gives) is a proposal and is
  stated only in a labelled bullet.

The facts are read from the code that decides them (`ExitCode.PARTIAL`, the floors of the
extension, the tiers that honour a baseline, found by running the real `prepare`), so a doc that
drifts from the code fails here as well. Every check is a function of the text, so that a broken
copy of the document can be handed to it.
"""

import json
import re
from pathlib import Path
from typing import Final

from yakiire.core.exitcodes import ExitCode
from yakiire.security.baseline import BASELINE_IGNORED_TIERS, TIERS, Tier
from yakiire.security.extension import Prepared, ScanExtras
from yakiire.security.models import RULESET_VERSION
from yakiire.supplychain.cli_scan_ext import (
    FAILED_SCANNER_FLOOR,
    UNAPPROVED_FLOOR,
    make_extension,
)
from yakiire.supplychain.store import open_store

CHANGELOG: Final = Path(__file__).resolve().parents[2] / "CHANGELOG.md"
SCAN_BULLET: Final = "- `yakiire scan skill`, `yakiire scan plugin`"
SKILLSPECTOR_BULLET: Final = "- `--skillspector` adds the result"
BASELINE_BULLET: Final = "- A baseline (`--baseline`)"
PROPOSAL: Final = "- Proposal:"
UNHONOURED_PROPOSAL: Final = f"{PROPOSAL} a baseline that the scan does not honour"
FAILED_PROPOSAL: Final = f"{PROPOSAL} a SkillSpector run that was asked for and failed"
HOME_PROPOSAL: Final = f"{PROPOSAL} `--home` on its own"
INCOMPLETE: Final = "exit status of an incomplete scan"
NETWORK_CLAIM: Final = "uses no network (unless you pass `--skillspector`), calls no model"
WRITE_CLAIM: Final = "writes nothing unless"
UNAPPROVED_TOKENS: Final = ("`baseline_unapproved`", "`ledger_tampered`")
HOME_CHECK_PHRASES: Final = (
    "has to be yours",
    "yours and private",
    "belong to you",
    "no permission to other users",
)
TIER_LIST: Final = r"((?:`[a-z-]+`(?: and )?)+)"
BASELINE_COUNTS: Final = re.compile(
    "counts at " + TIER_LIST + " only: " + TIER_LIST + " ignore it and say"
)
PROPOSAL_TIERS: Final = re.compile(
    "this is so at "
    + TIER_LIST
    + ", while "
    + TIER_LIST
    + " ignore a baseline and the exit status stays as it was"
)
BASELINE_TEXT: Final = json.dumps(
    {
        "schema": "yakiire.security.baseline/1",
        "ruleset_version": RULESET_VERSION,
        "entries": [
            {
                "fingerprint": "ab" * 32,
                "rule_id": "SCAN-EXEC-001",
                "file": "scripts/install.sh",
                "reason": "reviewed by hand",
                "approved_by": "alice",
            }
        ],
    }
)


def changelog() -> str:
    return CHANGELOG.read_text(encoding="utf-8")


def bullets(text: str) -> list[str]:
    """The bullets of the document, each as one line of text."""
    return [line for line in text.splitlines() if line[:2] == "- "]


def bullet_starting(text: str, prefix: str) -> str:
    found = [bullet for bullet in bullets(text) if bullet.startswith(prefix)]
    assert len(found) == 1, f"{prefix!r} starts {len(found)} bullets, not one"
    return found[0]


def sentences(bullet: str) -> list[str]:
    return [part for part in re.split(r"(?<=\.) ", bullet) if part]


def tier_names(group: str) -> frozenset[str]:
    return frozenset(re.findall(r"`([a-z-]+)`", group))


def check_the_scan_bullet_qualifies_what_it_sends_and_writes(text: str) -> None:
    bullet = bullet_starting(text, SCAN_BULLET)
    assert NETWORK_CLAIM in bullet
    holders = [sentence for sentence in sentences(bullet) if WRITE_CLAIM in sentence]
    assert len(holders) == 1, f"{WRITE_CLAIM!r} is in {len(holders)} sentences, not one"
    for part in ("`--skillspector`", "temporary folder", "removed afterwards"):
        assert part in holders[0], part
    assert "private temporary folder" in bullet_starting(text, SKILLSPECTOR_BULLET)


def check_the_stale_baseline_alone_has_the_incomplete_status_in_the_baseline_bullet(
    text: str,
) -> None:
    bullet = bullet_starting(text, BASELINE_BULLET)
    assert not bullet.startswith(PROPOSAL)
    holders = [sentence for sentence in sentences(bullet) if INCOMPLETE in sentence]
    assert len(holders) == 1, "the stale baseline is an owner answer and is stated once"
    assert "`baseline_stale`" in holders[0]
    for token in UNAPPROVED_TOKENS:
        assert token not in holders[0], holders[0]


def check_no_unlabelled_bullet_gives_the_incomplete_status_to_an_unapproved_baseline(
    text: str,
) -> None:
    for bullet in bullets(text):
        if bullet.startswith(PROPOSAL):
            continue
        for sentence in sentences(bullet):
            if INCOMPLETE in sentence:
                for token in UNAPPROVED_TOKENS:
                    assert token not in sentence, bullet[:60]


def check_the_unapproved_baseline_is_a_labelled_proposal(text: str) -> None:
    proposal = bullet_starting(text, UNHONOURED_PROPOSAL)
    phrases = (INCOMPLETE, "no verified approval", "does not verify", "when nothing else fails")
    for phrase in phrases:
        assert phrase in proposal, phrase


def baseline_partition(text: str) -> tuple[frozenset[str], frozenset[str]]:
    """The tiers that the baseline bullet says count, and the tiers it says ignore a baseline."""
    found = BASELINE_COUNTS.search(bullet_starting(text, BASELINE_BULLET))
    assert found is not None, "the baseline bullet does not say where a baseline counts"
    return tier_names(found.group(1)), tier_names(found.group(2))


def proposal_partition(text: str) -> tuple[frozenset[str], frozenset[str]]:
    """The tiers that the proposal gives the incomplete status, and the ones that keep their own."""
    found = PROPOSAL_TIERS.search(bullet_starting(text, UNHONOURED_PROPOSAL))
    assert found is not None, "the proposal does not say at which tiers it is so"
    return tier_names(found.group(1)), tier_names(found.group(2))


def check_the_failed_skillspector_proposal_gives_the_incomplete_status(text: str) -> None:
    bullet = bullet_starting(text, FAILED_PROPOSAL)
    holders = [sentence for sentence in sentences(bullet) if INCOMPLETE in sentence]
    assert len(holders) == 1, "the exit status of a failed SkillSpector run is stated once"
    for phrase in ("the scan ends with", "when nothing else fails"):
        assert phrase in holders[0], phrase
    assert "`error`" in bullet


def check_the_check_of_the_state_folder_is_a_labelled_proposal(text: str) -> None:
    proposal = bullet_starting(text, HOME_PROPOSAL)
    for phrase in ("belong to you", "no permission to other users"):
        assert phrase in proposal, phrase
    for bullet in bullets(text):
        if bullet.startswith(PROPOSAL):
            continue
        for phrase in HOME_CHECK_PHRASES:
            assert phrase not in bullet, f"{phrase!r} in the unlabelled bullet {bullet[:50]!r}"


def prepared_for(tier: Tier, folder: Path) -> Prepared:
    """What the real extension prepares for a baseline that no ledger event approves."""
    home = folder / f"home-{tier}"
    home.mkdir()
    home.chmod(0o700)
    open_store(home).close()
    baseline = folder / f"baseline-{tier}.json"
    baseline.write_text(BASELINE_TEXT, encoding="utf-8")
    extras = ScanExtras(baseline=baseline, tier=tier, home=home)
    return make_extension({}).prepare(extras, ruleset_version=RULESET_VERSION)


def test_the_incomplete_exit_status_is_the_partial_one_and_both_floors_are_that_status() -> None:
    assert int(ExitCode.PARTIAL) == UNAPPROVED_FLOOR
    assert int(ExitCode.PARTIAL) == FAILED_SCANNER_FLOOR


def floors_by_tier(folder: Path) -> dict[Tier, int]:
    return {tier: prepared_for(tier, folder).exit_floor for tier in TIERS}


def test_the_code_floors_a_baseline_without_approval_where_it_does_not_ignore_it(
    tmp_path: Path,
) -> None:
    floors = floors_by_tier(tmp_path)
    for tier in TIERS:
        expected = 0 if tier in BASELINE_IGNORED_TIERS else UNAPPROVED_FLOOR
        assert floors[tier] == expected, tier
    assert {tier for tier, floor in floors.items() if floor} == {"domain", "external"}


def test_the_baseline_bullet_names_the_tiers_where_the_code_honours_a_baseline(
    tmp_path: Path,
) -> None:
    floors = floors_by_tier(tmp_path)
    counted, said_ignored = baseline_partition(changelog())
    assert counted == {tier for tier, floor in floors.items() if floor}
    assert said_ignored == {tier for tier, floor in floors.items() if not floor}


def test_the_proposal_names_the_tiers_where_the_code_floors_an_unapproved_baseline(
    tmp_path: Path,
) -> None:
    floors = floors_by_tier(tmp_path)
    said_floored, said_ignored = proposal_partition(changelog())
    assert said_floored == {tier for tier, floor in floors.items() if floor == UNAPPROVED_FLOOR}
    assert said_ignored == {tier for tier, floor in floors.items() if floor == 0}


def test_the_scan_bullet_qualifies_what_it_sends_and_writes() -> None:
    check_the_scan_bullet_qualifies_what_it_sends_and_writes(changelog())


def test_the_baseline_bullet_gives_the_incomplete_status_to_the_stale_baseline_only() -> None:
    check_the_stale_baseline_alone_has_the_incomplete_status_in_the_baseline_bullet(changelog())


def test_no_unlabelled_bullet_gives_the_incomplete_status_to_an_unapproved_baseline() -> None:
    check_no_unlabelled_bullet_gives_the_incomplete_status_to_an_unapproved_baseline(changelog())


def test_the_status_of_an_unapproved_baseline_is_a_labelled_proposal() -> None:
    check_the_unapproved_baseline_is_a_labelled_proposal(changelog())


def test_the_status_of_a_failed_skillspector_run_is_the_incomplete_one() -> None:
    check_the_failed_skillspector_proposal_gives_the_incomplete_status(changelog())


def test_the_check_of_the_state_folder_is_stated_only_in_a_labelled_proposal() -> None:
    check_the_check_of_the_state_folder_is_a_labelled_proposal(changelog())
