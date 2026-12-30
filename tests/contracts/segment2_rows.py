"""The segment-2 registry of owner-approved edits (judge step J7, 20 December 2026).

Segment 2 of wave 2 lands in about twenty small pull requests, and some of them must edit an
EXISTING file that the judge blames unless the owner's list names it (an existing test or an
existing source file). The lists of `owner_approved_edits.py` cannot take those rows: `TEST_EDITS`
and `SRC_EDITS` are DERIVED from the plan against the B1 merge, `LATE_TEST_EDITS` wants files of
wave A, and `HARDENING_*` are pinned to the hardening batch. This module is the answer of the J4
and J5 steps made general: rows come in TRANCHES, one per wave that needs any, each with the commit
at which its paths exist, and each pinned by its own row count and digest in
`test_judge_segment2_rows.py`.

How a tranche is added. A wave whose red run names an existing file with no row asks the owner;
the main loop (never a builder lane) then adds a tranche here and its pin there, as a separate
judge commit in that wave's pull request, and the pull request body shows the rows. The pins are
append-only: a tranche that is on `main` is never changed by a later pull request (the pin file
checks that against the diff base), and the base commit of a tranche must be a commit that is on
`main`. Nothing inside the test run can stop a pull request that edits the registry AND its pin
file (both are rows of tranche T1): the barrier is the owner's review of the pull request, which
lists every new row in its body (the same trust model as the OD9 rows of
`owner_approved_edits.py`). The owner's merge of the pull request is the approval. A row is the
owner's answer to one file, never a pattern: no wildcard, no folder, no `conftest.py`, no
workflow, no fixture, no support module and no helper of the judge (`NEVER_ALLOWED_*`).

The reason of a row begins `OD<n>: owner-approved <date>, tranche T<k>, ` and says what the answer
was for. The OD numbers are PROPOSALS until the owner issues them. `SEGMENT2_SRC_EDITS` and
`SEGMENT2_TEST_EDITS` are the read-only unions of all tranches: IC-20 (`ALLOWED`) and A2
(`allowed_modifications`, `unexpected_since`) read them beside the older lists.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final


@dataclass(frozen=True, slots=True)
class Tranche:
    """One answer of the owner: the commit its paths exist at and its rows, read-only."""

    name: str
    base: str
    src: Mapping[str, str]
    tests: Mapping[str, str]


def union(rows: tuple[Mapping[str, str], ...]) -> Mapping[str, str]:
    """The read-only union of `rows`; a path in two of them is an error, never a silent override."""
    merged: dict[str, str] = {}
    for mapping in rows:
        for path, reason in mapping.items():
            if path in merged:
                raise ValueError(f"segment 2: {path} is on two tranches")
            merged[path] = reason
    return MappingProxyType(merged)


# Tranche T1 (20 December 2026): the S03 acceptance manifests record a PENDING leg until the wave
# that builds it lands (waves W6, W8, W9 and W10 of the segment-2 plan), the one pin that reads the
# hardening rows beside the new ones, and the registry and its pin file themselves, so that a later
# tranche can be added in the pull request of its wave. The base is main as the owner merged the
# hardening batch (PR #32).
T1: Final = Tranche(
    name="T1",
    base="15424c39ad8eee399d4a5d7eae404aa2e18dafca",
    src=MappingProxyType({}),
    tests=MappingProxyType(
        {
            "tests/contracts/segment2_rows.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the registry itself: a later "
                "tranche is added here in the pull request of its wave"
            ),
            "tests/contracts/test_judge_hardening_rows.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the J5 pin reads the "
                "segment-2 rows beside the other lists"
            ),
            "tests/contracts/test_judge_segment2_rows.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the pins of the registry: the "
                "pin of a later tranche is added here"
            ),
            "tests/install/acceptance/adapters.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the S03 acceptance manifest "
                "of the adapters lane (a PENDING leg is recorded when its wave lands)"
            ),
            "tests/install/acceptance/sync.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the S03 acceptance manifest "
                "of the sync lane (a PENDING leg is recorded when its wave lands)"
            ),
            "tests/install/acceptance/write.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the S03 acceptance manifest "
                "of the write lane (a PENDING leg is recorded when its wave lands)"
            ),
            "tests/install/test_acceptance_inventory.py": (
                "OD11: owner-approved 20 December 2026, tranche T1, the inventory of the S03 "
                "acceptance legs (it counts the manifests above)"
            ),
        }
    ),
)

# Tranche T2 (20 December 2026): wave 1 of segment 2 wires `scan skill` and `scan plugin` to the
# supply-chain library (--output, --record, --home, --baseline, --tier, --skillspector). Three doc
# tests have no row of their own and pin sentences that the wave makes false: the README sentence
# that the scan writes nothing and has none of those options, the README bullet that says the
# SkillSpector field is always null, and the CHANGELOG sentence that lists a baseline, stored scan
# results and the SkillSpector adapter as not built. The owner answered "Add the three rows
# (Recommended)" on 20 December 2026. The base is main as the owner merged PR #33.
T2: Final = Tranche(
    name="T2",
    base="9dd252a2c47d998541b2f5afde509ad0ec32fcb0",
    src=MappingProxyType({}),
    tests=MappingProxyType(
        {
            "tests/contracts/test_docs_b1_final.py": (
                "OD12: owner-approved 20 December 2026, tranche T2, wave 1: the CHANGELOG "
                "sentence that lists a baseline, stored scan results and the SkillSpector "
                "adapter as not built"
            ),
            "tests/contracts/test_docs_report_field.py": (
                "OD12: owner-approved 20 December 2026, tranche T2, wave 1: the README bullet "
                "that says the external.skillspector field is always null"
            ),
            "tests/contracts/test_docs_scoped.py": (
                "OD12: owner-approved 20 December 2026, tranche T2, wave 1: the README and "
                "CHANGELOG sentences that say the scan writes nothing and has no --output, "
                "--record, --baseline or --tier"
            ),
        }
    ),
)

# Tranche T3 (21 December 2026): wave 7 of segment 2 (the S03 install hardening: the tier cap of a
# marketplace, the typed stage errors, the registry and installed-state findings). Six existing
# install source files change behaviour that the findings name, and one existing test pins the
# list of warning codes that the wave extends. The held answers D-4 (option 1) and
# NEW-SCANNER-ABSENT (yes) were taken from the recommended options of the plan by the main loop on
# 21 December 2026, on the owner's instruction to decide; nothing here is the owner's own answer
# until the owner merges the pull request, and that merge is the approval of these rows. The base
# is main as the owner merged PR #37.
T3: Final = Tranche(
    name="T3",
    base="41c38dee881699b7715070d57a9947b58d3a37ad",
    src=MappingProxyType(
        {
            "src/yakiire/install/exitmap.py": (
                "OD13: owner-approved 21 December 2026, tranche T3, wave 7: two proposed warning "
                "codes, W_REGISTRY_VERSION and W_GIT_UNSAFE_REPO (R-11, R-12)"
            ),
            "src/yakiire/install/frozen.py": (
                "OD13: owner-approved 21 December 2026, tranche T3, wave 7: the frozen check "
                "continues past an absent skills.lock entry instead of returning (R-12)"
            ),
            "src/yakiire/install/layer_schema.py": (
                "OD13: owner-approved 21 December 2026, tranche T3, wave 7: the key "
                "marketplace.max_tier, accepted in a local layer only (D-4)"
            ),
            "src/yakiire/install/layers.py": (
                "OD13: owner-approved 21 December 2026, tranche T3, wave 7: merge_layers_capped, "
                "which caps the declared tier of a catalog by the local max_tier (D-4)"
            ),
            "src/yakiire/install/skillstore/stage.py": (
                "OD13: owner-approved 21 December 2026, tranche T3, wave 7: typed "
                "E_SKILL_INVALID reasons for a long name, a full disk and a name collision, and "
                "a layout walk on directory descriptors (R-10)"
            ),
            "src/yakiire/install/state_file.py": (
                "OD13: owner-approved 21 December 2026, tranche T3, wave 7: installed claims are "
                "grouped by scope and name, with an additive scoped map (R-12)"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/install/test_errors_exit_map.py": (
                "OD13: owner-approved 21 December 2026, tranche T3, wave 7: the pinned list of "
                "warning codes gains W_REGISTRY_VERSION and W_GIT_UNSAFE_REPO (R-11, R-12)"
            ),
        }
    ),
)

# Tranche T4 (21 December 2026): wave 5 of segment 2 (the S12 hardening: the revocation feed and
# the gate inputs, the ledger and store findings, and the argument and environment rules of
# core.proc). Eight existing source files and seven existing tests change because a finding
# changes the behaviour that they pin (for example, a mirror one line behind the head approval was
# accepted and now fails closed). The held answers D-5 (option 1), D-6 (option 2), D-8 (stage 2)
# and S12G-4 (option 1) were taken from the recommended options of the plan by the main loop on 21
# December 2026, on the owner's instruction to decide; nothing here is the owner's own answer until
# the owner merges the pull request, and that merge is the approval of these rows. T3 belongs to
# wave 7; the base is main as merged with PR #38 (the file of the last row arrived with PR #41).
T4: Final = Tranche(
    name="T4",
    base="2b62f360301409526bae9960920ac68182ce3e15",
    src=MappingProxyType(
        {
            "src/yakiire/core/proc.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: pick_env refuses "
                "denied variable names, cosign joins the programs with an environment rule, a "
                "timeout cap, a PATH refusal that names the entry, and the claude and "
                "skillspector arguments are vetted by the tables of two sibling modules "
                "(PROC-5, PROC-10, R-9, D-8)"
            ),
            "src/yakiire/supplychain/dbguard.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: write_transaction "
                "refuses a nested transaction without rolling the caller back (R-8)"
            ),
            "src/yakiire/supplychain/gate.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: a feed that was "
                "never fetched is stale at the reviewed tiers, member skill hashes are checked "
                "against revocations, and a scan that ran under another tier is refused "
                "(D-6, D-5, S12-gate-inputs)"
            ),
            "src/yakiire/supplychain/ledger.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: a head approval "
                "without its mirror line fails closed (S12G-4 option 1)"
            ),
            "src/yakiire/supplychain/lock_revoke_cmd.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: lock revoke --import "
                "passes authentic=True to import_feed, because the operator names the file and "
                "no signature is checked in this version (D-6)"
            ),
            "src/yakiire/supplychain/revocation.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: the largest serial "
                "is refused, import_feed needs an authentic feed and keys its state per feed, "
                "and the feed age is that of the oldest configured feed (D-6, S12G-5)"
            ),
            "src/yakiire/supplychain/store.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: scan_status_for "
                "orders by insertion id, not by wall clock (R-8)"
            ),
            "src/yakiire/supplychain/views.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: the text of the "
                "revocation view says the feed age is that of the oldest configured feed, a "
                "docstring only (D-6)"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/core/test_proc.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: the expected "
                "program set gains cosign, and the import pin lets proc.py import exactly its "
                "two stdlib-only sibling modules, each of which imports only the standard "
                "library (PROC-10, D-8)"
            ),
            "tests/install/skillstore/test_runner.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: a hostile token "
                "moves from the arguments of claude plugin list, which the claude rules now "
                "refuse, into the absolute path of plugin marketplace add (D-8)"
            ),
            "tests/supplychain/gate_support.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: the fake revocation "
                "view can report a feed that was never fetched, and a row that names no age "
                "gets a fresh feed (D-6)"
            ),
            "tests/supplychain/store_support.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: the helper that "
                "imports a feed passes the new authenticity argument (D-6)"
            ),
            "tests/supplychain/test_gate_inputs.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: a view that never "
                "saw a feed is now stale, not the same as no view (D-6)"
            ),
            "tests/supplychain/test_ledger_refusals.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: a mirror one line "
                "behind the head approval is now refused, not accepted (S12G-4)"
            ),
            "tests/supplychain/test_revocation_feed.py": (
                "OD14: owner-approved 21 December 2026, tranche T4, wave 5: the largest serial "
                "is no longer accepted, and the feed age is that of the oldest feed (D-6, "
                "S12G-5)"
            ),
        }
    ),
)

# Tranche T5 (21 December 2026): wave 8 of segment 2 (the S03 apply lane). The guard test
# test_h2s03_tier_cap_callers.py names the only places that may read tier data uncapped
# (REVIEWED_SITES) and says that the gated apply path has to be added there on purpose, with review.
# The new apply-lane modules build one gate candidate per skill from the capped catalog, which is
# exactly that use. The owner answered the question in the session on 21 December 2026 ("Yes, add
# the entries"); the entries are added to REVIEWED_SITES only, for new modules of this wave, and no
# existing entry is changed or removed. The base is main as merged with PR #43.
T5: Final = Tranche(
    name="T5",
    base="2409944523e2facc24eebed61c8f99fa761267e8",
    src=MappingProxyType({}),
    tests=MappingProxyType(
        {
            "tests/install/test_h2s03_tier_cap_callers.py": (
                "OD15: owner-approved 21 December 2026, tranche T5, wave 8: REVIEWED_SITES gains "
                "the entries of the new apply-lane modules that build a gate candidate from the "
                "capped catalog (install/gate_plan.py and the later modules of the wave that do "
                "the same); no existing entry is changed or removed (D-1, D-3)"
            ),
        }
    ),
)

# Tranche T6 (22 December 2026): wave 12 of segment 2 (the docs step of the S12 stream). Registering
# `scan baseline add` makes one SECURITY.md sentence false: "No command records an approval yet, so
# for now a baseline suppresses nothing". An existing test pins that exact sentence and has no row
# of its own, so the sentence could not be reworded. The owner answered "Yes, add the T6 row
# (Recommended)" in the session on 22 December 2026. One row, one test file; the only change in
# that file is the one needle that holds the sentence. The base is main as merged with PR #48.
T6: Final = Tranche(
    name="T6",
    base="8c721ee15c671573b29cc68c0b34def533e2e555",
    src=MappingProxyType({}),
    tests=MappingProxyType(
        {
            "tests/contracts/test_docs_security_scan_s12w1.py": (
                "OD18: owner-approved 22 December 2026, tranche T6, wave 12: the needle that pins "
                "the SECURITY.md sentence saying that no command records an approval yet becomes "
                "the reworded sentence, because scan baseline add is registered"
            ),
        }
    ),
)

# Tranche T7 (22 December 2026): three small follow-ups that earlier pull requests left open
# because each one edits an EXISTING file that the judge blames unless the owner's list names it.
# (1) The market evidence check V9 accepts a move from the domain tier straight to always-on when
# it carries a passing graduation; the follow-up makes it refuse that move, so a plugin enters
# always-on from core only. (2) The URL userinfo pattern of the install runner has an unbounded
# scheme part, which is quadratic on a long run of letters; the follow-up bounds it. (3) Two
# telemetry tests build their story on the wall clock and fail between 00:00 and 01:40 UTC, when
# the story crosses the UTC day change; the follow-up anchors their clock away from it. The owner
# answered "Yes, all three (Recommended)" in the session on 22 December 2026. The base is main as
# merged with PR #48.
T7: Final = Tranche(
    name="T7",
    base="8c721ee15c671573b29cc68c0b34def533e2e555",
    src=MappingProxyType(
        {
            "src/yakiire/install/runner.py": (
                "OD16: owner-approved 22 December 2026, tranche T7, follow-up of wave 10: the "
                "userinfo pattern bounds its scheme part, so a long run of letters is not "
                "quadratic"
            ),
            "src/yakiire/market/evidence.py": (
                "OD16: owner-approved 22 December 2026, tranche T7, follow-up of wave 4: check "
                "V9 refuses a move to always-on that does not start in core"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/telemetry/pipeline/test_cli_pipeline_ingest.py": (
                "OD16: owner-approved 22 December 2026, tranche T7, follow-up of wave 3: the "
                "clock of the story is anchored away from the UTC day change, so the test no "
                "longer fails between 00:00 and 01:40 UTC"
            ),
            "tests/telemetry/pipeline/test_legacy_spool_replay.py": (
                "OD16: owner-approved 22 December 2026, tranche T7, follow-up of wave 3: the "
                "clock of the story is anchored away from the UTC day change, so the test no "
                "longer fails between 00:00 and 01:40 UTC"
            ),
        }
    ),
)

# Tranche T8 (23 December 2026): the four MEDIUM findings of the stream-close security read of the
# S12 supply-chain code (the report is REVIEW-S12.md of the planning folder). Three of the fixes
# edit an EXISTING source file that the judge blames unless the owner's list names it: the lookup
# of the claude program (finding C1), the lookup and the start of the telemetry hook program (C2),
# and the check of the source address of lock add (D-4). The fourth (D-2, lock revoke --import)
# edits two files that tranche T4 already names. No existing test, golden or help text is edited.
# The owner saw this exact list and answered "Yes, add the 3 rows (Recommended)" in the session on
# 23 December 2026. The base is main as merged with PR #47.
T8: Final = Tranche(
    name="T8",
    base="d4f36ceaf88499f66c5966195f1df5af283bf7f0",
    src=MappingProxyType(
        {
            "src/yakiire/core/lint/claude_validate.py": (
                "OD17: owner-approved 23 December 2026, tranche T8, finding C1 of the S12 read: "
                "the claude program is looked up only on the absolute entries of PATH, so an "
                "empty or relative entry never starts a program from the working folder"
            ),
            "src/yakiire/supplychain/lock_add_cmd.py": (
                "OD17: owner-approved 23 December 2026, tranche T8, finding D-4 of the S12 read: "
                "--source-url is refused when it carries credentials, a query or a fragment, or "
                "a scheme other than https, ssh or git, so a token is never written into "
                "skills.lock"
            ),
            "src/yakiire/telemetry/cli.py": (
                "OD17: owner-approved 23 December 2026, tranche T8, finding C2 of the S12 read: "
                "the yakiire-hook program is looked up only on the absolute entries of PATH and "
                "hooks verify starts it with a short environment"
            ),
        }
    ),
    tests=MappingProxyType({}),
)

# Tranche T9 (25 December 2026): the HIGH and MEDIUM findings of the stream-close security read of
# the marketplace code (the report is REVIEW-S02.md of the planning folder). A plugin could carry
# hooks or scripts past the check that forbids code, a submodule was published unread, a retired
# name could be reused and the CODEOWNERS check asked about the wrong commit. The fixes edit seven
# existing source files and four existing test files. The owner saw this exact list, including the
# test double in tests/market/support/, and answered "Yes, all 11 rows (Recommended)" in the
# session on 25 December 2026. The base is main as merged with PR #51.
T9: Final = Tranche(
    name="T9",
    base="2545e27666efbb6bfd2de0af50d1b007aaeda1e1",
    src=MappingProxyType(
        {
            "src/yakiire/market/checks/codeowners_api.py": (
                "OD19: owner-approved 25 December 2026, tranche T9, finding D1: MK-017 passes "
                "the pull request head commit"
            ),
            "src/yakiire/market/checks/layout.py": (
                "OD19: owner-approved 25 December 2026, tranche T9, finding A1: MK-002 reports "
                "every submodule entry under plugins/ at the judged head"
            ),
            "src/yakiire/market/checks/retire.py": (
                "OD19: owner-approved 25 December 2026, tranche T9, finding B2: MK-023 refuses a "
                "removed or changed retired entry and warns when the base list does not parse"
            ),
            "src/yakiire/market/discover.py": (
                "OD19: owner-approved 25 December 2026, tranche T9, findings C1 to C4: hooks are "
                "read from the loaded frontmatter and in commands, unreadable frontmatter is "
                "named, and custom paths and case variants of component folders are reported"
            ),
            "src/yakiire/market/gh_port.py": (
                "OD19: owner-approved 25 December 2026, tranche T9, finding D1: the CODEOWNERS "
                "errors call takes a required ref"
            ),
            "src/yakiire/market/github.py": (
                "OD19: owner-approved 25 December 2026, tranche T9, finding D1: the CODEOWNERS "
                "errors call carries the checked head commit"
            ),
            "src/yakiire/market/release.py": (
                "OD19: owner-approved 25 December 2026, tranche T9, finding A1: release planning "
                "refuses a source commit with a submodule under plugins/"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/market/support/fakegh.py": (
                "OD19: owner-approved 25 December 2026, tranche T9, finding D1: the fake GitHub "
                "port takes and records the ref (a test double the owner named)"
            ),
            "tests/market/test_ci_model_contract.py": (
                "OD19: owner-approved 25 December 2026, tranche T9, finding D1: the structural "
                "fake of the GitHub port takes the ref"
            ),
            "tests/market/test_github_port.py": (
                "OD19: owner-approved 25 December 2026, tranche T9, finding D1: the pinned "
                "CODEOWNERS argv and the calls carry the ref"
            ),
            "tests/market/test_mk_015_023.py": (
                "OD19: owner-approved 25 December 2026, tranche T9, finding B2: an unreadable "
                "base retired list now also gives the MK-023 warning"
            ),
        }
    ),
)

# Tranche T10 (26 December 2026): wave 13 of segment 2 registers the marketplace commands. An
# existing test refuses any import of yakiire.market from a file outside the package, so no
# command module could exist. The owner answered "Yes, add that row (Recommended)" in the session
# on 26 December 2026: one test file, and the only change is that src/yakiire/marketcli/ is
# admitted; every other file stays refused. The base is main as merged with PR #52.
T10: Final = Tranche(
    name="T10",
    base="130740dbc616ad92cf035c3c6e53bdaf66a607d3",
    src=MappingProxyType({}),
    tests=MappingProxyType(
        {
            "tests/market/test_market_is_not_wired.py": (
                "OD20: owner-approved 26 December 2026, tranche T10, wave 13: the check that "
                "no file outside the marketplace package imports it admits "
                "src/yakiire/marketcli/ only, so the market commands can be registered"
            ),
        }
    ),
)

# Tranche T11 (26 December 2026): wave 11 of segment 2 builds the loopback receiver. The docs test
# refuses every networking import in the package, so the listener could not exist. The owner
# answered "Yes, add it" in the session on 26 December 2026, after being told that this weakens the
# check for one file: telemetry/receiver.py alone may import http.server, socket and socketserver,
# and two SECURITY sentences say that one local listener exists and nothing connects out. The base
# is main as merged with PR #53.
# Second answer the same day, "Yes, add the row": telemetry/store.py, after the serve command was
# shown to lose records it had answered with 200.
T11: Final = Tranche(
    name="T11",
    base="6267382e39e5483122ce9d9e18f746012de8878c",
    src=MappingProxyType(
        {
            "src/yakiire/telemetry/store.py": (
                "OD23: owner-approved 26 December 2026, tranche T11, wave 11: "
                "store.py opens no descriptor on a database file that is already 0600, because "
                "closing one drops SQLite's locks and serve lost acknowledged records"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/contracts/test_docs_offline.py": (
                "OD21: owner-approved 26 December 2026, tranche T11, wave 11: "
                "telemetry/receiver.py alone may import http.server, socket and socketserver, "
                "and the two SECURITY sentences say so"
            ),
        }
    ),
)

# Tranche T12 (26 December 2026): fixes for the HIGH findings of the S03 security read
# (REVIEW-S03.md): a marketplace release could choose any local secret and where to send it, hooks
# and dependencies reached Claude unscanned, and Claude ran a folder the gate had not hashed. The
# owner answered "Yes, all 24 (Recommended)" in the session on 26 December 2026; the rows of the
# MEDIUM findings follow with their own change. The base is main as merged with PR #53.
T12: Final = Tranche(
    name="T12",
    base="6267382e39e5483122ce9d9e18f746012de8878c",
    src=MappingProxyType(
        {
            "src/yakiire/install/catalog.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: active "
                "marketplace entry keys are refused and plugin.json dependencies are read"
            ),
            "src/yakiire/install/adapters/base.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: the "
                "gateway URL is checked against an ASCII allowlist"
            ),
            "src/yakiire/install/mcp/token.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: a "
                "company file may name only gateway variables, its token folder and https"
            ),
            "src/yakiire/install/mcp/cli_mcp.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: the "
                "gateway policy is applied wherever the settings are loaded"
            ),
            "src/yakiire/install/skillstore/locks.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: the lock "
                "file name becomes a parameter"
            ),
            "src/yakiire/install/seam.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: a result "
                "carries the folder Claude reads and whether it could be listed"
            ),
            "src/yakiire/install/native_gate.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: the "
                "folder Claude reads is the one verified"
            ),
            "src/yakiire/install/apply.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: gated "
                "plugin trees are published before the CLI runs and cleaned up on failure"
            ),
            "src/yakiire/install/store.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: a native "
                "record no longer rewrites the hash of other rows on one path"
            ),
            "src/yakiire/install/doctor_checks.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: native "
                "rows are hashed again where Claude reads them"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/install/support/adapters_cli.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: the test "
                "token variable takes the gateway prefix"
            ),
            "tests/install/mcp/test_acceptance_mcp.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: the "
                "token file moves under the yakiire home"
            ),
            "tests/install/skillstore/test_claude_real.py": (
                "OD22: owner-approved 26 December 2026, tranche T12, S03 review: the "
                "human-run probe also asserts the folder read"
            ),
        }
    ),
)

# Tranche T13 (27 December 2026): the follow-up to the S03 security read, for the findings of
# MEDIUM rank. The owner's answer of 26 December 2026 ("Yes, all 24") covers these files. The
# base is main as merged with PR #54.
T13: Final = Tranche(
    name="T13",
    base="2946c9c692fddd81d215f4a742de7d8553b38482",
    src=MappingProxyType(
        {
            "src/yakiire/install/sync/engine.py": (
                "OD22: owner-approved 26 December 2026, tranche T13, S03 review: "
                "files a dead fetch left behind are cleared before the next fetch"
            ),
            "src/yakiire/install/dir_applier.py": (
                "OD22: owner-approved 26 December 2026, tranche T13, S03 review: "
                "a skill folder with local changes is kept, and links are checked "
                "before a folder is placed"
            ),
            "src/yakiire/install/dir_links.py": (
                "OD22: owner-approved 26 December 2026, tranche T13, S03 review: "
                "the folder removal is given the place to keep a changed copy"
            ),
            "src/yakiire/install/skillstore/links.py": (
                "OD22: owner-approved 26 December 2026, tranche T13, S03 review: "
                "a link is checked before the shared folder is placed"
            ),
            "src/yakiire/install/sync/updates_apply.py": (
                "OD22: owner-approved 26 December 2026, tranche T13, S03 review: "
                "an update applies only to an item that is still installed"
            ),
            "src/yakiire/install/reconcile.py": (
                "OD22: owner-approved 26 December 2026, tranche T13, S03 review: "
                "a repository cannot get the items of a user removed by a prune"
            ),
        }
    ),
    tests=MappingProxyType({}),
)

# Tranche T14 (27 December 2026): wave 14 of S05, which registers the telemetry pipeline, serve and
# dash commands. The owner's answer of 26 December 2026 ("Yes, all three") covers these files. The
# base is main as merged with PR #55.
T14: Final = Tranche(
    name="T14",
    base="f88d449e31585a2a22e60afc1c413da22cf13a30",
    src=MappingProxyType(
        {
            "src/yakiire/telemetry/hook.py": (
                "OD22: owner-approved 26 December 2026, tranche T14, wave 14: "
                "the hook also tags exactly EVAL_YAKIIRE=1 as eval traffic"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/telemetry/test_hook.py": (
                "OD22: owner-approved 26 December 2026, tranche T14, wave 14: "
                "EVAL_YAKIIRE=1 is now expected to be eval traffic, and 0 and true are not"
            ),
            "tests/telemetry/pipeline/test_cli_pipeline_app.py": (
                "OD22: owner-approved 26 December 2026, tranche T14, wave 14: "
                "the root app now has a dash group, and still no serve or flush command"
            ),
        }
    ),
)

# Tranche T15 (27 December 2026): fixes that follow the S05 security read, in the telemetry
# receiver, the rollup and the creation of the state folder, ahead of the registration of the
# commands. The owner's answer of 27 December 2026 ("All 8 rows"). The base is main as merged
# with PR #56.
T15: Final = Tranche(
    name="T15",
    base="ae63273fe721ce7f71063ce933fd147d572934ef",
    src=MappingProxyType(
        {
            "src/yakiire/telemetry/receiver.py": (
                "OD22: owner-approved 27 December 2026, tranche T15, S05 review: "
                "a full set of waiting connections gives a new sender a slot"
            ),
            "src/yakiire/telemetry/cli_serve.py": (
                "OD22: owner-approved 27 December 2026, tranche T15, S05 review: "
                "telemetry serve turns that slot reclaim on"
            ),
            "src/yakiire/telemetry/cli_dash_serve.py": (
                "OD22: owner-approved 27 December 2026, tranche T15, S05 review: "
                "dash serve turns that slot reclaim on"
            ),
            "src/yakiire/telemetry/inv_ownership.py": (
                "OD22: owner-approved 27 December 2026, tranche T15, S05 review: "
                "token and cost sums stop at the largest value the store holds"
            ),
            "src/yakiire/telemetry/measures.py": (
                "OD22: owner-approved 27 December 2026, tranche T15, S05 review: "
                "the database sums of cost and latency do not overflow"
            ),
            "src/yakiire/telemetry/pseudonym.py": (
                "OD22: owner-approved 27 December 2026, tranche T15, S05 review: "
                "a state root made for the key is private"
            ),
            "src/yakiire/telemetry/receiver_guard.py": (
                "OD22: owner-approved 27 December 2026, tranche T15, S05 review: "
                "a state root made for the token is private"
            ),
            "src/yakiire/telemetry/cli_pipeline.py": (
                "OD22: owner-approved 27 December 2026, tranche T15, S05 review: "
                "a state root made by a pipeline command is private"
            ),
        }
    ),
    tests=MappingProxyType({}),
)

# Tranche T16 (28 December 2026): the folder hash moved from adr-skill-sha256-v1 to the
# length-framed yakiire-tree-sha256-v2. The rows are the existing files that pin the old
# values or the old protection. The base is main as merged with PR #56.
# It has test rows only: core/folderhash.py and NOTICE are temporary entries of
# guards_b.A2_ALLOWED_VS_MAIN, which a follow-up pull request removes.
T16: Final = Tranche(
    name="T16",
    base="ae63273fe721ce7f71063ce933fd147d572934ef",
    src=MappingProxyType({}),
    tests=MappingProxyType(
        {
            "tests/contracts/test_ic_04_one_folder_hash.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the fixture and "
                "F01/F02 folder hashes are the v2 values"
            ),
            "tests/contracts/test_ic_19_fixture_integrity.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the restated v1 "
                "formula becomes the test reference, so the folder-hash check still says "
                "something"
            ),
            "tests/contracts/test_judge_j3_protected.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, core/folderhash.py "
                "is off the protected list for this change only (a follow-up puts it "
                "back), so the pin of the list and its changed-file case follow"
            ),
            "tests/contracts/test_s12p2_registration.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the changelog bullet on "
                "the example lock file states 842 bytes, so its two size assertions follow"
            ),
            "tests/contracts/test_w2_pins.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the "
                "recomputation of the pins moves to the test reference; a v1 restatement "
                "stays for the stated 8-digit prefixes and the known-wrong literals"
            ),
            "tests/contracts/w2_pins.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the healme, basic and "
                "ledger-event pins are the v2 values"
            ),
            "tests/core/lint/test_cli_check_record.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, a fixture hash is "
                "imported from the v2 goldens module"
            ),
            "tests/core/lint/test_report_golden.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, two fixture hashes "
                "are imported from the v2 goldens module"
            ),
            "tests/core/test_folderhash.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the pins of the v1 "
                "folder hash move to yakiire-tree-sha256-v2 values"
            ),
            "tests/core/test_folderhash_goldens.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the pins of the v1 "
                "folder hash move to yakiire-tree-sha256-v2 values"
            ),
            "tests/install/support/apply_scenarios.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, restated_hash frames "
                "as the test reference does"
            ),
            "tests/install/support/pure_arms.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the four experiment "
                "arm hashes are the v2 values"
            ),
            "tests/install/test_catalog_parse.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the basic golden is "
                "the v2 value"
            ),
            "tests/install/test_hash_roles.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the pins of the v1 "
                "folder hash move to yakiire-tree-sha256-v2 values"
            ),
            "tests/market/fixtures/market-min/signals/data-analyst-fail-error.json": (
                "OD24: owner-approved 28 December 2026, tranche T16, the content_hash of a "
                "signals record is the v2 hash of its plugin folder"
            ),
            "tests/market/fixtures/market-min/signals/data-analyst-low-n.json": (
                "OD24: owner-approved 28 December 2026, tranche T16, the content_hash of a "
                "signals record is the v2 hash of its plugin folder"
            ),
            "tests/market/fixtures/market-min/signals/data-analyst-pass.json": (
                "OD24: owner-approved 28 December 2026, tranche T16, the content_hash of a "
                "signals record is the v2 hash of its plugin folder"
            ),
            "tests/market/oracles.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the folder-hash "
                "goldens and the three signals file pins move with them"
            ),
            "tests/market/support/adrhash.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the second v1 hasher "
                "becomes a re-export of the test reference"
            ),
            "tests/market/test_fixture_market_clean.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the four market-clean "
                "tree hashes are the v2 values"
            ),
            "tests/market/test_fixture_market_min.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, four inline v1 "
                "restatements frame as v2"
            ),
            "tests/market/test_oracles_stdlib.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, four inline v1 "
                "restatements frame as v2"
            ),
            "tests/security/fixtures.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the F01, F02, F19 and "
                "F20 folder hashes are the v2 values"
            ),
            "tests/security/test_cli_golden.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the folder hashes in "
                "the golden text are the v2 values"
            ),
            "tests/security/test_fixtures_oracles.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the F02 report digest "
                "covers the v2 folder hash"
            ),
            "tests/security/test_scanner.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the empty-folder hash "
                "is the v2 one"
            ),
            "tests/supplychain/ledger_support.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the two ledger "
                "goldens include the v2 folder hash"
            ),
            "tests/supplychain/lock_cli_support.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the basic folder hash "
                "is the v2 value"
            ),
            "tests/supplychain/lock_support.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the golden lock names "
                "the v2 id, with its bytes and digest"
            ),
            "tests/supplychain/test_lock_cli_add.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the expected lock "
                "text names the v2 id"
            ),
            "tests/supplychain/test_lock_dump_golden.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the expected "
                "empty-lock body names the v2 id"
            ),
            "tests/supplychain/test_lock_parse.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the duplicate-key "
                "text names the v2 id, else the test cannot fail"
            ),
            "tests/telemetry/test_cli.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the basic folder hash "
                "is the v2 value"
            ),
            "tests/test_fixture_integrity.py": (
                "OD24: owner-approved 28 December 2026, tranche T16, the second v1 hasher "
                "becomes the test reference, so the check still says something"
            ),
        }
    ),
)

# Tranche T17 (28 December 2026): fixes for what the cross-lane contract tests turned up,
# the owner's answers of 28 December 2026 ("All 13", "Yes, add the row", "Yes, stop them").
# The base is main as merged with PR #57.
T17: Final = Tranche(
    name="T17",
    base="79f6ce944556fb40f30c53a5e229bd0239246044",
    src=MappingProxyType(
        {
            "src/yakiire/supplychain/cli_baseline.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, a token-shaped reason or "
                "name is not written into the baseline file"
            ),
            "src/yakiire/marketcli/cmd_moves.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, the reason of a "
                "retirement or tier move is redacted before it is written"
            ),
            "src/yakiire/marketcli/cmd_ci.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, the report of market ci "
                "redacts what it quotes"
            ),
            "src/yakiire/marketcli/common.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, market error messages "
                "redact what they quote"
            ),
            "src/yakiire/market/config.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, an echoed configuration "
                "key is redacted before it is cut"
            ),
            "src/yakiire/market/area.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, an echoed area key is "
                "redacted before it is cut"
            ),
            "src/yakiire/market/signals.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, echoed text is redacted "
                "before it is cut, and a provenance level is 0 to 3"
            ),
            "src/yakiire/market/checks/manifest.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, a quoted manifest value "
                "is redacted before it is cut"
            ),
            "src/yakiire/market/checks/version.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, a quoted version value "
                "is redacted before it is cut"
            ),
            "src/yakiire/market/checks/deps.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, a quoted dependency "
                "value is redacted before it is cut"
            ),
            "src/yakiire/market/checks/evals.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, a quoted eval value is "
                "redacted before it is cut"
            ),
            "src/yakiire/security/rules/view.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, a scan excerpt is masked "
                "before it is cut"
            ),
            "src/yakiire/core/lint/runner.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, lint messages and data "
                "redact what they quote"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/market/test_signals_parse.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, provenance_level is "
                "bounded at 3, not at the count cap"
            ),
            "tests/contracts/test_s05_docs_truth.py": (
                "OD25: owner-approved 28 December 2026, tranche T17, serve and ingest store "
                "nothing under DO_NOT_TRACK or YAKIIRE_TELEMETRY=off"
            ),
        }
    ),
)

# Tranche T18 (28 December 2026): more of those fixes, at places that cut text,
# the owner's later answers of 28 December 2026 ("Yes, 3 files", "Yes, direct import", "Yes,
# close it", "Yes, add it").
# The base is main as merged with PR #60.
T18: Final = Tranche(
    name="T18",
    base="566af3b7e07a8c3bbdc04141dce145f4be1e98a9",
    src=MappingProxyType(
        {
            "src/yakiire/core/lint/rules/fields.py": (
                "OD25: owner-approved 28 December 2026, tranche T18, quoted text is redacted "
                "before it is cut"
            ),
            "src/yakiire/core/skillfmt/frontmatter.py": (
                "OD25: owner-approved 28 December 2026, tranche T18, quoted keys and hints "
                "are redacted before they are cut"
            ),
            "src/yakiire/core/lint/commands.py": (
                "OD25: owner-approved 28 December 2026, tranche T18, lint stages redacts the "
                "name it prints"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/market/test_stdlib_only.py": (
                "OD25: owner-approved 28 December 2026, tranche T18, market modules may "
                "import the redactor"
            ),
            "tests/security/test_rules_instruction_excerpt_window.py": (
                "OD25: owner-approved 28 December 2026, tranche T18, a random-looking run cut "
                "by the window is masked"
            ),
            "tests/telemetry/pipeline/support.py": (
                "OD25: owner-approved 28 December 2026, tranche T18, tests unset DO_NOT_TRACK "
                "and YAKIIRE_TELEMETRY"
            ),
        }
    ),
)

# Tranche T19 (28 December 2026): wave 15, which registers the installer, sync and MCP
# commands. The owner's answer of 28 December 2026 ("Approve, W15 first"). The base is main as
# merged with PR #61.
T19: Final = Tranche(
    name="T19",
    base="6be4157de9b028b760911cf9158394ec5c9abcc0",
    src=MappingProxyType(
        {
            "src/yakiire/core/cli_doctor.py": (
                "OD25: owner-approved 28 December 2026, tranche T19, the help of doctor says "
                "which modules have checks"
            ),
            "src/yakiire/install/mcp/gateway.py": (
                "OD25: owner-approved 28 December 2026, tranche T19, the missing-gateway "
                "message names no key this version refuses"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/install/mcp/test_cli_mcp_exits.py": (
                "OD25: owner-approved 28 December 2026, tranche T19, the mcp group is now "
                "registered"
            ),
            "tests/install/sync/test_cli_sync.py": (
                "OD25: owner-approved 28 December 2026, tranche T19, the sync group is now "
                "registered"
            ),
        }
    ),
)

# Tranche T20 (28 December 2026): a signals file whose hash is not the plugin's is refused. The
# owner's answer of 28 December 2026 ("Refuse, approve 7"). The base is main as merged with PR #61.
T20: Final = Tranche(
    name="T20",
    base="6be4157de9b028b760911cf9158394ec5c9abcc0",
    src=MappingProxyType(
        {
            "src/yakiire/marketcli/inputs.py": (
                "OD25: owner-approved 28 December 2026, tranche T20, a signals file whose "
                "hash is not the plugin's is refused"
            ),
            "src/yakiire/market/score_run.py": (
                "OD25: owner-approved 28 December 2026, tranche T20, score refuses a signals "
                "file whose hash is not the plugin's"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/market/test_cli_gates.py": (
                "OD25: owner-approved 28 December 2026, tranche T20, the signals file carries "
                "the hash of the plugin it is used with"
            ),
            "tests/market/test_cli_moves.py": (
                "OD25: owner-approved 28 December 2026, tranche T20, the signals file carries "
                "the hash of the plugin it is used with"
            ),
            "tests/market/test_cli_release.py": (
                "OD25: owner-approved 28 December 2026, tranche T20, the signals file carries "
                "the hash of the plugin it is used with"
            ),
            "tests/market/test_cli_store.py": (
                "OD25: owner-approved 28 December 2026, tranche T20, the signals file carries "
                "the hash of the plugin it is used with"
            ),
            "tests/market/test_gates_all_wave2.py": (
                "OD25: owner-approved 28 December 2026, tranche T20, the signals file carries "
                "the hash of the plugin it is used with"
            ),
        }
    ),
)

# Tranche T21 (28 December 2026): three small fixes. The owner's answer of 28 December 2026
# (all three selected). The base is main as merged with PR #61.
T21: Final = Tranche(
    name="T21",
    base="6be4157de9b028b760911cf9158394ec5c9abcc0",
    src=MappingProxyType(
        {
            "src/yakiire/supplychain/baseline_event.py": (
                "OD25: owner-approved 28 December 2026, tranche T21, a baseline approval is "
                "honoured only from the verified reading"
            ),
            "src/yakiire/install/mcp/register.py": (
                "OD25: owner-approved 28 December 2026, tranche T21, a different existing "
                "Codex entry is not replaced"
            ),
        }
    ),
    tests=MappingProxyType({}),
)

# Tranche T22 (28 December 2026): two telemetry fixes, the rendered endpoint and the install
# drain. The owner's answers of 28 December 2026 ("Approve", twice). The base is main as merged
# with PR #61.
T22: Final = Tranche(
    name="T22",
    base="6be4157de9b028b760911cf9158394ec5c9abcc0",
    src=MappingProxyType(
        {
            "src/yakiire/telemetry/otel_env.py": (
                "OD25: owner-approved 28 December 2026, tranche T22, the rendered endpoint is "
                "the loopback address, never remote plain http"
            ),
            "src/yakiire/telemetry/inv_write.py": (
                "OD25: owner-approved 28 December 2026, tranche T22, a drained install event "
                "keeps the plugin in its skill key"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/telemetry/pipeline/test_otel_env.py": (
                "OD25: owner-approved 28 December 2026, tranche T22, plain http to a remote "
                "host is now refused"
            ),
            "tests/telemetry/pipeline/test_cli_pipeline_env.py": (
                "OD25: owner-approved 28 December 2026, tranche T22, localhost is now "
                "rendered as 127.0.0.1"
            ),
            "tests/telemetry/pipeline/test_otel_env_hostile.py": (
                "OD25: owner-approved 28 December 2026, tranche T22, the IPv6 loopback over "
                "plain http is now refused"
            ),
        }
    ),
)

# Tranche T23 (28 December 2026): more places that print a token-shaped value, and two tests
# that now clear the environment switches. The owner's answers of 28 December 2026 (all three;
# "Approve"). The base is main as merged with PR #61.
T23: Final = Tranche(
    name="T23",
    base="6be4157de9b028b760911cf9158394ec5c9abcc0",
    src=MappingProxyType(
        {
            "src/yakiire/core/lint/config.py": (
                "OD25: owner-approved 28 December 2026, tranche T23, a lint configuration "
                "error redacts the key and rule id it quotes"
            ),
            "src/yakiire/supplychain/lock_check_cmd.py": (
                "OD25: owner-approved 28 December 2026, tranche T23, lock check redacts the "
                "name it echoes"
            ),
            "src/yakiire/market/report.py": (
                "OD25: owner-approved 28 December 2026, tranche T23, the text of a finding is "
                "joined before its characters are flattened"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/contracts/w2_ct_world.py": (
                "OD25: owner-approved 28 December 2026, tranche T23, the shared world clears "
                "DO_NOT_TRACK and YAKIIRE_TELEMETRY"
            ),
            "tests/contracts/test_w2_ct_12_redaction.py": (
                "OD25: owner-approved 28 December 2026, tranche T23, the fixture clears "
                "DO_NOT_TRACK and YAKIIRE_TELEMETRY"
            ),
        }
    ),
)

# Tranche T24 (29 December 2026): the install-to-telemetry test clears the environment switches.
# The owner's answer of 29 December 2026 ("Yes, add the row"). The base is main as merged with
# PR #64.
T24: Final = Tranche(
    name="T24",
    base="208f813a9f5a589251890fd40301d0a8948b09ce",
    src=MappingProxyType({}),
    tests=MappingProxyType(
        {
            "tests/contracts/test_w2_ct_05_install_to_telemetry.py": (
                "OD25: owner-approved 29 December 2026, tranche T24, the run clears DO_NOT_TRACK "
                "and YAKIIRE_TELEMETRY before it ingests"
            ),
        }
    ),
)


# Tranche T25 (29 December 2026): the last wiring step switches the installer, sync and MCP
# commands on. The owner's answers of 29 December 2026 ("Yes, merge when green", "Fix the
# help text", docstrings "Yes", "Write nothing"). The base is main as merged with PR #70.
T25: Final = Tranche(
    name="T25",
    base="5daebac2a5c5fe284400805b07091dbbdf5e138a",
    src=MappingProxyType(
        {
            "src/yakiire/install/cli_help.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the --no-scan and --yes "
                "help say what the gate does"
            ),
            "src/yakiire/install/cli.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the docstring says the "
                "commands are connected"
            ),
            "src/yakiire/install/cli_agent.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the docstring says the "
                "commands are connected"
            ),
            "src/yakiire/install/cli_config.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the docstring says the "
                "commands are connected"
            ),
            "src/yakiire/install/cli_items.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the docstring says the "
                "commands are connected"
            ),
            "src/yakiire/install/cli_persona.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the docstring says the "
                "commands are connected"
            ),
            "src/yakiire/install/cli_deps.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the docstring says the "
                "commands are connected"
            ),
            "src/yakiire/install/cli_doctor.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the docstring says why "
                "the install hints are left out"
            ),
            "src/yakiire/wiring/engine.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, a command that only "
                "reads creates no state database"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/install/test_cli_registration_install.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the installer commands "
                "give their wired answers, each pinned exactly"
            ),
            "tests/contracts/ledger_wave2/s03_tokens.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the ledger rows follow "
                "the sentences about the installer commands"
            ),
            "tests/test_root_aliases.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the pinned root help "
                "sentence follows the commands that exist"
            ),
            "tests/install/test_cli_help_frozen.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the pinned --no-scan and "
                "--yes help follow the corrected text"
            ),
            "tests/install/cli_help_golden.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the golden help follows "
                "the corrected --no-scan and --yes text"
            ),
            "tests/install/test_cli_help_wording.py": (
                "OD25: owner-approved 29 December 2026, tranche T25, the wording check asks "
                "that --no-scan says the item is refused"
            ),
        }
    ),
)

# Tranche T26 (29 December 2026): install and sync refuse an unsafe state folder, and a program
# named agent is run only when it is cursor-agent. The owner's answers of 29 December 2026
# ("Yes, before switch-on", to both). The base is main as merged with PR #70.
T26: Final = Tranche(
    name="T26",
    base="5daebac2a5c5fe284400805b07091dbbdf5e138a",
    src=MappingProxyType(
        {
            "src/yakiire/wiring/sync.py": (
                "OD25: owner-approved 29 December 2026, tranche T26, sync refuses a state "
                "folder that is not safe before it reads or changes it"
            ),
            "src/yakiire/install/detect.py": (
                "OD25: owner-approved 29 December 2026, tranche T26, a program named agent is "
                "run only when it is cursor-agent"
            ),
        }
    ),
    tests=MappingProxyType({}),
)

# Tranche T27 (29 December 2026): the acceptance parts the owner deferred. The owner's answers of
# 29 December 2026 ("Defer four, build 32", then "Defer 32 too"). The base is main as merged
# with PR #70.
T27: Final = Tranche(
    name="T27",
    base="5daebac2a5c5fe284400805b07091dbbdf5e138a",
    src=MappingProxyType({}),
    tests=MappingProxyType(
        {
            "tests/install/acceptance/deferred.py": (
                "OD25: owner-approved 29 December 2026, tranche T27, records the "
                "acceptance parts the owner deferred"
            ),
        }
    ),
)

# Tranche T28 (29 December 2026): a background sync refuses an unsafe state folder, and two
# detection tests set up agent as a link to cursor-agent. The owner's answers of 29 December
# 2026 ("detect.py + test setup", "Yes"). The base is main as merged with PR #70.
T28: Final = Tranche(
    name="T28",
    base="5daebac2a5c5fe284400805b07091dbbdf5e138a",
    src=MappingProxyType(
        {
            "src/yakiire/install/cli_sync.py": (
                "OD25: owner-approved 29 December 2026, tranche T28, a background sync "
                "refuses a state folder that is not safe before it creates anything"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/install/skillstore/test_detect.py": (
                "OD25: owner-approved 29 December 2026, tranche T28, the agent of two "
                "detection tests is a link to cursor-agent"
            ),
            "tests/install/sync/test_acceptance_sync_a.py": (
                "OD25: owner-approved 29 December 2026, tranche T28, two temporary state "
                "folders are created private"
            ),
        }
    ),
)

# Tranche T29 (29 December 2026): comments that said a command was not yet mounted or connected.
# The owner's answer of 29 December 2026 ("Yes, all six"); a package init can hold no row, so
# five files are listed. Comments only. The base is main as merged with PR #70.
T29: Final = Tranche(
    name="T29",
    base="5daebac2a5c5fe284400805b07091dbbdf5e138a",
    src=MappingProxyType(
        {
            "src/yakiire/install/cli_install.py": (
                "OD25: owner-approved 29 December 2026, tranche T29, the docstring says how "
                "the command is reached"
            ),
            "src/yakiire/install/native_apply.py": (
                "OD25: owner-approved 29 December 2026, tranche T29, the docstring says who "
                "passes the native policy"
            ),
            "src/yakiire/install/cli_ask.py": (
                "OD25: owner-approved 29 December 2026, tranche T29, the docstring says what "
                "--no-scan does with the gate"
            ),
            "src/yakiire/supplychain/cli_lock.py": (
                "OD25: owner-approved 29 December 2026, tranche T29, the docstring says how "
                "the command is reached"
            ),
            "src/yakiire/dash/cli.py": (
                "OD25: owner-approved 29 December 2026, tranche T29, the docstring says how "
                "the command is reached"
            ),
        }
    ),
    tests=MappingProxyType({}),
)

# Tranche T30 (29 December 2026): follow-ups after the command switch: a removal withdraws the
# approval, mcp register for Codex runs codex, and two comments. The owner's answer of 29
# December 2026 (all four follow-ups). The base is main as merged with PR #70.
T30: Final = Tranche(
    name="T30",
    base="5daebac2a5c5fe284400805b07091dbbdf5e138a",
    src=MappingProxyType(
        {
            "src/yakiire/install/withdraw.py": (
                "OD25: owner-approved 29 December 2026, tranche T30, a removal says that it "
                "withdraws the approval"
            ),
            "src/yakiire/install/remove.py": (
                "OD25: owner-approved 29 December 2026, tranche T30, a removal says that it "
                "withdraws the approval"
            ),
            "src/yakiire/wiring/mcp.py": (
                "OD25: owner-approved 29 December 2026, tranche T30, mcp register for Codex "
                "runs codex mcp add"
            ),
            "src/yakiire/install/adapters/gemini.py": (
                "OD25: owner-approved 29 December 2026, tranche T30, the docstring says how "
                "the adapter is reached"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/install/sync/test_acceptance_sync_b.py": (
                "OD25: owner-approved 29 December 2026, tranche T30, the docstring says the "
                "acceptance part is deferred"
            ),
        }
    ),
)

# Tranche T31 (30 December 2026): the files the follow-ups after the command switch still need:
# the help and tests that say what a removal withdraws, the Codex registration test, and two
# comments. The owner's answers of 30 December 2026. The base is main as merged with PR #71.
T31: Final = Tranche(
    name="T31",
    base="30589acbac58486573306832387e30cca4fd99f5",
    src=MappingProxyType(
        {
            "src/yakiire/supplychain/lock_help.py": (
                "OD25: owner-approved 30 December 2026, tranche T31, the help says that lock "
                "remove withdraws the approval"
            ),
            "src/yakiire/supplychain/lock_write_cmd.py": (
                "OD25: owner-approved 30 December 2026, tranche T31, the docstring says that "
                "lock remove withdraws the approval"
            ),
            "src/yakiire/install/adapters/cursor.py": (
                "OD25: owner-approved 30 December 2026, tranche T31, the docstring says how "
                "the adapter is reached"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/supplychain/test_lock_cli_remove.py": (
                "OD25: owner-approved 30 December 2026, tranche T31, the removal test expects "
                "that the approval is asked for again"
            ),
            "tests/supplychain/test_lock_cli_help.py": (
                "OD25: owner-approved 30 December 2026, tranche T31, the pinned help "
                "sentences follow the new wording"
            ),
            "tests/supplychain/test_lock_render.py": (
                "OD25: owner-approved 30 December 2026, tranche T31, the pinned note follows "
                "the new wording"
            ),
            "tests/supplychain/lock_help_golden.py": (
                "OD25: owner-approved 30 December 2026, tranche T31, the golden help text "
                "follows the new wording"
            ),
            "tests/wiring/test_mcp.py": (
                "OD25: owner-approved 30 December 2026, tranche T31, mcp register for Codex "
                "runs codex mcp add with a moved CODEX_HOME"
            ),
            "tests/install/test_remove.py": (
                "OD25: owner-approved 30 December 2026, tranche T31, the docstrings say that "
                "the gate reads removals"
            ),
        }
    ),
)

# Tranche T32 (30 December 2026): three comments that say what a removal withdraws. The
# owner's answer of 30 December 2026. The base is main as merged with PR #71.
T32: Final = Tranche(
    name="T32",
    base="30589acbac58486573306832387e30cca4fd99f5",
    src=MappingProxyType(
        {
            "src/yakiire/supplychain/lock_txn.py": (
                "OD25: owner-approved 30 December 2026, tranche T32, the docstring says what "
                "stands after a failed lock write"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/install/test_acceptance_flows_b.py": (
                "OD25: owner-approved 30 December 2026, tranche T32, the docstring says that "
                "the gate reads removals"
            ),
            "tests/install/support/flow_world.py": (
                "OD25: owner-approved 30 December 2026, tranche T32, the docstring says that "
                "the gate reads removals"
            ),
        }
    ),
)

# Tranche T33 (30 December 2026): the background sync hands its child the group, persona and
# agent folder names, so it reads the same layers and folders as a sync in the terminal. The
# owner's answer of 30 December 2026. The base is main as merged with PR #71.
T33: Final = Tranche(
    name="T33",
    base="30589acbac58486573306832387e30cca4fd99f5",
    src=MappingProxyType(
        {
            "src/yakiire/install/auto_sync.py": (
                "OD25: owner-approved 30 December 2026, tranche T33, the background sync "
                "child gets the group and persona names"
            ),
            "src/yakiire/install/sync/spawn.py": (
                "OD25: owner-approved 30 December 2026, tranche T33, the background sync "
                "child gets the group, persona and agent folder names"
            ),
        }
    ),
    tests=MappingProxyType(
        {
            "tests/install/sync/test_spawn.py": (
                "OD25: owner-approved 30 December 2026, tranche T33, the expected names "
                "include the group, persona and agent folder names"
            ),
        }
    ),
)

# Tranche T34 (30 December 2026): install writes lock.json, so the test that lists the files an
# install leaves behind names one more. The owner's answer of 30 December 2026. The base is
# main as merged with PR #71.
T34: Final = Tranche(
    name="T34",
    base="30589acbac58486573306832387e30cca4fd99f5",
    src=MappingProxyType({}),
    tests=MappingProxyType(
        {
            "tests/wiring/test_root_commands.py": (
                "OD25: owner-approved 30 December 2026, tranche T34, the files an install "
                "leaves behind include lock.json"
            ),
        }
    ),
)

TRANCHES: Final[tuple[Tranche, ...]] = (
    T1,
    T2,
    T3,
    T4,
    T5,
    T6,
    T7,
    T8,
    T9,
    T10,
    T11,
    T12,
    T13,
    T14,
    T15,
    T16,
    T17,
    T18,
    T19,
    T20,
    T21,
    T22,
    T23,
    T24,
    T25,
    T26,
    T27,
    T28,
    T29,
    T30,
    T31,
    T32,
    T33,
    T34,
)

SEGMENT2_SRC_EDITS: Final[Mapping[str, str]] = union(tuple(t.src for t in TRANCHES))
SEGMENT2_TEST_EDITS: Final[Mapping[str, str]] = union(tuple(t.tests for t in TRANCHES))
