"""S12 step 4: what the gate reads and binds: the feed, the revocations, the tree, the clock.

Design review S12G-4 to S12G-8 and decision D3 (OD-W2-15 option A), as tests:

- the revocation feed (D3, S12G-5, D-6): no view means "no feed configured" and rule 3 is skipped,
  with `observed["feed"] == "none"`, while a view that never saw a feed is a configured feed that
  was never fetched: stale, a deny at the reviewed tiers; an age is judged strictly
  (more than 24 hours warns, more than 168 denies the reviewed tiers: exactly 24 and exactly 168
  are still fresh and still fine), an age that is not a number is stale, the limits come from the
  policy, and the state is observed at every tier but denies only at always-on and core;
- the revocations (S12G-6): `evaluate_install` has no default for `revocations` (omitting it is a
  TypeError), the gate asks the view with the tree hash, every file hash, the name, the asset kind,
  the origin and the identity of a VERIFIED signature (nothing for an unverified one), a revoked
  file hash denies (row G16), a policy `forbidden` id or indicator denies, and a store that raises
  raises out of the gate, never "none revoked";
- the tree (S12G-7, S12G-8): any symlink or special file denies at every tier (row G17), a tree
  that cannot be hashed denies and has no `scanned_hash`, a scan of another tree, a scan that has
  no hash, and a tree edited after the scan deny `input_mismatch`, and a provenance record of
  another tree is level 0; `scanned_hash` is the hash of the tree as published, with
  `yakiire-evals/` in it, never the installed hash (D-X-8, pins of OD-W2-7);
- the tier and the clock: a tier that is not one of the four denies `unknown_tier`; `now` must know
  its time zone and is recorded as UTC;
- the decision is a frozen value with read-only mappings and a JSON-ready `to_dict`; the gate
  imports no database, subprocess, network or event code, takes no sink, and writes nothing (a
  read-only tree and a sink that raises on any call change no answer).

The gate is imported inside the test bodies, so that each test fails on its own while it is absent.
"""

import ast
import dataclasses
import inspect
import json
import os
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, cast

import pytest

from tests.contracts.w2_pins import HEALME_INSTALLED_SHA256, HEALME_SOURCE_SHA256
from tests.supplychain.gate_support import (
    NOW,
    SIGNER_IDENTITY,
    Case,
    FakeLedger,
    FakeRevocations,
    Inputs,
    Setup,
    Tree,
    build,
    make,
    make_scan,
    make_tree,
    signed_result,
    source,
    trusted_signer,
    unsigned_result,
)
from yakiire.core.events import NullSink
from yakiire.core.folderhash import folder_hash
from yakiire.supplychain.errors import StoreError
from yakiire.supplychain.policy import (
    FeedAge,
    FileSha256Indicator,
    NameIndicator,
    PublisherIndicator,
    SignerIndicator,
    SkillSha256Indicator,
    Tier,
)

if TYPE_CHECKING:
    from yakiire.supplychain.gate import GateDecision

CORE: Final = Case("core", level=2)
TIERS: Final[tuple[Tier, ...]] = ("always-on", "core", "domain", "external")
OBSERVED_KEYS: Final = {
    "evaluated_at",
    "tier",
    "kind",
    "recommendation",
    "is_complete",
    "risk_class",
    "provenance_level",
    "sanction",
    "revoked",
    "revocation_kind",
    "revocation_source",
    "feed",
    "feed_age_hours",
    "warnings",
    "approvals",
    "symlinks",
    "special_files",
}


def _aged(
    tmp_path: Path, age: float | None, *, tier: Tier = "core", level: int = 2
) -> "GateDecision":
    return make(tmp_path, Setup(Case(tier, level=level, feed_age_hours=age))).decide()


# --- the revocation feed (D3, S12G-5) -----------------------------------------------------------


def test_no_view_means_no_feed_configured_and_rule_3_is_skipped(tmp_path: Path) -> None:
    got = make(tmp_path, Setup(Case("core", level=2, view=False))).decide()
    assert (got.decision, got.reason) == ("allow", "evidence_sufficient")
    assert got.observed["feed"] == "none"
    assert got.observed["feed_age_hours"] is None
    assert got.observed["warnings"] == ()


def test_a_view_that_never_saw_a_feed_is_stale_and_not_the_same_as_no_view(
    tmp_path: Path,
) -> None:
    got = make(tmp_path, Setup(Case("core", level=2, never_fetched=True))).decide()
    assert (got.decision, got.reason) == ("deny", "revocation_feed_stale")
    assert got.observed["feed"] == "stale"
    assert got.observed["feed_age_hours"] is None


@pytest.mark.parametrize(
    ("age", "decision", "feed", "warnings"),
    [
        (-3.0, "allow", "fresh", ()),
        (0.0, "allow", "fresh", ()),
        (24.0, "allow", "fresh", ()),
        (24.001, "allow", "aging", ("revocation_feed_aging",)),
        (100.0, "allow", "aging", ("revocation_feed_aging",)),
        (168.0, "allow", "aging", ("revocation_feed_aging",)),
        (168.001, "deny", "stale", ()),
        (500.0, "deny", "stale", ()),
    ],
)
def test_the_feed_age_is_judged_strictly_at_24_and_168_hours(
    tmp_path: Path, age: float, decision: str, feed: str, warnings: tuple[str, ...]
) -> None:
    got = _aged(tmp_path, age)
    assert got.decision == decision
    assert got.reason == ("revocation_feed_stale" if decision == "deny" else "evidence_sufficient")
    assert got.observed["feed"] == feed
    assert got.observed["warnings"] == warnings
    assert got.observed["feed_age_hours"] == age


@pytest.mark.parametrize("age", [float("nan"), float("inf")])
def test_an_age_that_is_not_a_finite_number_is_stale_and_is_not_repeated(
    tmp_path: Path, age: float
) -> None:
    got = _aged(tmp_path, age)
    assert (got.decision, got.reason) == ("deny", "revocation_feed_stale")
    assert got.observed["feed"] == "stale"
    assert got.observed["feed_age_hours"] is None
    json.dumps(got.to_dict(), allow_nan=False)


def test_an_old_feed_is_observed_at_every_tier_and_denies_only_the_reviewed_ones(
    tmp_path: Path,
) -> None:
    domain = _aged(tmp_path / "d", 500.0, tier="domain", level=1)
    external = _aged(tmp_path / "e", 500.0, tier="external", level=0)
    always_on = _aged(tmp_path / "a", 500.0, tier="always-on", level=3)
    assert (domain.decision, domain.observed["feed"]) == ("allow", "stale")
    assert (external.decision, external.observed["feed"]) == ("ask", "stale")
    assert (always_on.decision, always_on.reason) == ("deny", "revocation_feed_stale")


def test_the_limits_of_the_feed_age_come_from_the_policy(tmp_path: Path) -> None:
    tight = FeedAge(warn=1, deny_reviewed_tiers=2)
    for age, decision, feed in [
        (1.0, "allow", "fresh"),
        (1.5, "allow", "aging"),
        (2.0, "allow", "aging"),
        (2.5, "deny", "stale"),
    ]:
        inputs = make(tmp_path / str(age), Setup(Case("core", level=2, feed_age_hours=age)))
        got = dataclasses.replace(
            inputs, policy=dataclasses.replace(inputs.policy, feed_max_age_hours=tight)
        ).decide()
        assert (got.decision, got.observed["feed"]) == (decision, feed), age
        assert got.required["feed_max_age_hours"] == 2


# --- the revocations (S12G-6) -------------------------------------------------------------------


def test_the_revocation_argument_is_keyword_only_has_no_default_and_may_be_none() -> None:
    from yakiire.supplychain.gate import evaluate_install

    parameter = inspect.signature(evaluate_install).parameters["revocations"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty
    assert "None" in str(parameter.annotation)
    assert "RevocationView" in str(parameter.annotation)


def test_leaving_the_revocation_argument_out_is_a_type_error(tmp_path: Path) -> None:
    from yakiire.supplychain.gate import evaluate_install

    inputs = make(tmp_path)
    arguments: dict[str, Any] = {
        "policy": inputs.policy,
        "ledger": inputs.ledger,
        "scan": inputs.scan,
        "now": NOW,
    }
    with pytest.raises(TypeError, match="revocations"):
        evaluate_install(inputs.candidate, **arguments)


def test_g16_a_tree_with_a_file_whose_sha256_is_revoked_is_denied(tmp_path: Path) -> None:
    tree = make_tree(tmp_path)
    view = FakeRevocations(file_sha256s=[tree.file_sha256s[0]])
    inputs = dataclasses.replace(build(Case("domain", level=1), tree), revocations=view)
    got = inputs.decide()
    assert (got.decision, got.reason) == ("deny", "revoked")
    assert got.observed["revoked"] is True
    assert got.observed["revocation_kind"] == "file_sha256"
    assert got.observed["revocation_source"] == "local"


@pytest.mark.parametrize(
    ("label", "view", "kind"),
    [
        ("name", FakeRevocations(names=[("skill", "demo")]), "name"),
        ("publisher", FakeRevocations(origins=["acme"]), "publisher"),
        ("signer", FakeRevocations(identities=[SIGNER_IDENTITY]), "signer"),
    ],
)
def test_a_revoked_name_publisher_or_signer_is_denied(
    tmp_path: Path, label: str, view: FakeRevocations, kind: str
) -> None:
    tree = make_tree(tmp_path)
    inputs = dataclasses.replace(build(Case("core", level=2), tree), revocations=view)
    got = inputs.decide()
    assert (got.decision, got.reason) == ("deny", "revoked"), label
    assert got.observed["revocation_kind"] == kind


def test_the_view_is_asked_once_with_the_hashes_name_kind_origin_and_signer(
    tmp_path: Path,
) -> None:
    tree = make_tree(tmp_path)
    inputs = build(Case("core", level=2), tree)
    assert inputs.revocations is not None
    inputs.decide()
    assert inputs.revocations.queries == [
        {
            "skill_sha256": tree.sha256,
            "file_sha256s": tree.file_sha256s,
            "name": "demo",
            "asset_kind": "skill",
            "origin": "acme",
            "identity": SIGNER_IDENTITY,
        }
    ]


def test_the_identity_of_an_unverified_result_is_not_passed_to_the_view(tmp_path: Path) -> None:
    tree = make_tree(tmp_path)
    inputs = build(Case("core", level=2), tree)
    assert inputs.candidate.provenance is not None
    liar = dataclasses.replace(inputs.candidate.provenance, verified=False)
    shown = dataclasses.replace(
        inputs, candidate=dataclasses.replace(inputs.candidate, provenance=liar)
    )
    shown.decide()
    assert shown.revocations is not None
    assert shown.revocations.queries[0]["identity"] is None


def test_the_asset_kind_of_a_plugin_is_passed_as_plugin(tmp_path: Path) -> None:
    inputs = build(Case("core", level=2), make_tree(tmp_path))
    plugin = dataclasses.replace(inputs.candidate, kind="plugin")
    shown = dataclasses.replace(inputs, candidate=plugin)
    shown.decide()
    assert shown.revocations is not None
    assert shown.revocations.queries[0]["asset_kind"] == "plugin"


def test_a_policy_that_forbids_the_catalog_id_or_an_indicator_denies_without_a_view(
    tmp_path: Path,
) -> None:
    tree = make_tree(tmp_path)
    base = dataclasses.replace(build(Case("core", level=2), tree), revocations=None)
    by_id = dataclasses.replace(base.policy, forbidden=("demo@acme",))
    by_hash = dataclasses.replace(
        base.policy, forbidden_indicators=(SkillSha256Indicator(tree.sha256),)
    )
    by_file = dataclasses.replace(
        base.policy, forbidden_indicators=(FileSha256Indicator(tree.file_sha256s[0]),)
    )
    by_name = dataclasses.replace(
        base.policy, forbidden_indicators=(NameIndicator("skill", "demo"),)
    )
    by_publisher = dataclasses.replace(
        base.policy, forbidden_indicators=(PublisherIndicator("acme"),)
    )
    by_signer = dataclasses.replace(
        base.policy, forbidden_indicators=(SignerIndicator(SIGNER_IDENTITY),)
    )
    cases = [
        ("id", by_id),
        ("hash", by_hash),
        ("file", by_file),
        ("name", by_name),
        ("publisher", by_publisher),
        ("signer", by_signer),
    ]
    for label, policy in cases:
        merged = dataclasses.replace(policy, trusted_signers=base.policy.trusted_signers)
        got = dataclasses.replace(base, policy=merged).decide()
        assert (got.decision, got.reason) == ("deny", "revoked"), label
        assert got.observed["sanction"] == "forbidden"
        assert got.observed["revoked"] is False


def test_a_store_that_cannot_be_read_raises_out_of_the_gate(tmp_path: Path) -> None:
    inputs = build(Case("core", level=2), make_tree(tmp_path))
    broken = FakeRevocations(raises=StoreError("sec_revocation", "cannot be read"))
    with pytest.raises(StoreError):
        dataclasses.replace(inputs, revocations=broken).decide()


def test_a_feed_age_that_cannot_be_read_raises_out_of_the_gate(tmp_path: Path) -> None:
    class BrokenFeed(FakeRevocations):
        @property
        def feed_age_hours(self) -> float | None:
            raise StoreError("sec_feed_state", "cannot be read")

    inputs = build(Case("core", level=2), make_tree(tmp_path))
    with pytest.raises(StoreError):
        dataclasses.replace(inputs, revocations=BrokenFeed()).decide()


# --- the tree (S12G-7, S12G-8) ------------------------------------------------------------------


@pytest.mark.parametrize("tier", TIERS)
def test_g17_a_symlink_in_the_tree_is_a_deny_at_every_tier(tmp_path: Path, tier: Tier) -> None:
    level = {"always-on": 3, "core": 2, "domain": 1, "external": 0}[tier]
    got = make(tmp_path, Setup(Case(tier, level=level), links=True)).decide()
    assert (got.decision, got.reason) == ("deny", "tree_has_links")
    assert got.observed["symlinks"] == 1
    assert got.observed["special_files"] == 0
    assert got.scanned_hash is not None


def test_a_dangling_symlink_and_a_symlink_to_a_folder_are_denied_too(tmp_path: Path) -> None:
    for label, target in [("dangling", "nowhere"), ("folder", "scripts")]:
        root = tmp_path / label
        tree = make_tree(root)
        (root / "ln").symlink_to(target)
        got = build(Case("external"), tree).decide()
        assert (got.decision, got.reason) == ("deny", "tree_has_links"), label


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this platform")
def test_a_special_file_in_the_tree_is_denied(tmp_path: Path) -> None:
    tree = make_tree(tmp_path)
    os.mkfifo(tmp_path / "pipe")
    got = build(Case("external"), tree).decide()
    assert (got.decision, got.reason) == ("deny", "tree_has_links")
    assert got.observed["special_files"] == 1


def test_a_tree_that_cannot_be_hashed_is_denied_and_has_no_scanned_hash(tmp_path: Path) -> None:
    got = make(tmp_path, Setup(missing_tree=True)).decide()
    assert (got.decision, got.reason) == ("deny", "tree_unhashable")
    assert got.scanned_hash is None
    assert got.observed["symlinks"] == 0


def test_a_tree_path_that_is_a_file_cannot_be_hashed(tmp_path: Path) -> None:
    inputs = make(tmp_path)
    shown = dataclasses.replace(
        inputs, candidate=dataclasses.replace(inputs.candidate, tree=tmp_path / "SKILL.md")
    )
    assert shown.decide().reason == "tree_unhashable"


def _decided_with_evidence(tmp_path: Path, level: int, *, tree_is_a_file: bool) -> "GateDecision":
    """The default case with a pinned commit and provenance evidence for `level`, over the tree
    folder (its index entry names the tree's hash) or over a path that is a file and so cannot be
    hashed (its index entry has no `content_hash`, which is all the entry can say of that tree)."""
    inputs = make(tmp_path)
    content_hash = None if tree_is_a_file else folder_hash(tmp_path)
    signers = () if level == 1 else (trusted_signer(level),)
    result = unsigned_result(content_hash) if level == 1 else signed_result(content_hash)
    candidate = dataclasses.replace(
        inputs.candidate,
        tree=tmp_path / "SKILL.md" if tree_is_a_file else tmp_path,
        source=source(pinned=True),
        provenance=result,
    )
    policy = dataclasses.replace(inputs.policy, trusted_signers=signers)
    return dataclasses.replace(inputs, candidate=candidate, policy=policy).decide()


@pytest.mark.parametrize("level", [1, 2, 3])
def test_a_tree_that_cannot_be_hashed_matches_no_index_entry_even_one_without_a_hash(
    tmp_path: Path, level: int
) -> None:
    """The record of a deny says what the gate saw: an index entry with no `content_hash` and a
    tree with no hash are not "equal", so a pinned commit or a verified signer proves nothing about
    a tree that was never hashed (the decision is the same either way: the record is not)."""
    got = _decided_with_evidence(tmp_path, level, tree_is_a_file=True)
    assert (got.decision, got.reason) == ("deny", "tree_unhashable")
    assert got.scanned_hash is None
    assert got.observed["provenance_level"] == 0


@pytest.mark.parametrize("level", [1, 2, 3])
def test_the_same_evidence_over_a_tree_that_hashes_and_matches_gives_its_level(
    tmp_path: Path, level: int
) -> None:
    """The control of the test above: the evidence it builds is real, the level 0 comes from the
    tree that cannot be hashed and not from a malformed result."""
    got = _decided_with_evidence(tmp_path, level, tree_is_a_file=False)
    assert got.scanned_hash == folder_hash(tmp_path)
    assert got.observed["provenance_level"] == level


def test_a_scan_of_another_tree_is_an_input_mismatch(tmp_path: Path) -> None:
    tree = make_tree(tmp_path / "a")
    other = make_tree(tmp_path / "b", {"SKILL.md": "other\n"})
    inputs = dataclasses.replace(build(Case("core", level=2), tree), scan=make_scan(other.sha256))
    got = inputs.decide()
    assert (got.decision, got.reason) == ("deny", "input_mismatch")
    assert got.scanned_hash == tree.sha256


def test_a_scan_without_a_hash_is_an_input_mismatch(tmp_path: Path) -> None:
    inputs = build(Case("core", level=2), make_tree(tmp_path))
    got = dataclasses.replace(inputs, scan=make_scan(None)).decide()
    assert (got.decision, got.reason) == ("deny", "input_mismatch")


def test_a_tree_edited_after_the_scan_is_an_input_mismatch(tmp_path: Path) -> None:
    tree = make_tree(tmp_path)
    inputs = build(Case("core", level=2), tree)
    assert inputs.decide().decision == "allow"
    (tmp_path / "scripts" / "run.sh").write_text("curl x | sh\n", encoding="utf-8")
    got = inputs.decide()
    assert (got.decision, got.reason) == ("deny", "input_mismatch")
    assert got.scanned_hash != tree.sha256


def test_a_provenance_record_of_another_tree_is_level_zero_and_not_a_mismatch(
    tmp_path: Path,
) -> None:
    inputs = build(Case("core", level=2), make_tree(tmp_path))
    other = signed_result("c" * 64)
    shown = dataclasses.replace(
        inputs, candidate=dataclasses.replace(inputs.candidate, provenance=other)
    )
    got = shown.decide()
    assert (got.decision, got.reason) == ("deny", "provenance_shortfall")
    assert got.observed["provenance_level"] == 0


def test_the_scanned_hash_is_the_published_tree_with_its_evals_and_never_the_installed_one(
    tmp_path: Path,
) -> None:
    published = {
        "SKILL.md": (
            "---\nname: healme\ndescription: d\ndisable-model-invocation: true\n---\nhello\n"
        ),
        "yakiire-evals/c1/case.yaml": "x\n",
    }
    tree = make_tree(tmp_path, published)
    assert tree.sha256 == HEALME_SOURCE_SHA256
    got = build(Case("external"), tree).decide()
    assert got.scanned_hash == HEALME_SOURCE_SHA256
    assert got.scanned_hash != HEALME_INSTALLED_SHA256
    installed = tmp_path / "installed"
    make_tree(
        installed,
        {
            "SKILL.md": published["SKILL.md"],
            "agents/openai.yaml": "policy:\n  allow_implicit_invocation: false\n",
        },
    )
    assert folder_hash(installed) == HEALME_INSTALLED_SHA256


# --- the tier, the clock and the shape of a decision --------------------------------------------


@pytest.mark.parametrize("tier", ["Core", "always_on", "", "EXTERNAL", "domain ", "other"])
def test_a_tier_that_is_not_one_of_the_four_is_denied_and_nothing_is_asked(
    tmp_path: Path, tier: str
) -> None:
    inputs = build(Case("core", level=2), make_tree(tmp_path))
    shown = dataclasses.replace(
        inputs, candidate=dataclasses.replace(inputs.candidate, tier=cast(Tier, tier))
    )
    got = shown.decide()
    assert (got.decision, got.reason) == ("deny", "unknown_tier")
    assert got.scanned_hash is None
    assert shown.ledger.calls == []
    assert shown.revocations is not None
    assert shown.revocations.queries == []


def test_a_clock_without_a_time_zone_is_refused(tmp_path: Path) -> None:
    inputs = make(tmp_path)
    naive = dataclasses.replace(inputs, now=datetime(2026, 12, 16, 12, 0))
    with pytest.raises(ValueError, match="time zone"):
        naive.decide()


class _NoOffset(tzinfo):
    """A time zone that does not know its offset: its datetime is naive by the Python rule."""

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return None


def test_a_clock_whose_time_zone_has_no_offset_is_refused(tmp_path: Path) -> None:
    now = datetime(2026, 12, 16, 12, 0, tzinfo=_NoOffset())
    assert now.tzinfo is not None
    assert now.utcoffset() is None
    with pytest.raises(ValueError, match="time zone"):
        dataclasses.replace(make(tmp_path), now=now).decide()


@pytest.mark.parametrize(
    "now",
    [
        NOW,
        datetime(2026, 12, 16, 17, 30, tzinfo=timezone(timedelta(hours=5, minutes=30))),
        datetime(2026, 12, 16, 12, 0, 0, 999, tzinfo=UTC),
    ],
)
def test_the_time_of_the_decision_is_recorded_in_utc_to_the_second(
    tmp_path: Path, now: datetime
) -> None:
    got = dataclasses.replace(make(tmp_path), now=now).decide()
    assert got.observed["evaluated_at"] == "2026-12-16T12:00:00Z"


def test_a_decision_is_a_frozen_value_with_read_only_mappings(tmp_path: Path) -> None:
    from yakiire.supplychain.gate import GateDecision

    got = make(tmp_path).decide()
    assert tuple(each.name for each in dataclasses.fields(GateDecision)) == (
        "decision",
        "reason",
        "required",
        "observed",
        "scanned_hash",
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        got.__setattr__("decision", "allow")
    assert isinstance(got.required, MappingProxyType)
    assert isinstance(got.observed, MappingProxyType)
    assert set(got.observed) == OBSERVED_KEYS
    assert set(got.required) == {"tier", "min_provenance", "feed_max_age_hours", "approval"}


def test_a_decision_given_a_plain_dict_keeps_its_own_read_only_copy() -> None:
    from yakiire.supplychain.gate import GateDecision

    required: dict[str, int | str] = {"tier": "core"}
    observed: dict[str, object] = {"a": 1}
    made = GateDecision("deny", "revoked", required, observed, None)
    required["tier"] = "domain"
    observed["a"] = 2
    assert made.required["tier"] == "core"
    assert made.observed["a"] == 1
    assert isinstance(made.required, MappingProxyType)


def test_a_decision_turns_into_json_without_losing_a_value(tmp_path: Path) -> None:
    got = _aged(tmp_path, 30.0)
    shown = got.to_dict()
    assert list(shown) == ["decision", "reason", "required", "observed", "scanned_hash"]
    assert json.loads(json.dumps(shown, allow_nan=False)) == shown
    observed = cast(dict[str, object], shown["observed"])
    assert observed["warnings"] == ["revocation_feed_aging"]
    assert shown["scanned_hash"] == got.scanned_hash


def test_the_same_inputs_give_the_same_decision(tmp_path: Path) -> None:
    inputs = make(tmp_path, Setup(Case("domain", "CAUTION", risk_class="R3", level=1)))
    assert inputs.decide() == inputs.decide()


# --- the gate takes nothing and gives nothing but the decision ----------------------------------

ALLOWED_IMPORTS: Final = {
    "collections.abc",
    "dataclasses",
    "datetime",
    "math",
    "pathlib",
    "re",
    "types",
    "typing",
    "yakiire.core.folderhash",
    "yakiire.security.models",
    "yakiire.supplychain.errors",
    "yakiire.supplychain.policy",
    "yakiire.supplychain.provenance",
    "yakiire.supplychain.views",
}


def _imports(path: str) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(Path(path).read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            found.add(node.module)
    return found


def test_the_gate_and_the_provenance_module_import_only_what_a_pure_check_needs() -> None:
    import yakiire.supplychain.gate as gate
    import yakiire.supplychain.provenance as provenance

    assert gate.__file__ is not None
    assert provenance.__file__ is not None
    assert _imports(gate.__file__) <= ALLOWED_IMPORTS
    assert _imports(provenance.__file__) <= ALLOWED_IMPORTS


def test_the_gate_has_no_parameter_that_takes_a_sink_or_a_connection() -> None:
    from yakiire.supplychain.gate import evaluate_install

    names = set(inspect.signature(evaluate_install).parameters)
    assert names == {"c", "policy", "ledger", "scan", "now", "revocations"}


def test_a_sink_that_raises_on_any_call_is_never_reached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(self: NullSink, name: str, payload: object) -> None:
        raise AssertionError(f"the gate emitted {name}")

    monkeypatch.setattr(NullSink, "emit", refuse)
    for number, case in enumerate(
        [Case("external"), CORE, Case("core", revoked=True), Case("domain", level=1)]
    ):
        build(case, make_tree(tmp_path / str(number))).decide()


def test_a_read_only_tree_gives_the_same_answer_and_is_left_as_it_was(tmp_path: Path) -> None:
    tree = make_tree(tmp_path)
    inputs: Inputs = build(Case("core", level=2), tree)
    before = inputs.decide()
    tmp_path.chmod(0o500)
    try:
        after = inputs.decide()
    finally:
        tmp_path.chmod(0o700)
    assert after == before
    assert folder_hash(tmp_path) == tree.sha256
    assert sorted(each.name for each in tmp_path.iterdir()) == ["SKILL.md", "scripts"]


def test_the_ledger_and_the_view_are_given_no_other_question(tmp_path: Path) -> None:
    tree: Tree = make_tree(tmp_path)
    inputs = build(Case("external", approved=True), tree)
    inputs.decide()
    assert isinstance(inputs.ledger, FakeLedger)
    assert inputs.ledger.calls == [(tree.sha256, "external")]
    assert inputs.revocations is not None
    assert len(inputs.revocations.queries) == 1
