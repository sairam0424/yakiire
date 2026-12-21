"""`index.json` and `marketplace.json`: the spec excerpt, the structure, and two regression pins.

What is INDEPENDENT here: the `pr-tools` entry and the tiers block of the index, and the whole
marketplace excerpt, are the literals of S02 section 4.2 embedded below (hashes, listing sizes and
key order as the spec prints them), and the structural tests hold their own rules (sorted order,
`sha256:` prefixes exactly once, 40 hex commit, tag form, category and `defaultEnabled` per tier,
`renames` and `forceRemoveDeletedPlugins`, the refusals of an incomplete record).

What is a REGRESSION PIN and nothing more: byte equality with `tests/market/goldens/index.json` and
`tests/market/goldens/marketplace.json`. Those two files were produced by the implementation from
`rich_inputs()` and read by hand against the spec; they say "the output did not change", they are
not an oracle for "the output is right".

Mutation check, each of these turns the named tests red: sorting the marketplace entries by path
(the excerpt and the sort tests), `defaultEnabled` true for core (the per-tier test), no `sha256:`
prefix (the prefix, the excerpt and the golden tests), `category` the tier name for a domain plugin
(the excerpt), `forceRemoveDeletedPlugins` always written (the force-remove tests), a wall-clock
`generated_at` (the injected-time tests).
"""

import hashlib
import json
import operator
import re
import time
from collections.abc import Mapping
from dataclasses import FrozenInstanceError, replace
from datetime import date
from pathlib import Path
from typing import Any, Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market.support import fixtures
from tests.market.support.records import make_record, make_skill
from yakiire.market.area import AreaSpec, RetiredEntry
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig, MarketplaceOwner
from yakiire.market.errors import MarketError, exit_code_of
from yakiire.market.index import (
    EvidenceRef,
    IndexBuildError,
    MarketIndex,
    build_index,
    index_sha256,
    index_to_bytes,
    marketplace_to_bytes,
    render_marketplace_json,
)
from yakiire.market.models import DiscoveryIssue, PluginRecord, Tier

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

GOLDENS: Final = Path(__file__).parent / "goldens"
COMMIT: Final = "0123456789abcdef0123456789abcdef01234567"
STAMP: Final = "2026-12-20T00:00:00Z"
PREFIX: Final = "sha256:"

PR_TOOLS_HASH: Final = "sha256:0fac42fc7a4791f7296bda1c9ae09223876daf07a2046bf26790b7b010638192"
REVIEW_PR_HASH: Final = "sha256:5da33f0b934f7d8f79bcd3a5eeab92fc670d2a70df74153f131732b907cbb4a0"
DATA_ANALYST_HASH: Final = "sha256:ee2726737249153f9e98b3fbb7126b93b9362ef3ad416d748e260115fa5c8672"
RUN_QUERY_HASH: Final = "sha256:215632db4810ddc3ae00da206769cb52cf105bbfa1730f1143e6d54e2b58f768"

# The spec excerpt of the marketplace file, copied from S02 section 4.2.
SPEC_MARKETPLACE: Final = (
    '{"name":"acme-skills","owner":{"name":"Acme Platform"},"description":"Acme agent skills",'
    '"plugins":['
    '{"name":"data-analyst","source":"./plugins/domain/data/data-analyst",'
    '"description":"Warehouse query helpers","version":"0.3.0","category":"data",'
    '"defaultEnabled":false,"metadata":{"tier":"domain","area":"data",'
    '"owners":["@acme/data-team","@alice"],"content_hash":"' + DATA_ANALYST_HASH + '"}},'
    '{"name":"pr-tools","source":"./plugins/always-on/pr-tools",'
    '"description":"Pull request helpers","version":"1.0.0","category":"always-on",'
    '"defaultEnabled":true,"metadata":{"tier":"always-on","area":null,'
    '"owners":["@acme/platform"],"content_hash":"' + PR_TOOLS_HASH + '"}}]}'
)
# The spec excerpt of the index: the tiers block and the `pr-tools` entry.
SPEC_TIERS: Final = (
    '{"always-on":{"plugins":1,"skills":1,"listing_chars":80},'
    '"core":{"plugins":0,"skills":0,"listing_chars":0},'
    '"domain":{"plugins":1,"skills":1,"listing_chars":90}}'
)
SPEC_PR_TOOLS: Final = (
    '{"name":"pr-tools","version":"1.0.0","tier":"always-on","area":null,'
    '"path":"plugins/always-on/pr-tools","description":"Pull request helpers",'
    '"license":"Apache-2.0","maintainers":["@acme/platform"],"content_hash":"'
    + PR_TOOLS_HASH
    + '",'
    '"tag":"pr-tools--v1.0.0","has_scripts":false,"code_components":[],"dependencies":[],'
    '"listing_chars":80,"skills":[{"name":"review-pr","qualified":"pr-tools:review-pr",'
    '"path":"plugins/always-on/pr-tools/skills/review-pr",'
    '"description":"Reviews a pull request. Use when the user asks for a review.",'
    '"when_to_use":null,"lines":5,"has_scripts":false,"content_hash":"' + REVIEW_PR_HASH + '",'
    '"listing_chars":80}]}'
)
INDEX_KEY_ORDER: Final = (
    "schema",
    "marketplace",
    "generated_at",
    "source_commit",
    "tiers",
    "plugins",
    "evidence",
)

DATA_AREA: Final = AreaSpec(
    name="data", title="Data", reviewers=("@acme/data-team", "@alice"), description=None
)
INFRA_AREA: Final = AreaSpec(
    name="infra", title="Infra", reviewers=("@bob", "@carol"), description="Platform ops"
)


def make_cfg(*, force_remove: bool = False) -> MarketConfig:
    marketplace = replace(
        DEFAULT_CONFIG.marketplace,
        name="acme-skills",
        owner=MarketplaceOwner(name="Acme Platform"),
        description="Acme agent skills",
        force_remove_deleted=force_remove,
    )
    github = replace(DEFAULT_CONFIG.github, platform_owners=("@acme/platform",))
    return replace(DEFAULT_CONFIG, marketplace=marketplace, github=github)


def pr_tools() -> PluginRecord:
    return make_record(
        name="pr-tools",
        dir_name="pr-tools",
        version="1.0.0",
        tier=Tier.ALWAYS_ON,
        area=None,
        path="plugins/always-on/pr-tools",
        description="Pull request helpers",
        content_hash=PR_TOOLS_HASH,
        tag="pr-tools--v1.0.0",
        listing_chars=80,
        skills=(
            make_skill(
                name="review-pr",
                qualified="pr-tools:review-pr",
                path="plugins/always-on/pr-tools/skills/review-pr",
                description="Reviews a pull request. Use when the user asks for a review.",
                when_to_use=None,
                lines=5,
                content_hash=REVIEW_PR_HASH,
                listing_chars=80,
            ),
        ),
    )


def data_analyst() -> PluginRecord:
    return make_record(
        name="data-analyst",
        dir_name="data-analyst",
        version="0.3.0",
        tier=Tier.DOMAIN,
        area="data",
        path="plugins/domain/data/data-analyst",
        description="Warehouse query helpers",
        has_scripts=True,
        content_hash=DATA_ANALYST_HASH,
        tag="data-analyst--v0.3.0",
        listing_chars=90,
        skills=(
            make_skill(
                name="run-query",
                qualified="data-analyst:run-query",
                path="plugins/domain/data/data-analyst/skills/run-query",
                description="Runs a read-only warehouse query. Use when the user asks for data.",
                lines=5,
                has_scripts=True,
                content_hash=RUN_QUERY_HASH,
                listing_chars=90,
            ),
        ),
    )


def core_plugin(name: str = "lint-kit", **overrides: Any) -> PluginRecord:
    skills = (
        make_skill(
            name="fix-style",
            qualified=f"{name}:fix-style",
            path=f"plugins/core/{name}/skills/fix-style",
            description="Fixes style issues, \u00e9crit en fran\u00e7ais.",
            when_to_use="Use after a failed lint run.",
            lines=40,
            has_scripts=True,
            content_hash=PREFIX + "c" * 64,
            listing_chars=120,
        ),
        make_skill(
            name="add-rule",
            qualified=f"{name}:add-rule",
            path=f"plugins/core/{name}/skills/add-rule",
            description="Adds a lint rule.",
            content_hash=PREFIX + "d" * 64,
            listing_chars=60,
        ),
    )
    base = make_record(
        name=name,
        dir_name=name,
        version="1.2.0",
        tier=Tier.CORE,
        area=None,
        path=f"plugins/core/{name}",
        description="Lint helpers",
        maintainers=("@bob",),
        content_hash=PREFIX + "e" * 64,
        tag=f"{name}--v1.2.0",
        has_scripts=True,
        code_components=("hooks-dir", "bin"),
        dependencies=("pr-tools",),
        listing_chars=180,
        skills=skills,
    )
    return replace(base, **overrides)


def infra_plugin() -> PluginRecord:
    return make_record(
        name="net-probe",
        dir_name="net-probe",
        version="2.0.1",
        tier=Tier.DOMAIN,
        area="infra",
        path="plugins/domain/infra/net-probe",
        description="Network probes",
        content_hash=PREFIX + "f" * 64,
        tag="net-probe--v2.0.1",
        listing_chars=0,
        skills=(),
    )


def spec_records() -> tuple[PluginRecord, ...]:
    return (pr_tools(), data_analyst())


def spec_index() -> MarketIndex:
    return build_index(
        spec_records(), make_cfg(), source_commit=COMMIT, generated_at=STAMP, areas=(DATA_AREA,)
    )


def rich_records() -> tuple[PluginRecord, ...]:
    return (*spec_records(), core_plugin(), infra_plugin())


def rich_inputs() -> tuple[MarketIndex, dict[str, object]]:
    """What the two goldens were produced from: four plugins, evidence, renames, force-remove."""
    cfg = make_cfg(force_remove=True)
    evidence = (
        EvidenceRef("lint-kit", "graduations/lint-kit/1.2.0.json", "9" * 64),
        EvidenceRef("data-analyst", "graduations/data-analyst/0.3.0.json", PREFIX + "8" * 64),
    )
    index = build_index(
        rich_records(),
        cfg,
        source_commit=COMMIT,
        generated_at=STAMP,
        evidence=evidence,
        areas=(DATA_AREA, INFRA_AREA),
    )
    retired = (
        RetiredEntry("old-tools", date(2026, 11, 3), "merged into pr-tools", "pr-tools"),
        RetiredEntry("abandoned", date(2026, 10, 1), "no users", None),
    )
    return index, render_marketplace_json(index, cfg, retired)


def parsed(data: bytes) -> dict[str, Any]:
    loaded = json.loads(data)
    assert isinstance(loaded, dict)
    return loaded


def compact(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def plugins_of(document: Mapping[str, object]) -> list[dict[str, Any]]:
    """The `plugins` entries of a marketplace dict, read back through its written bytes."""
    plugins: list[dict[str, Any]] = parsed(marketplace_to_bytes(document))["plugins"]
    return plugins


def assign(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


def entry_named(document: Mapping[str, Any], name: str) -> dict[str, Any]:
    found: dict[str, Any]
    (found,) = (item for item in document["plugins"] if item["name"] == name)
    return found


def hash_values(node: object) -> list[str]:
    """Every string stored under a hash key anywhere in a JSON document."""
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("content_hash", "evidence_sha256"):
                found.append(value)
            found.extend(hash_values(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(hash_values(item))
    return found


# --- independent: the spec excerpt ------------------------------------------------------------


def test_the_marketplace_file_equals_the_spec_excerpt_byte_for_byte_in_key_order() -> None:
    document = render_marketplace_json(spec_index(), make_cfg())
    written = parsed(marketplace_to_bytes(document))
    assert compact(written) == compact(json.loads(SPEC_MARKETPLACE))


def test_the_pr_tools_entry_of_the_index_equals_the_spec_excerpt() -> None:
    written = parsed(index_to_bytes(spec_index()))
    assert compact(entry_named(written, "pr-tools")) == compact(json.loads(SPEC_PR_TOOLS))


def test_the_tiers_block_equals_the_spec_excerpt_with_empty_core_as_zeros() -> None:
    written = parsed(index_to_bytes(spec_index()))
    assert compact(written["tiers"]) == compact(json.loads(SPEC_TIERS))


def test_the_top_level_keys_of_the_index_come_in_the_spec_order() -> None:
    written = parsed(index_to_bytes(spec_index()))
    assert tuple(written) == INDEX_KEY_ORDER
    assert written["schema"] == "yakiire.market.index/1"
    assert written["marketplace"] == "acme-skills"


def test_the_spec_index_has_no_evidence_because_no_tier_move_is_merged() -> None:
    assert parsed(index_to_bytes(spec_index()))["evidence"] == []


def test_the_data_analyst_entry_is_counted_with_the_area_reviewers_as_maintainers() -> None:
    written = parsed(index_to_bytes(spec_index()))
    data = entry_named(written, "data-analyst")
    assert data["area"] == "data"
    assert data["maintainers"] == ["@acme/data-team", "@alice"]
    assert data["tag"] == "data-analyst--v0.3.0"


# --- structure --------------------------------------------------------------------------------


def test_plugins_and_entries_are_sorted_by_name_and_not_by_path() -> None:
    index = spec_index()
    marketplace = render_marketplace_json(index, make_cfg())
    names = [plugin.name for plugin in index.plugins]
    paths = [plugin.path for plugin in index.plugins]
    assert names == sorted(names) == ["data-analyst", "pr-tools"]
    assert paths != sorted(paths)
    assert [item["name"] for item in plugins_of(marketplace)] == names


def test_marketplace_entries_follow_the_name_order_even_for_a_hand_built_index() -> None:
    index = spec_index()
    scrambled = replace(index, plugins=tuple(reversed(index.plugins)))
    names = [item["name"] for item in plugins_of(render_marketplace_json(scrambled, make_cfg()))]
    assert names == ["data-analyst", "pr-tools"]


def test_every_hash_is_written_with_exactly_one_prefix_and_64_lowercase_hex() -> None:
    index, marketplace = rich_inputs()
    # The index holds 4 plugin hashes, 4 skill hashes and 2 evidence digests; the marketplace 4.
    documents = (
        (parsed(index_to_bytes(index)), 10),
        (parsed(marketplace_to_bytes(marketplace)), 4),
    )
    for document, expected_count in documents:
        values = hash_values(document)
        assert len(values) == expected_count
        for value in values:
            assert value.startswith(PREFIX)
            assert re.fullmatch(r"[0-9a-f]{64}", value.removeprefix(PREFIX)) is not None


def test_the_hashes_of_the_records_are_copied_not_prefixed_again() -> None:
    written = parsed(index_to_bytes(spec_index()))
    assert entry_named(written, "pr-tools")["content_hash"] == PR_TOOLS_HASH
    assert entry_named(written, "pr-tools")["skills"][0]["content_hash"] == REVIEW_PR_HASH
    assert "sha256:sha256:" not in index_to_bytes(spec_index()).decode()


def test_the_source_commit_is_40_hex_and_the_time_is_the_injected_one() -> None:
    index = spec_index()
    assert re.fullmatch(r"[0-9a-f]{40}", index.source_commit) is not None
    assert index.generated_at == STAMP
    later = build_index(
        spec_records(),
        make_cfg(),
        source_commit=COMMIT,
        generated_at="2027-01-02T03:04:05Z",
        areas=(DATA_AREA,),
    )
    assert parsed(index_to_bytes(later))["generated_at"] == "2027-01-02T03:04:05Z"
    assert index_to_bytes(later) != index_to_bytes(index)


def test_the_same_input_gives_the_same_bytes_on_every_call() -> None:
    assert index_to_bytes(spec_index()) == index_to_bytes(spec_index())
    document = render_marketplace_json(spec_index(), make_cfg())
    assert marketplace_to_bytes(document) == marketplace_to_bytes(
        render_marketplace_json(spec_index(), make_cfg())
    )


def test_the_index_digest_is_the_bare_sha256_of_its_bytes() -> None:
    index = spec_index()
    assert index_sha256(index) == hashlib.sha256(index_to_bytes(index)).hexdigest()
    assert re.fullmatch(r"[0-9a-f]{64}", index_sha256(index)) is not None


@pytest.mark.parametrize("data", [index_to_bytes(spec_index()), marketplace_to_bytes({"a": "é"})])
def test_the_writers_indent_by_two_keep_utf8_and_end_with_one_newline(data: bytes) -> None:
    text = data.decode("utf-8")
    assert text.endswith("}\n") and not text.endswith("\n\n")
    assert '\n  "' in text
    assert "\\u" not in text


def test_non_ascii_text_is_kept_as_it_is() -> None:
    index, _ = rich_inputs()
    assert "\u00e9crit en fran\u00e7ais" in index_to_bytes(index).decode("utf-8")


def test_the_category_and_default_enabled_follow_the_tier() -> None:
    index, marketplace = rich_inputs()
    by_name = {item["name"]: item for item in plugins_of(marketplace)}
    assert (by_name["pr-tools"]["category"], by_name["pr-tools"]["defaultEnabled"]) == (
        "always-on",
        True,
    )
    assert (by_name["lint-kit"]["category"], by_name["lint-kit"]["defaultEnabled"]) == (
        "core",
        False,
    )
    assert (by_name["data-analyst"]["category"], by_name["data-analyst"]["defaultEnabled"]) == (
        "data",
        False,
    )
    assert (by_name["net-probe"]["category"], by_name["net-probe"]["defaultEnabled"]) == (
        "infra",
        False,
    )
    assert {
        item["metadata"]["area"] for item in by_name.values() if item["category"] == "core"
    } == {None}


def test_the_owners_of_the_marketplace_are_the_tier_owners_even_with_declared_maintainers() -> None:
    index, marketplace = rich_inputs()
    lint = next(plugin for plugin in index.plugins if plugin.name == "lint-kit")
    entry = next(item for item in plugins_of(marketplace) if item["name"] == "lint-kit")
    assert lint.maintainers == ("@bob",)
    assert entry["metadata"]["owners"] == ["@acme/platform"]
    written = entry_named(parsed(index_to_bytes(index)), "lint-kit")
    assert written["maintainers"] == ["@bob"]
    assert "owners" not in written


def test_tier_counters_add_up_over_all_three_tiers() -> None:
    index, _ = rich_inputs()
    assert (index.tiers["always-on"].plugins, index.tiers["always-on"].skills) == (1, 1)
    assert (index.tiers["core"].plugins, index.tiers["core"].skills) == (1, 2)
    assert index.tiers["core"].listing_chars == 180
    assert (index.tiers["domain"].plugins, index.tiers["domain"].skills) == (2, 1)
    assert index.tiers["domain"].listing_chars == 90


def test_an_empty_marketplace_has_three_zero_tiers_and_no_plugins() -> None:
    index = build_index((), make_cfg(), source_commit=COMMIT, generated_at=STAMP)
    written = parsed(index_to_bytes(index))
    assert written["plugins"] == [] and written["evidence"] == []
    assert set(written["tiers"]) == {"always-on", "core", "domain"}
    assert all(
        stats == {"plugins": 0, "skills": 0, "listing_chars": 0}
        for stats in written["tiers"].values()
    )


# --- renames and force-remove -----------------------------------------------------------------


def test_renames_come_from_retired_entries_with_a_replacement_sorted_by_name() -> None:
    retired = (
        RetiredEntry("zeta", date(2026, 1, 2), "merged", "pr-tools"),
        RetiredEntry("alpha", date(2026, 1, 1), "merged", "lint-kit"),
        RetiredEntry("beta", date(2026, 1, 3), "unused", None),
    )
    document = render_marketplace_json(spec_index(), make_cfg(), retired)
    assert document["renames"] == {"alpha": "lint-kit", "zeta": "pr-tools"}
    assert list(parsed(marketplace_to_bytes(document))["renames"]) == ["alpha", "zeta"]
    assert tuple(document)[-1] == "renames"


def test_no_renames_key_without_a_replacement() -> None:
    only_tombstone = (RetiredEntry("beta", date(2026, 1, 3), "unused", None),)
    assert "renames" not in render_marketplace_json(spec_index(), make_cfg(), only_tombstone)
    assert "renames" not in render_marketplace_json(spec_index(), make_cfg())


def test_force_remove_deleted_is_written_only_when_the_configuration_asks_for_it() -> None:
    off = render_marketplace_json(spec_index(), make_cfg(force_remove=False))
    on = render_marketplace_json(spec_index(), make_cfg(force_remove=True))
    assert "forceRemoveDeletedPlugins" not in off
    assert on["forceRemoveDeletedPlugins"] is True
    assert "forceRemoveDeletedPlugins" not in marketplace_to_bytes(off).decode()


def test_a_retired_name_listed_twice_is_refused() -> None:
    twice = (
        RetiredEntry("old", date(2026, 1, 1), "a", "pr-tools"),
        RetiredEntry("old", date(2026, 1, 2), "b", "lint-kit"),
    )
    with pytest.raises(IndexBuildError):
        render_marketplace_json(spec_index(), make_cfg(), twice)


def test_the_marketplace_of_another_name_is_refused() -> None:
    other = replace(make_cfg(), marketplace=replace(make_cfg().marketplace, name="other"))
    with pytest.raises(IndexBuildError):
        render_marketplace_json(spec_index(), other)


# --- evidence ---------------------------------------------------------------------------------


def test_evidence_is_sorted_and_written_with_one_prefix_whether_it_came_bare_or_prefixed() -> None:
    index, _ = rich_inputs()
    written = parsed(index_to_bytes(index))["evidence"]
    assert [item["plugin"] for item in written] == ["data-analyst", "lint-kit"]
    assert written[0]["evidence_sha256"] == PREFIX + "8" * 64
    assert written[1]["evidence_sha256"] == PREFIX + "9" * 64
    assert tuple(written[0]) == ("plugin", "path", "evidence_sha256")


@pytest.mark.parametrize(
    ("plugin", "path", "digest"),
    [
        ("x", "graduations/x/1.json", "g" * 64),
        ("x", "graduations/x/1.json", "a" * 63),
        ("x", "graduations/x/1.json", PREFIX + PREFIX + "a" * 64),
        ("x", "/graduations/x/1.json", "a" * 64),
        ("x", "../graduations/x/1.json", "a" * 64),
        ("x", "graduations\\x\\1.json", "a" * 64),
        ("x", "", "a" * 64),
        ("", "graduations/x/1.json", "a" * 64),
    ],
)
def test_a_malformed_evidence_entry_is_refused(plugin: str, path: str, digest: str) -> None:
    with pytest.raises(IndexBuildError):
        build_index(
            (),
            make_cfg(),
            source_commit=COMMIT,
            generated_at=STAMP,
            evidence=(EvidenceRef(plugin, path, digest),),
        )


# --- refusals ---------------------------------------------------------------------------------

BAD_RECORDS: Final[Mapping[str, dict[str, object]]] = {
    "name-none": {"name": None},
    "version-none": {"version": None},
    "hash-none": {"content_hash": None},
    "discovery-issue": {
        "issues": (DiscoveryIssue(kind="symlink", path="plugins/core/x/l", detail=""),)
    },
    "bare-hash": {"content_hash": "a" * 64},
    "double-prefix": {"content_hash": PREFIX + PREFIX + "a" * 64},
    "upper-case-hash": {"content_hash": PREFIX + "A" * 64},
    "short-hash": {"content_hash": PREFIX + "a" * 63},
    "tag-none": {"tag": None},
    "tag-of-another-version": {"tag": "demo--v9.9.9"},
    "skill-hash-none": {"skills": (make_skill(content_hash=None),)},
    "skill-hash-bare": {"skills": (make_skill(content_hash="b" * 64),)},
}


@pytest.mark.parametrize("change", sorted(BAD_RECORDS))
def test_an_incomplete_record_refuses_the_build_and_names_its_folder(change: str) -> None:
    broken = make_record(dir_name="broken-dir", **BAD_RECORDS[change])
    with pytest.raises(IndexBuildError) as caught:
        build_index(
            (pr_tools(), broken),
            make_cfg(),
            source_commit=COMMIT,
            generated_at=STAMP,
        )
    assert "broken-dir" in str(caught.value)
    assert "pr-tools" not in str(caught.value)


def test_every_unusable_folder_is_named_in_sorted_order() -> None:
    first = make_record(dir_name="zz-last", name=None)
    second = make_record(dir_name="aa-first", version=None)
    with pytest.raises(IndexBuildError) as caught:
        build_index((first, second), make_cfg(), source_commit=COMMIT, generated_at=STAMP)
    assert str(caught.value).index("aa-first") < str(caught.value).index("zz-last")


@pytest.mark.parametrize("area", ["ghost", None])
def test_a_domain_plugin_without_a_known_area_is_refused(area: str | None) -> None:
    orphan = replace(data_analyst(), dir_name="orphan-dir", area=area)
    with pytest.raises(IndexBuildError) as caught:
        build_index(
            (orphan,), make_cfg(), source_commit=COMMIT, generated_at=STAMP, areas=(DATA_AREA,)
        )
    assert "orphan-dir" in str(caught.value)


def test_two_plugins_with_one_name_are_refused() -> None:
    twin = replace(pr_tools(), dir_name="pr-tools-copy", path="plugins/core/pr-tools-copy")
    with pytest.raises(IndexBuildError) as caught:
        build_index((pr_tools(), twin), make_cfg(), source_commit=COMMIT, generated_at=STAMP)
    assert "pr-tools" in str(caught.value)


def test_an_area_listed_twice_is_refused() -> None:
    with pytest.raises(IndexBuildError):
        build_index(
            (), make_cfg(), source_commit=COMMIT, generated_at=STAMP, areas=(DATA_AREA, DATA_AREA)
        )


@pytest.mark.parametrize("commit", ["", "abc", COMMIT.upper(), COMMIT + "0", COMMIT[:-1] + "g"])
def test_a_source_commit_that_is_not_40_lowercase_hex_is_refused(commit: str) -> None:
    with pytest.raises(IndexBuildError):
        build_index((), make_cfg(), source_commit=commit, generated_at=STAMP)


@pytest.mark.parametrize(
    "stamp",
    [
        "",
        "2026-12-20",
        "2026-12-20 00:00:00",
        "2026-13-40T00:00:00Z",
        "2026-12-20T00:00:00+00:00",
        "2026-12-20T00:00:00z",
        "2026-12-20T00:00:00Z\n",
    ],
)
def test_a_time_that_is_not_utc_with_z_is_refused(stamp: str) -> None:
    with pytest.raises(IndexBuildError):
        build_index((), make_cfg(), source_commit=COMMIT, generated_at=stamp)


def test_the_build_error_is_a_market_error_with_exit_code_two() -> None:
    assert issubclass(IndexBuildError, MarketError)
    assert exit_code_of(IndexBuildError("x")) == 2


# --- immutability and purity ------------------------------------------------------------------


def test_the_models_are_frozen_and_the_tiers_are_read_only() -> None:
    index = spec_index()
    with pytest.raises(FrozenInstanceError):
        assign(index, "generated_at", "x")
    with pytest.raises(FrozenInstanceError):
        assign(index.plugins[0], "version", "9.9.9")
    tiers: Any = index.tiers
    with pytest.raises(TypeError):
        operator.setitem(tiers, "core", index.tiers["domain"])
    assert isinstance(index.plugins, tuple) and isinstance(index.plugins[0].skills, tuple)
    assert hash(index) == hash(spec_index())


def test_a_hand_built_index_must_hold_the_three_tiers_in_order() -> None:
    index = spec_index()
    with pytest.raises(ValueError):
        replace(index, tiers={"core": index.tiers["core"]})
    not_a_tuple: Any = list(index.plugins)
    with pytest.raises(TypeError):
        replace(index, plugins=not_a_tuple)


def test_the_inputs_are_not_changed_and_every_call_builds_new_objects() -> None:
    records = list(rich_records())
    before = list(records)
    index = build_index(
        records, make_cfg(), source_commit=COMMIT, generated_at=STAMP, areas=(DATA_AREA, INFRA_AREA)
    )
    assert records == before
    first = render_marketplace_json(index, make_cfg())
    second = render_marketplace_json(index, make_cfg())
    assert first == second and first is not second
    first_plugins, second_plugins = first["plugins"], second["plugins"]
    assert isinstance(first_plugins, list) and isinstance(second_plugins, list)
    first_plugins.clear()
    assert len(second_plugins) == 4


@settings(max_examples=60, deadline=None)
@given(st.permutations(list(rich_records())), st.permutations([DATA_AREA, INFRA_AREA]))
def test_shuffled_input_gives_identical_bytes(
    order: list[PluginRecord], areas: list[AreaSpec]
) -> None:
    evidence = [
        EvidenceRef("lint-kit", "graduations/lint-kit/1.2.0.json", "9" * 64),
        EvidenceRef("data-analyst", "graduations/data-analyst/0.3.0.json", "8" * 64),
    ]
    cfg = make_cfg(force_remove=True)
    expected, _ = rich_inputs()
    built = build_index(
        order,
        cfg,
        source_commit=COMMIT,
        generated_at=STAMP,
        evidence=reversed(evidence),
        areas=areas,
    )
    assert index_to_bytes(built) == index_to_bytes(expected)
    assert marketplace_to_bytes(render_marketplace_json(built, cfg)) == marketplace_to_bytes(
        render_marketplace_json(expected, cfg)
    )


# --- regression pins --------------------------------------------------------------------------


def test_regression_pin_the_index_equals_its_golden_file() -> None:
    index, _ = rich_inputs()
    assert index_to_bytes(index) == (GOLDENS / "index.json").read_bytes()


def test_regression_pin_the_marketplace_equals_its_golden_file() -> None:
    _, marketplace = rich_inputs()
    assert marketplace_to_bytes(marketplace) == (GOLDENS / "marketplace.json").read_bytes()


# --- size -------------------------------------------------------------------------------------


@pytest.mark.slow
def test_an_index_of_a_thousand_skills_builds_and_renders_in_under_two_seconds() -> None:
    records = []
    for number in range(100):
        name = f"plug-{number:03d}"
        skills = tuple(
            make_skill(
                name=f"skill-{skill:02d}",
                qualified=f"{name}:skill-{skill:02d}",
                path=f"plugins/core/{name}/skills/skill-{skill:02d}",
                listing_chars=50,
            )
            for skill in range(10)
        )
        records.append(
            make_record(
                name=name,
                dir_name=name,
                path=f"plugins/core/{name}",
                tag=f"{name}--v1.0.0",
                listing_chars=500,
                skills=skills,
            )
        )
    started = time.perf_counter()
    index = build_index(records, make_cfg(), source_commit=COMMIT, generated_at=STAMP)
    index_to_bytes(index)
    marketplace_to_bytes(render_marketplace_json(index, make_cfg()))
    assert time.perf_counter() - started < 2.0
    assert index.tiers["core"].skills == 1000
