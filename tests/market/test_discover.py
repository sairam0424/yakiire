"""`discover_plugins` over a checkout: records from the market-min goldens, links, issues, order.

The goldens (plugin and skill hashes, versions, tiers, areas, listing sizes 80 and 90, the
always-on budget of 80 characters and one skill, the tags) are literals of `tests.market.oracles`.
An independent walker of about thirty lines, built on `tests.market.support.adrhash` and the json
module, agrees with `discover_plugins` on a generated tree of 200 plugins. The tests of links build
a tree whose links point outside it and show that nothing behind a link is read: a link at a
plugin position is not a plugin, a link named `skills` is not a skills folder, a plugin.json or a
SKILL.md that is a link is refused, and the hash of a plugin with links equals the hash without.

Tests whose expected value is a choice of this unit and not a line of the spec carry `proposal` in
their name (the detail text of an issue, the treatment of a link in the plugin root, the
dependency forms, the huge SKILL.md).

Mutation check: `os.stat` instead of `lstat` (a symlinked plugin is followed), a content hash
without its `sha256:` prefix, a sort by name, a `HashRefused` that propagates, a listing size of
`len(description)` only, and a line count taken from a decoded SKILL.md turn the tests named after
each of them red. So do, in the tests named after them, a `.claude-plugin` folder or a `plugins`
folder that is a followed link, a tag version that allows leading zeros, a SKILL.md prefix that
is not text and raises no issue, and a frontmatter name counted in characters, not bytes.
"""

import json
import os
import shutil
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market import oracles
from tests.market.support import adrhash, fixtures
from tests.market.support.fakes import FakeHasher, FakeInspector, FakeScanner, manifest_of
from yakiire.core.folderhash import HashRefusalReason, HashRefused, TreeManifest
from yakiire.core.skillfmt.parser import STAGE1_READ_BYTES
from yakiire.core.skillfmt.tokens import count_lines
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.listing import CODE_COMPONENT_IDS
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.ports import FolderHasherPort, Ports

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PR_TOOLS: Final = "plugins/always-on/pr-tools"
DATA_ANALYST: Final = "plugins/domain/data/data-analyst"
MANIFEST_REL: Final = ".claude-plugin/plugin.json"
SKILL_MD: Final = "SKILL.md"
ONE_MIB: Final = 1024 * 1024
TWENTY_MIB: Final = 20 * 1024 * 1024


def _now() -> datetime:
    return datetime(2026, 12, 20, tzinfo=UTC)


def real_ports() -> Ports:
    """The real hasher; the other ports are not used by discovery."""
    return Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=None,
        clock=_now,
    )


def discover(root: Path) -> tuple[PluginRecord, ...]:
    return discover_plugins(root, DEFAULT_CONFIG, real_ports())


def by_path(records: tuple[PluginRecord, ...]) -> dict[str, PluginRecord]:
    return {record.path: record for record in records}


def issue_pairs(record: PluginRecord) -> tuple[tuple[str, str], ...]:
    return tuple((issue.kind, issue.detail) for issue in record.issues)


def make_plugin(
    root: Path,
    rel: str,
    name: str,
    *,
    version: str = "1.0.0",
    skills: Mapping[str, str] | None = None,
    extra: Mapping[str, object] | None = None,
) -> Path:
    """A plugin folder with a manifest and one SKILL.md per entry of `skills`."""
    base = root.joinpath(*rel.split("/"))
    (base / ".claude-plugin").mkdir(parents=True)
    manifest: dict[str, object] = {
        "name": name,
        "version": version,
        "description": f"The {name} plugin.",
    }
    manifest.update({"license": "Apache-2.0", **(extra or {})})
    (base / MANIFEST_REL).write_text(json.dumps(manifest), encoding="utf-8")
    for skill, description in (skills or {}).items():
        skill_dir = base / "skills" / skill
        skill_dir.mkdir(parents=True)
        text = f"---\nname: {skill}\ndescription: {description}\n---\nBody of {skill}.\n"
        (skill_dir / SKILL_MD).write_text(text, encoding="utf-8")
    return base


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    """A writable copy of market-min; the pinned fixture itself is never touched."""
    target = tmp_path / "checkout"
    shutil.copytree(oracles.FIXTURE_ROOT, target, symlinks=True)
    return target


def independent_line_count(data: bytes) -> int:
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


# --- market-min goldens -------------------------------------------------------------------------


def test_market_min_has_the_two_plugins_sorted_by_path() -> None:
    records = discover(oracles.FIXTURE_ROOT)
    assert [record.path for record in records] == [PR_TOOLS, DATA_ANALYST]
    assert all(isinstance(record, PluginRecord) for record in records)
    assert [record.issues for record in records] == [(), ()]


def test_market_min_plugin_goldens() -> None:
    records = by_path(discover(oracles.FIXTURE_ROOT))
    pr_tools, data_analyst = records[PR_TOOLS], records[DATA_ANALYST]
    assert (pr_tools.name, pr_tools.dir_name, pr_tools.version) == ("pr-tools", "pr-tools", "1.0.0")
    assert (data_analyst.name, data_analyst.version) == ("data-analyst", "0.3.0")
    assert (pr_tools.tier, pr_tools.area) == (Tier.ALWAYS_ON, None)
    assert (data_analyst.tier, data_analyst.area) == (Tier.DOMAIN, "data")
    assert pr_tools.content_hash == oracles.PLUGIN_HASHES_PREFIXED["pr-tools"]
    assert data_analyst.content_hash == oracles.PLUGIN_HASHES_PREFIXED["data-analyst"]
    assert (pr_tools.tag, data_analyst.tag) == ("pr-tools--v1.0.0", "data-analyst--v0.3.0")
    assert (pr_tools.description, pr_tools.license) == ("Pull request helpers", "Apache-2.0")
    assert (data_analyst.description, data_analyst.license) == (
        "Warehouse query helpers",
        "Apache-2.0",
    )


def test_market_min_maintainers_fallback_is_empty_and_nothing_is_a_dependency() -> None:
    for record in discover(oracles.FIXTURE_ROOT):
        assert record.maintainers == ()
        assert record.dependencies == ()
        assert record.code_components == ()
        assert record.symlinks == ()
        assert record.special == ()


def test_market_min_skill_goldens_and_listing_sizes() -> None:
    records = by_path(discover(oracles.FIXTURE_ROOT))
    (review_pr,) = records[PR_TOOLS].skills
    (run_query,) = records[DATA_ANALYST].skills
    assert (review_pr.name, review_pr.qualified) == ("review-pr", "pr-tools:review-pr")
    assert (run_query.name, run_query.qualified) == ("run-query", "data-analyst:run-query")
    assert review_pr.path == f"{PR_TOOLS}/skills/review-pr"
    assert review_pr.content_hash == oracles.SKILL_HASHES_PREFIXED["review-pr"]
    assert run_query.content_hash == oracles.SKILL_HASHES_PREFIXED["run-query"]
    assert review_pr.listing_chars == oracles.LISTING_CHARS["review-pr"]
    assert run_query.listing_chars == oracles.LISTING_CHARS["run-query"]
    assert review_pr.when_to_use is None
    assert review_pr.description.startswith("Reviews a pull request.")


def test_always_on_budget_is_80_characters_and_one_skill() -> None:
    always_on = [r for r in discover(oracles.FIXTURE_ROOT) if r.tier is Tier.ALWAYS_ON]
    assert (
        sum(record.listing_chars for record in always_on) == oracles.ALWAYS_ON_BUDGET["chars_total"]
    )
    assert (
        sum(len(record.skills) for record in always_on) == oracles.ALWAYS_ON_BUDGET["skills_total"]
    )


def test_market_min_scripts_follow_the_scripts_folder_and_the_execute_bit() -> None:
    records = by_path(discover(oracles.FIXTURE_ROOT))
    assert records[PR_TOOLS].has_scripts is False
    assert records[DATA_ANALYST].has_scripts is True
    assert records[PR_TOOLS].skills[0].has_scripts is False
    assert records[DATA_ANALYST].skills[0].has_scripts is True


def test_skill_lines_are_the_streamed_count_and_agree_with_the_core_count() -> None:
    records = by_path(discover(oracles.FIXTURE_ROOT))
    for record in records.values():
        (skill,) = record.skills
        data = (oracles.FIXTURE_ROOT / skill.path / SKILL_MD).read_bytes()
        assert skill.lines == independent_line_count(data)
        assert skill.lines == count_lines(data.decode("utf-8"))


# --- links are recorded and never followed -----------------------------------------------------


def test_a_link_inside_a_plugin_is_recorded_and_never_followed(checkout: Path) -> None:
    plugin = checkout / PR_TOOLS
    (plugin / "etc-link").symlink_to("/etc")
    (plugin / "skills" / "evil").symlink_to("/etc")
    record = by_path(discover(checkout))[PR_TOOLS]
    assert sorted(record.symlinks) == ["etc-link", "skills/evil"]
    assert [skill.name for skill in record.skills] == ["review-pr"]
    assert record.content_hash == oracles.PLUGIN_HASHES_PREFIXED["pr-tools"]
    assert record.issues == ()


def test_a_link_at_a_plugin_position_is_not_a_plugin(checkout: Path, tmp_path: Path) -> None:
    outside = make_plugin(tmp_path / "outside", "stolen", "stolen", skills={"s": "Does s."})
    (checkout / "plugins" / "core").mkdir()
    (checkout / "plugins" / "core" / "linked").symlink_to(outside)
    (checkout / "plugins" / "domain" / "linked-area").symlink_to(outside.parent)
    assert [record.path for record in discover(checkout)] == [PR_TOOLS, DATA_ANALYST]


def test_a_linked_plugins_folder_and_a_linked_tier_folder_are_not_entered(
    checkout: Path, tmp_path: Path
) -> None:
    make_plugin(tmp_path / "outside", "core/stolen", "stolen", skills={"s": "Does s."})
    (checkout / "plugins" / "core").symlink_to(tmp_path / "outside" / "core")
    assert [record.path for record in discover(checkout)] == [PR_TOOLS, DATA_ANALYST]


def test_a_linked_skills_folder_lists_no_skill(checkout: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside-skills"
    (outside / "s").mkdir(parents=True)
    (outside / "s" / SKILL_MD).write_text("---\nname: s\ndescription: Stolen.\n---\n")
    shutil.rmtree(checkout / PR_TOOLS / "skills")
    (checkout / PR_TOOLS / "skills").symlink_to(outside)
    record = by_path(discover(checkout))[PR_TOOLS]
    assert record.skills == ()
    assert record.listing_chars == 0


def test_a_manifest_that_is_a_link_is_refused_and_its_target_is_not_read(
    checkout: Path, tmp_path: Path
) -> None:
    target = tmp_path / "stolen.json"
    target.write_text('{"name":"stolen","version":"9.9.9"}', encoding="utf-8")
    plugin = make_plugin(checkout, "plugins/core/via-link", "via-link")
    (plugin / MANIFEST_REL).unlink()
    (plugin / MANIFEST_REL).symlink_to(target)
    record = by_path(discover(checkout))["plugins/core/via-link"]
    assert (record.name, record.version, record.tag) == (None, None, None)
    assert issue_pairs(record) == (("manifest-unreadable", "not-regular"),)
    assert record.symlinks == (MANIFEST_REL,)


def test_a_skill_file_that_is_a_link_is_refused_and_its_target_is_not_read(
    checkout: Path, tmp_path: Path
) -> None:
    target = tmp_path / "stolen.md"
    target.write_text("---\nname: stolen\ndescription: Stolen text.\n---\nBody\n")
    plugin = make_plugin(checkout, "plugins/core/via-link", "via-link", skills={"s": "Does s."})
    (plugin / "skills" / "s" / SKILL_MD).unlink()
    (plugin / "skills" / "s" / SKILL_MD).symlink_to(target)
    record = by_path(discover(checkout))["plugins/core/via-link"]
    (skill,) = record.skills
    assert (skill.name, skill.description, skill.lines) == ("s", "", 0)
    assert ("skill-unreadable", "not-regular") in issue_pairs(record)


def test_proposal_a_link_in_the_plugin_root_counts_as_a_folder_for_the_code_components(
    checkout: Path,
) -> None:
    (checkout / PR_TOOLS / "hooks").symlink_to("/etc")
    record = by_path(discover(checkout))[PR_TOOLS]
    assert record.code_components == ("hooks-dir",)
    assert record.symlinks == ("hooks",)


def test_a_linked_plugins_folder_is_not_entered_at_any_of_the_three_positions(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    make_plugin(outside, "always-on/stolen-a", "stolen-a", skills={"s": "Does s."})
    make_plugin(outside, "core/stolen-c", "stolen-c")
    make_plugin(outside, "domain/data/stolen-d", "stolen-d")
    root = tmp_path / "checkout"
    root.mkdir()
    (root / "plugins").symlink_to(outside)
    assert (root / "plugins" / "core" / "stolen-c").is_dir()
    assert discover(root) == ()


def test_a_manifest_folder_that_is_a_link_is_refused_and_nothing_behind_it_is_read(
    checkout: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside-manifest"
    outside.mkdir()
    stolen = {"name": "stolen", "version": "9.9.9", "description": "OUTSIDE", "license": "MIT"}
    (outside / "plugin.json").write_text(json.dumps(stolen), encoding="utf-8")
    plugin = make_plugin(checkout, "plugins/core/via-link", "via-link")
    shutil.rmtree(plugin / ".claude-plugin")
    (plugin / ".claude-plugin").symlink_to(outside)
    record = by_path(discover(checkout))["plugins/core/via-link"]
    assert (record.name, record.version, record.description, record.license) == (None,) * 4
    assert (record.tag, record.maintainers, record.dependencies) == (None, (), ())
    assert issue_pairs(record) == (("manifest-unreadable", "not-regular"),)
    assert record.issues[0].path == f"plugins/core/via-link/{MANIFEST_REL}"
    assert record.symlinks == (".claude-plugin",)


def test_proposal_a_manifest_folder_that_is_a_file_is_unreadable_and_an_absent_one_is_missing(
    tmp_path: Path,
) -> None:
    as_file = make_plugin(tmp_path, "plugins/core/as-file", "as-file")
    shutil.rmtree(as_file / ".claude-plugin")
    (as_file / ".claude-plugin").write_text("{}", encoding="utf-8")
    absent = make_plugin(tmp_path, "plugins/core/absent", "absent")
    shutil.rmtree(absent / ".claude-plugin")
    records = by_path(discover(tmp_path))
    assert issue_pairs(records["plugins/core/as-file"]) == (("manifest-unreadable", "not-regular"),)
    assert issue_pairs(records["plugins/core/absent"]) == (("manifest-missing", ""),)


# --- order, repeatability, moves ----------------------------------------------------------------


def test_the_tuple_is_sorted_by_path_not_by_name(tmp_path: Path) -> None:
    make_plugin(tmp_path, "plugins/always-on/zeta", "zeta", skills={"z": "Does z."})
    make_plugin(tmp_path, "plugins/core/alpha", "alpha", skills={"a": "Does a."})
    make_plugin(tmp_path, "plugins/domain/data/mid", "mid", skills={"m": "Does m."})
    records = discover(tmp_path)
    assert [record.name for record in records] == ["zeta", "alpha", "mid"]
    assert [record.path for record in records] == sorted(record.path for record in records)


def test_the_same_tree_gives_the_same_tuple(checkout: Path) -> None:
    first = discover(checkout)
    second = discover(checkout)
    assert first == second
    assert isinstance(first, tuple)


def test_a_moved_plugin_keeps_its_hash(checkout: Path) -> None:
    (checkout / "plugins" / "core").mkdir()
    shutil.copytree(checkout / PR_TOOLS, checkout / "plugins" / "core" / "moved", symlinks=True)
    records = by_path(discover(checkout))
    moved = records["plugins/core/moved"]
    assert moved.content_hash == records[PR_TOOLS].content_hash
    assert moved.content_hash == oracles.PLUGIN_HASHES_PREFIXED["pr-tools"]
    assert (moved.dir_name, moved.name, moved.tier) == ("moved", "pr-tools", Tier.CORE)
    assert moved.skills[0].content_hash == records[PR_TOOLS].skills[0].content_hash


def test_an_empty_checkout_and_a_checkout_without_plugins_have_no_records(tmp_path: Path) -> None:
    assert discover(tmp_path) == ()
    (tmp_path / "plugins").mkdir()
    assert discover(tmp_path) == ()


# --- a bad manifest is an issue ----------------------------------------------------------------

BAD_MANIFESTS: Final[dict[str, tuple[bytes, tuple[str, str]]]] = {
    "empty": (b"", ("manifest-invalid", "bad-json")),
    "garbage": (b"{not json", ("manifest-invalid", "bad-json")),
    "bom": (b'\xef\xbb\xbf{"name":"a"}', ("manifest-invalid", "bad-json")),
    "nan": (b'{"name":"a","version":NaN}', ("manifest-invalid", "bad-json")),
    "deep": (b"[" * 100_000, ("manifest-invalid", "bad-json")),
    "duplicate-key": (b'{"name":"a","name":"b"}', ("manifest-invalid", "duplicate-key")),
    "top-level-list": (b"[]", ("manifest-invalid", "not-object")),
    "not-utf-8": (b'{"name":"\xff"}', ("manifest-invalid", "not-utf-8")),
    "name-number": (b'{"name":5}', ("manifest-invalid", "name")),
    "version-list": (b'{"name":"a","version":[1]}', ("manifest-invalid", "version")),
    "maintainers-text": (b'{"maintainers":"bob"}', ("manifest-invalid", "maintainers")),
    "maintainers-mixed": (
        b'{"metadata":{"maintainers":["a",1]}}',
        ("manifest-invalid", "maintainers"),
    ),
    "dependencies-object": (b'{"dependencies":{"a":1}}', ("manifest-invalid", "dependencies")),
    "dependencies-item": (b'{"dependencies":["a",3]}', ("manifest-invalid", "dependencies")),
}


@pytest.mark.parametrize(("raw", "expected"), BAD_MANIFESTS.values(), ids=BAD_MANIFESTS.keys())
def test_proposal_a_bad_manifest_yields_one_issue_and_never_an_exception(
    tmp_path: Path, raw: bytes, expected: tuple[str, str]
) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p", skills={"s": "Does s."})
    (plugin / MANIFEST_REL).write_bytes(raw)
    (record,) = discover(tmp_path)
    assert issue_pairs(record) == (expected,)
    assert record.issues[0].path == f"plugins/core/p/{MANIFEST_REL}"
    assert record.tag is None
    assert [skill.name for skill in record.skills] == ["s"]


def test_proposal_a_missing_manifest_is_manifest_missing(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    (plugin / MANIFEST_REL).unlink()
    (record,) = discover(tmp_path)
    assert issue_pairs(record) == (("manifest-missing", ""),)
    assert (record.name, record.version, record.tag) == (None, None, None)
    assert record.content_hash is not None


def test_proposal_a_manifest_that_is_a_folder_is_unreadable(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    (plugin / MANIFEST_REL).unlink()
    (plugin / MANIFEST_REL).mkdir()
    (record,) = discover(tmp_path)
    assert issue_pairs(record) == (("manifest-unreadable", "not-regular"),)


def test_proposal_the_manifest_limit_is_the_config_limit(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    size = (plugin / MANIFEST_REL).stat().st_size
    at_limit = replace(DEFAULT_CONFIG.limits, max_config_bytes=size)
    below = replace(DEFAULT_CONFIG.limits, max_config_bytes=size - 1)
    (kept,) = discover_plugins(tmp_path, replace(DEFAULT_CONFIG, limits=at_limit), real_ports())
    (refused,) = discover_plugins(tmp_path, replace(DEFAULT_CONFIG, limits=below), real_ports())
    assert (kept.name, kept.issues) == ("p", ())
    assert issue_pairs(refused) == (("manifest-unreadable", "too-large"),)


def test_proposal_a_manifest_name_of_256_bytes_is_too_long_and_255_is_not(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    for length, expected in ((255, ()), (256, (("name-too-long", "name"),))):
        (plugin / MANIFEST_REL).write_text(json.dumps({"name": "a" * length}), encoding="utf-8")
        (record,) = discover(tmp_path)
        assert issue_pairs(record) == expected


def test_proposal_maintainers_dependencies_and_tags(tmp_path: Path) -> None:
    make_plugin(
        tmp_path,
        "plugins/core/one",
        "one",
        extra={
            "metadata": {"maintainers": ["@a", "@b"]},
            "maintainers": ["@ignored"],
            "dependencies": [
                "x",
                {"name": "y", "version": "^1.0"},
                {"name": "z", "marketplace": "m"},
            ],
        },
    )
    make_plugin(tmp_path, "plugins/core/two", "two", extra={"maintainers": ["@c"]})
    make_plugin(tmp_path, "plugins/core/Bad_Name", "Bad_Name")
    make_plugin(tmp_path, "plugins/core/short", "short", version="1.0")
    records = by_path(discover(tmp_path))
    assert records["plugins/core/one"].maintainers == ("@a", "@b")
    assert records["plugins/core/one"].dependencies == ("x", "y", "z@m")
    assert records["plugins/core/two"].maintainers == ("@c",)
    assert records["plugins/core/two"].dependencies == ()
    assert records["plugins/core/Bad_Name"].tag is None
    assert records["plugins/core/short"].tag is None
    assert records["plugins/core/short"].version == "1.0"
    assert records["plugins/core/one"].tag == "one--v1.0.0"


@pytest.mark.parametrize(
    ("version", "tag"),
    [
        ("0.0.0", "p--v0.0.0"),
        ("10.20.30", "p--v10.20.30"),
        ("123456789.0.0", "p--v123456789.0.0"),
        ("01.0.0", None),
        ("1.01.0", None),
        ("1.0.01", None),
        ("00.0.0", None),
        ("1234567890.0.0", None),
        ("1.0", None),
        ("1.0.0.0", None),
    ],
)
def test_proposal_the_tag_version_is_three_integers_without_leading_zeros(
    tmp_path: Path, version: str, tag: str | None
) -> None:
    make_plugin(tmp_path, "plugins/core/p", "p", version=version)
    (record,) = discover(tmp_path)
    assert (record.version, record.tag) == (version, tag)
    assert record.issues == ()


# --- the hasher port ---------------------------------------------------------------------------


def test_the_hash_comes_from_the_port_with_its_prefix_and_a_refusal_is_an_issue(
    tmp_path: Path,
) -> None:
    plugin = make_plugin(
        tmp_path, "plugins/core/p", "p", skills={"good": "Does g.", "bad": "Does b."}
    )
    folder_hash = "ab" * 32
    manifests = {
        plugin / "skills" / "good": manifest_of({SKILL_MD: b"x"}, folder_hash=folder_hash),
    }
    refusal = HashRefused(HashRefusalReason.TREE_TOO_LARGE, "too big")
    hasher = FakeHasher(
        manifests,
        raises={
            plugin: refusal,
            plugin / "skills" / "bad": HashRefused(HashRefusalReason.UNLISTABLE, ""),
        },
    )
    ports = replace(real_ports(), hasher=hasher)
    (record,) = discover_plugins(tmp_path, DEFAULT_CONFIG, ports)
    skills = {skill.name: skill for skill in record.skills}
    assert skills["good"].content_hash == "sha256:" + folder_hash
    assert skills["bad"].content_hash is None
    assert record.content_hash is None
    assert (record.symlinks, record.special) == ((), ())
    assert [(i.kind, i.path, i.detail) for i in record.issues] == [
        ("hash-refused", "plugins/core/p", "tree_too_large"),
        ("hash-refused", "plugins/core/p/skills/bad", "unlistable"),
    ]


def test_the_plugin_hash_with_a_port_answer_is_prefixed_and_carries_links_and_specials(
    tmp_path: Path,
) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    answer = TreeManifest(
        files=manifest_of({"a": b"1"}).files,
        symlinks=("l",),
        special=("fifo",),
        total_bytes=1,
        folder_hash="cd" * 32,
    )
    ports = replace(real_ports(), hasher=FakeHasher({plugin: answer}))
    (record,) = discover_plugins(tmp_path, DEFAULT_CONFIG, ports)
    assert record.content_hash == "sha256:" + "cd" * 32
    assert (record.symlinks, record.special) == (("l",), ("fifo",))
    assert record.issues == ()


def test_core_folder_hasher_is_the_port_and_forwards_the_budget(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p", skills={"s": "Does s."})
    hasher = CoreFolderHasher()
    assert isinstance(hasher, FolderHasherPort)
    assert hasher.manifest(plugin).folder_hash == adrhash.folder_hash(plugin)
    assert hasher.manifest(plugin, budget_bytes=None).folder_hash == adrhash.folder_hash(plugin)
    with pytest.raises(HashRefused):
        hasher.manifest(plugin, budget_bytes=1)


# --- skills ------------------------------------------------------------------------------------


def test_a_one_mebibyte_skill_with_a_body_that_is_not_utf_8_keeps_its_fields_and_its_lines(
    tmp_path: Path,
) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    skill_dir = plugin / "skills" / "big"
    skill_dir.mkdir(parents=True)
    head = b"---\nname: big\ndescription: A big skill. Use it for big things.\n---\n"
    padding = b"plain ascii line\n" * ((STAGE1_READ_BYTES // 17) + 8)
    tail = b"\xff\xfe\x80 not utf-8 \xc3\x28\n" * 1000
    data = head + padding + tail
    data += b"\xfe" * (ONE_MIB - len(data) - 5) + b"\nend\n"[:5]
    assert len(data) == ONE_MIB
    (skill_dir / SKILL_MD).write_bytes(data)
    with pytest.raises(UnicodeDecodeError):
        data.decode("utf-8")
    (record,) = discover(tmp_path)
    (skill,) = record.skills
    assert (skill.name, skill.description) == ("big", "A big skill. Use it for big things.")
    assert skill.lines == independent_line_count(data)
    assert skill.lines > 1000
    assert record.issues == ()


def test_proposal_a_huge_skill_file_is_never_streamed(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    skill_dir = plugin / "skills" / "huge"
    skill_dir.mkdir(parents=True)
    with (skill_dir / SKILL_MD).open("wb") as handle:
        handle.write(b"---\nname: huge\ndescription: Huge.\n---\n")
        handle.truncate(TWENTY_MIB + 1)
    (record,) = discover(tmp_path)
    (skill,) = record.skills
    assert skill.lines == 0
    assert ("skill-unreadable", "too-large") in issue_pairs(record)
    assert skill.content_hash is None
    assert ("hash-refused", "file_too_large") in issue_pairs(record)


def test_proposal_a_skill_folder_without_skill_md_or_with_a_folder_for_it(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    (plugin / "skills" / "empty").mkdir(parents=True)
    (plugin / "skills" / "dirmd" / SKILL_MD).mkdir(parents=True)
    (record,) = discover(tmp_path)
    assert [(i.path, i.kind, i.detail) for i in record.issues] == [
        ("plugins/core/p/skills/dirmd", "skill-unreadable", "not-regular"),
        ("plugins/core/p/skills/empty", "skill-unreadable", "missing"),
    ]
    assert [skill.name for skill in record.skills] == ["dirmd", "empty"]
    assert all(skill.lines == 0 and skill.description == "" for skill in record.skills)


def test_proposal_the_skill_name_is_the_frontmatter_name_else_the_folder_name(
    tmp_path: Path,
) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p", skills={"folder": "Does it."})
    (plugin / "skills" / "folder" / SKILL_MD).write_text("---\nname: other\ndescription: D.\n---\n")
    (plugin / "skills" / "nameless").mkdir()
    (plugin / "skills" / "nameless" / SKILL_MD).write_text("no frontmatter\n")
    (record,) = discover(tmp_path)
    assert {skill.path.rsplit("/", 1)[1]: skill.name for skill in record.skills} == {
        "folder": "other",
        "nameless": "nameless",
    }
    assert {skill.qualified for skill in record.skills} == {"p:other", "p:nameless"}


def test_the_listing_size_counts_the_qualified_name_and_the_when_to_use_text(
    tmp_path: Path,
) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    skill_dir = plugin / "skills" / "s"
    skill_dir.mkdir(parents=True)
    (skill_dir / SKILL_MD).write_text(
        "---\nname: s\ndescription: Ten chars!\nwhen_to_use: Five.\n---\nBody\n", encoding="utf-8"
    )
    (record,) = discover(tmp_path)
    (skill,) = record.skills
    # "p:s" is 3, plus 2, plus 10 + 1 + 5.
    assert skill.when_to_use == "Five."
    assert skill.listing_chars == 3 + 2 + 10 + 1 + 5
    assert record.listing_chars == skill.listing_chars


@pytest.mark.parametrize(
    ("raw", "detail"),
    [
        (b"description: bad \xff\xfe bytes", "not-utf-8"),
        (b"description: cut \xc3", "not-utf-8"),
        (b"description: nul \x00 byte", "nul-byte"),
    ],
    ids=["not-utf-8", "lone-lead-byte", "nul-byte"],
)
def test_proposal_bytes_in_the_prefix_that_are_not_text_are_a_skill_unreadable_issue(
    tmp_path: Path, raw: bytes, detail: str
) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    skill_dir = plugin / "skills" / "folder"
    skill_dir.mkdir(parents=True)
    data = b"---\nname: other\n" + raw + b"\n---\nBody\n"
    (skill_dir / SKILL_MD).write_bytes(data)
    (record,) = discover(tmp_path)
    (skill,) = record.skills
    assert (skill.name, skill.description) == ("folder", "")
    assert skill.lines == independent_line_count(data)
    assert skill.content_hash is not None
    assert issue_pairs(record) == (("skill-unreadable", detail),)
    assert record.issues[0].path == "plugins/core/p/skills/folder"


def test_a_character_cut_by_the_end_of_the_prefix_is_not_an_issue(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    skill_dir = plugin / "skills" / "edge"
    skill_dir.mkdir(parents=True)
    head = b"---\nname: edge\ndescription: Edge case.\n---\n"
    padding = b"a" * (STAGE1_READ_BYTES - len(head) - 1)
    data = head + padding + "\u00e9".encode() + b"\nmore\n"
    (skill_dir / SKILL_MD).write_bytes(data)
    assert data[STAGE1_READ_BYTES - 1 : STAGE1_READ_BYTES + 1] == "\u00e9".encode()
    (record,) = discover(tmp_path)
    (skill,) = record.skills
    assert (skill.name, skill.description) == ("edge", "Edge case.")
    assert record.issues == ()


@pytest.mark.parametrize(
    ("name", "too_long"),
    [
        ("a" * 255, False),
        ("a" * 256, True),
        ("\u00e9" * 127, False),
        ("\u00e9" * 128, True),
    ],
    ids=["255-ascii", "256-ascii", "254-bytes", "256-bytes-in-128-characters"],
)
def test_proposal_a_frontmatter_skill_name_above_255_bytes_is_too_long(
    tmp_path: Path, name: str, too_long: bool
) -> None:
    plugin = make_plugin(tmp_path, "plugins/core/p", "p")
    skill_dir = plugin / "skills" / "folder"
    skill_dir.mkdir(parents=True)
    text = f"---\nname: {name}\ndescription: D.\n---\n"
    (skill_dir / SKILL_MD).write_text(text, encoding="utf-8")
    (record,) = discover(tmp_path)
    (skill,) = record.skills
    assert skill.name == name
    assert issue_pairs(record) == ((("name-too-long", "name"),) if too_long else ())
    if too_long:
        assert record.issues[0].path == "plugins/core/p/skills/folder/SKILL.md"


# --- scripts and code components --------------------------------------------------------------


def test_an_executable_file_or_a_scripts_folder_makes_the_plugin_scripted(tmp_path: Path) -> None:
    plain = make_plugin(tmp_path, "plugins/core/plain", "plain")
    tool = make_plugin(tmp_path, "plugins/core/tool", "tool")
    (tool / "run").write_bytes(b"#!/bin/sh\n")
    (tool / "run").chmod(0o755)
    folder = make_plugin(tmp_path, "plugins/core/folder", "folder")
    (folder / "scripts").mkdir()
    (folder / "scripts" / "a.txt").write_text("a")
    assert plain.is_dir()
    records = by_path(discover(tmp_path))
    assert records["plugins/core/plain"].has_scripts is False
    assert records["plugins/core/tool"].has_scripts is True
    assert records["plugins/core/folder"].has_scripts is True


def test_all_ten_code_components_are_found_in_their_stable_order(tmp_path: Path) -> None:
    plugin = make_plugin(
        tmp_path,
        "plugins/core/p",
        "p",
        skills={"s": "Does s."},
        extra={"hooks": {}, "lspServers": {}, "experimental": {"monitors": []}},
    )
    for folder in ("hooks", "bin", "monitors", "workflows", "agents"):
        (plugin / folder).mkdir()
    (plugin / "hooks.json").write_text("{}")
    (plugin / ".lsp.json").write_text("{}")
    (plugin / "agents" / "a.md").write_text("---\nname: a\nhooks:\n  Stop: []\n---\nBody\n")
    (record,) = discover(tmp_path)
    assert record.code_components == CODE_COMPONENT_IDS


def test_frontmatter_hooks_of_a_skill_file_and_an_agent_file_are_seen_each_alone(
    tmp_path: Path,
) -> None:
    in_skill = make_plugin(tmp_path, "plugins/core/in-skill", "in-skill", skills={"s": "Does s."})
    (in_skill / "skills" / "s" / SKILL_MD).write_text(
        "---\nname: s\ndescription: D.\nhooks:\n  Stop: []\n---\n"
    )
    in_agent = make_plugin(tmp_path, "plugins/core/in-agent", "in-agent")
    (in_agent / "agents").mkdir()
    (in_agent / "agents" / "a.md").write_text("---\nhooks:\n  Stop: []\n---\n")
    body_only = make_plugin(tmp_path, "plugins/core/body-only", "body-only", skills={"s": "D."})
    (body_only / "skills" / "s" / SKILL_MD).write_text(
        "---\nname: s\ndescription: D.\n---\nhooks:\n"
    )
    records = by_path(discover(tmp_path))
    assert records["plugins/core/in-skill"].code_components == ("frontmatter-hooks",)
    assert records["plugins/core/in-agent"].code_components == ("frontmatter-hooks",)
    assert records["plugins/core/body-only"].code_components == ()


# --- an independent walker agrees on 200 generated plugins -------------------------------------

GENERATED_PLUGINS: Final = 200


def build_generated_tree(root: Path) -> None:
    for index in range(GENERATED_PLUGINS):
        name = f"gen-{index:03d}"
        place = ("always-on", "core", f"domain/area-{index % 5}")[index % 3]
        skills = {f"skill-{k}": f"Does thing {index} number {k}." for k in range(1 + index % 3)}
        make_plugin(
            root, f"plugins/{place}/{name}", name, version=f"{index % 4}.{index}.0", skills=skills
        )


def walk_expected(root: Path) -> list[tuple[object, ...]]:
    """The expected records, from os.walk, the json module and the second folder hash."""
    found: list[tuple[object, ...]] = []
    for folder, _dirnames, _filenames in os.walk(root / "plugins", followlinks=False):
        path = Path(folder)
        if not (path / MANIFEST_REL).is_file():
            continue
        meta = json.loads((path / MANIFEST_REL).read_text(encoding="utf-8"))
        skills_dir = path / "skills"
        skills = tuple(
            (child.name, "sha256:" + adrhash.folder_hash(child))
            for child in sorted(skills_dir.iterdir())
            if child.is_dir()
        )
        rel = path.relative_to(root).as_posix()
        found.append(
            (rel, meta["name"], meta["version"], "sha256:" + adrhash.folder_hash(path), skills)
        )
    return sorted(found)


def test_an_independent_walker_agrees_on_a_generated_tree_of_200_plugins(tmp_path: Path) -> None:
    build_generated_tree(tmp_path)
    records = discover(tmp_path)
    actual = [
        (
            r.path,
            r.name,
            r.version,
            r.content_hash,
            tuple((s.path.rsplit("/", 1)[1], s.content_hash) for s in r.skills),
        )
        for r in records
    ]
    assert len(records) == GENERATED_PLUGINS
    assert actual == walk_expected(tmp_path)
    assert all(record.issues == () for record in records)
