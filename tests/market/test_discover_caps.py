"""Discovery limits: the budget given to the hasher, lowered config limits and the real caps.

`discover_plugins` gives `cfg.limits.max_plugin_bytes` to the hasher as `budget_bytes` for the
plugin and for each skill folder, so the hasher refuses from the sizes in its listing before it
reads a file (kind `hash-refused`). After a manifest comes back, a lowered `max_files` (more files
than it) or `max_file_bytes` (a file larger than it) is a `limit-exceeded` issue with the detail of
that limit, and the folder has no content hash. A limit equal to the count or the size is met.

The hasher's own caps (10,000 files, 20 MiB a file, 100 MiB a tree) are exercised on real trees:
sparse files are made with `os.truncate`, so nothing is written to the disk, and a file that is
larger than the cap is made unreadable (mode 0) to show that the refusal comes from its size in the
listing and not from a read. Tests that judge a manifest the disk does not match use a fake hasher,
so a limit read from the disk instead of the manifest is seen. No constant of `core.folderhash` is
patched.

Tests whose expected value is a choice of this unit (both details when both limits are over, the
folder losing its hash, a limit that is met) carry `proposal` in their name.

Mutation check: a budget that is not passed (or is None, or is a constant), `>=` for `>` on the
file count, a size limit taken from the disk and not from the manifest, and a `limit-exceeded`
issue that leaves the hash set each turn the tests named after them red.
"""

import json
import os
import tempfile
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from tests.market import oracles
from tests.market.support import adrhash, fixtures
from tests.market.support.fakes import FakeHasher, FakeInspector, FakeScanner, manifest_of
from yakiire.core.folderhash import (
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_BYTES,
    FileDigest,
    TreeManifest,
)
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.models import PluginRecord
from yakiire.market.ports import Ports

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PLUGIN: Final = "plugins/core/p"
MANIFEST_REL: Final = ".claude-plugin/plugin.json"
SKILL_MD: Final = "SKILL.md"
TWENTY_MIB: Final = 20 * 1024 * 1024
HUNDRED_MIB: Final = 100 * 1024 * 1024
NAME_ALPHABET: Final = "aé世😀"  # one, two, three and four bytes in UTF-8
NAME_MAX_BYTES: Final = 255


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


def with_limits(**changes: int) -> MarketConfig:
    """The default configuration with some limits replaced."""
    return replace(DEFAULT_CONFIG, limits=replace(DEFAULT_CONFIG.limits, **changes))


def discover(root: Path, cfg: MarketConfig = DEFAULT_CONFIG) -> tuple[PluginRecord, ...]:
    return discover_plugins(root, cfg, real_ports())


def triples(record: PluginRecord) -> tuple[tuple[str, str, str], ...]:
    return tuple((issue.path, issue.kind, issue.detail) for issue in record.issues)


def make_plugin(root: Path, name: str = "p", *, skills: tuple[str, ...] = ()) -> Path:
    """The plugin `plugins/core/p` with a manifest and one SKILL.md per name in `skills`."""
    base = root.joinpath(*PLUGIN.split("/"))
    (base / ".claude-plugin").mkdir(parents=True)
    manifest = f'{{"name": "{name}", "version": "1.0.0", "description": "The {name} plugin."}}'
    (base / MANIFEST_REL).write_text(manifest, encoding="utf-8")
    for skill in skills:
        folder = base / "skills" / skill
        folder.mkdir(parents=True)
        text = f"---\nname: {skill}\ndescription: Does {skill}.\n---\nBody of {skill}.\n"
        (folder / SKILL_MD).write_text(text, encoding="utf-8")
    return base


def sparse_file(path: Path, size: int) -> None:
    """A file of `size` bytes that takes no disk space."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.truncate(path, size)


def file_sizes(folder: Path) -> list[int]:
    """The sizes of the regular files under `folder`, counted without the code under test."""
    return [
        (Path(where) / name).stat().st_size
        for where, _dirs, names in os.walk(folder)
        for name in names
    ]


def digest(rel: str, size: int) -> FileDigest:
    return FileDigest(rel=rel, size=size, executable=False, sha256="0" * 64)


def manifest_with_sizes(*sizes: int) -> TreeManifest:
    """A manifest that claims files of these sizes, whatever is on the disk."""
    files = tuple(digest(f"f{index}", size) for index, size in enumerate(sizes))
    return TreeManifest(
        files=files, symlinks=(), special=(), total_bytes=sum(sizes), folder_hash="0" * 64
    )


# --- the defaults ---------------------------------------------------------------------------------


def test_the_default_limits_are_the_hasher_caps() -> None:
    limits = DEFAULT_CONFIG.limits
    assert (limits.max_files, limits.max_file_bytes, limits.max_plugin_bytes) == (
        MAX_FILES,
        MAX_FILE_BYTES,
        MAX_TOTAL_BYTES,
    )


def test_limits_at_their_defaults_accept_market_min() -> None:
    records = discover(oracles.FIXTURE_ROOT)
    assert [record.issues for record in records] == [(), ()]
    hashes = {record.name: record.content_hash for record in records}
    assert hashes == oracles.PLUGIN_HASHES_PREFIXED
    skills = [skill for record in records for skill in record.skills]
    assert skills
    assert all(skill.content_hash is not None for skill in skills)


# --- the budget given to the hasher --------------------------------------------------------------


@pytest.mark.parametrize("budget", [DEFAULT_CONFIG.limits.max_plugin_bytes, 12_345, 1])
def test_the_plugin_and_every_skill_get_max_plugin_bytes_as_the_budget(
    tmp_path: Path, budget: int
) -> None:
    plugin = make_plugin(tmp_path, skills=("a", "b"))
    answers = {
        plugin: manifest_of({"x": b"1"}),
        plugin / "skills" / "a": manifest_of({SKILL_MD: b"a"}),
        plugin / "skills" / "b": manifest_of({SKILL_MD: b"b"}),
    }
    hasher = FakeHasher(answers)
    ports = replace(real_ports(), hasher=hasher)
    (record,) = discover_plugins(tmp_path, with_limits(max_plugin_bytes=budget), ports)
    assert hasher.budgets == [budget, budget, budget]
    assert record.issues == ()


def test_a_config_lowering_max_plugin_bytes_refuses_a_2_kib_plugin_through_the_budget(
    tmp_path: Path,
) -> None:
    plugin = make_plugin(tmp_path, skills=("s",))
    (plugin / "blob.bin").write_bytes(b"x" * 2048)
    (record,) = discover(tmp_path, with_limits(max_plugin_bytes=1024))
    assert triples(record) == ((PLUGIN, "hash-refused", "hash_budget_exhausted"),)
    assert record.content_hash is None
    (skill,) = record.skills
    assert skill.content_hash is not None
    (kept,) = discover(tmp_path)
    assert kept.issues == ()
    assert kept.content_hash == "sha256:" + adrhash.folder_hash(plugin)


@pytest.mark.parametrize(("delta", "refused"), [(0, False), (-1, True)])
def test_the_budget_is_met_at_the_size_of_the_tree_and_refused_one_byte_below(
    tmp_path: Path, delta: int, refused: bool
) -> None:
    plugin = make_plugin(tmp_path, skills=("s",))
    (plugin / "blob.bin").write_bytes(b"x" * 700)
    total = sum(file_sizes(plugin))
    (record,) = discover(tmp_path, with_limits(max_plugin_bytes=total + delta))
    expected = ((PLUGIN, "hash-refused", "hash_budget_exhausted"),) if refused else ()
    assert triples(record) == expected
    assert (record.content_hash is None) is refused


# --- lowered max_files and max_file_bytes ---------------------------------------------------------


def test_a_config_lowering_max_files_to_2_and_max_file_bytes_to_10_yields_limit_exceeded(
    tmp_path: Path,
) -> None:
    plugin = make_plugin(tmp_path, skills=("s",))
    (plugin / "extra.txt").write_bytes(b"x" * 11)
    assert len(file_sizes(plugin)) == 3
    (record,) = discover(tmp_path, with_limits(max_files=2, max_file_bytes=10))
    assert triples(record) == (
        (PLUGIN, "limit-exceeded", "max_file_bytes"),
        (PLUGIN, "limit-exceeded", "max_files"),
        (f"{PLUGIN}/skills/s", "limit-exceeded", "max_file_bytes"),
    )
    assert record.content_hash is None
    (skill,) = record.skills
    assert skill.content_hash is None


@pytest.mark.parametrize(("delta", "exceeded"), [(0, False), (-1, True)])
def test_max_files_is_met_at_the_count_and_exceeded_one_file_above_it(
    tmp_path: Path, delta: int, exceeded: bool
) -> None:
    plugin = make_plugin(tmp_path, skills=("s",))
    (plugin / "extra.txt").write_bytes(b"x")
    count = len(file_sizes(plugin))
    (record,) = discover(tmp_path, with_limits(max_files=count + delta))
    expected = ((PLUGIN, "limit-exceeded", "max_files"),) if exceeded else ()
    assert triples(record) == expected
    assert (record.content_hash is None) is exceeded


@pytest.mark.parametrize(("delta", "exceeded"), [(0, False), (-1, True)])
def test_max_file_bytes_is_met_at_the_largest_file_and_exceeded_one_byte_below(
    tmp_path: Path, delta: int, exceeded: bool
) -> None:
    plugin = make_plugin(tmp_path, skills=("s",))
    (plugin / "big.txt").write_bytes(b"x" * 300)
    largest = max(file_sizes(plugin))
    assert largest == 300
    (record,) = discover(tmp_path, with_limits(max_file_bytes=largest + delta))
    expected = ((PLUGIN, "limit-exceeded", "max_file_bytes"),) if exceeded else ()
    assert triples(record) == expected
    assert (record.content_hash is None) is exceeded


def test_proposal_each_folder_is_judged_on_its_own_files(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path, skills=("s",))
    skill_files = len(file_sizes(plugin / "skills" / "s"))
    assert len(file_sizes(plugin)) == skill_files + 1
    (record,) = discover(tmp_path, with_limits(max_files=skill_files))
    assert triples(record) == ((PLUGIN, "limit-exceeded", "max_files"),)
    assert record.content_hash is None
    (skill,) = record.skills
    assert skill.content_hash is not None


@pytest.mark.parametrize(
    ("sizes", "limits", "details"),
    [
        ((5, 50, 7), {"max_files": 2}, ["max_files"]),
        ((5, 50, 7), {"max_files": 3}, []),
        ((5, 50, 7), {"max_file_bytes": 49}, ["max_file_bytes"]),
        ((5, 50, 7), {"max_file_bytes": 50}, []),
        ((5, 50, 7), {"max_files": 1, "max_file_bytes": 4}, ["max_file_bytes", "max_files"]),
    ],
    ids=["count-over", "count-met", "size-over", "size-met", "both-over"],
)
def test_the_limits_are_judged_on_the_manifest_and_not_on_the_disk(
    tmp_path: Path, sizes: tuple[int, ...], limits: dict[str, int], details: list[str]
) -> None:
    plugin = make_plugin(tmp_path)
    assert len(file_sizes(plugin)) == 1
    hasher = FakeHasher({plugin: manifest_with_sizes(*sizes)})
    ports = replace(real_ports(), hasher=hasher)
    (record,) = discover_plugins(tmp_path, with_limits(**limits), ports)
    assert [issue.detail for issue in record.issues] == details
    assert all(issue.kind == "limit-exceeded" and issue.path == PLUGIN for issue in record.issues)
    assert (record.content_hash is None) is bool(details)


def test_proposal_a_folder_over_a_limit_has_no_hash_links_or_specials(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path)
    answer = TreeManifest(
        files=(digest("a", 5), digest("b", 5)),
        symlinks=("l",),
        special=("fifo",),
        total_bytes=10,
        folder_hash="ab" * 32,
    )
    ports = replace(real_ports(), hasher=FakeHasher({plugin: answer}))
    (record,) = discover_plugins(tmp_path, with_limits(max_files=1), ports)
    assert record.content_hash is None
    assert (record.symlinks, record.special) == ((), ())
    assert triples(record) == ((PLUGIN, "limit-exceeded", "max_files"),)


# --- the real caps of the hasher ------------------------------------------------------------------


def test_a_tree_of_10001_small_files_is_refused_and_one_of_10000_is_not(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path)
    fill = plugin / "fill"
    fill.mkdir()
    for index in range(MAX_FILES - 1):
        os.close(os.open(fill / f"f{index}", os.O_CREAT | os.O_WRONLY))
    assert len(file_sizes(plugin)) == MAX_FILES
    (kept,) = discover(tmp_path)
    assert kept.issues == ()
    assert kept.content_hash == "sha256:" + adrhash.folder_hash(plugin)
    (fill / "one-more").touch()
    assert len(file_sizes(plugin)) == MAX_FILES + 1
    (refused,) = discover(tmp_path)
    assert triples(refused) == ((PLUGIN, "hash-refused", "too_many_files"),)
    assert refused.content_hash is None


def test_a_sparse_file_of_20_mib_plus_one_is_refused_without_being_read(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path)
    blob = plugin / "blob.bin"
    sparse_file(blob, TWENTY_MIB + 1)
    blob.chmod(0)
    (record,) = discover(tmp_path)
    # A read would have failed on the mode and said `unreadable_member`.
    assert triples(record) == ((PLUGIN, "hash-refused", "file_too_large"),)
    assert record.content_hash is None


def test_a_sparse_file_of_exactly_20_mib_is_accepted(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path)
    sparse_file(plugin / "blob.bin", TWENTY_MIB)
    (record,) = discover(tmp_path)
    assert record.issues == ()
    assert record.content_hash is not None
    assert record.content_hash.startswith("sha256:")


def test_six_sparse_files_of_20_mib_are_refused_as_a_tree_over_100_mib(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path)
    for index in range(6):
        sparse_file(plugin / "blobs" / f"b{index}.bin", TWENTY_MIB)
    assert sum(file_sizes(plugin)) > 120 * 1024 * 1024
    (record,) = discover(tmp_path)
    assert triples(record) == ((PLUGIN, "hash-refused", "tree_too_large"),)
    assert record.content_hash is None


def test_a_tree_of_exactly_100_mib_is_accepted_and_one_byte_more_is_refused(
    tmp_path: Path,
) -> None:
    plugin = make_plugin(tmp_path)
    manifest_bytes = (plugin / MANIFEST_REL).stat().st_size
    for index in range(4):
        sparse_file(plugin / "blobs" / f"b{index}.bin", TWENTY_MIB)
    last = plugin / "blobs" / "last.bin"
    sparse_file(last, TWENTY_MIB - manifest_bytes)
    assert sum(file_sizes(plugin)) == HUNDRED_MIB
    (kept,) = discover(tmp_path)
    assert kept.issues == ()
    assert kept.content_hash is not None
    os.truncate(last, TWENTY_MIB - manifest_bytes + 1)
    (refused,) = discover(tmp_path)
    assert triples(refused) == ((PLUGIN, "hash-refused", "tree_too_large"),)


# --- names ----------------------------------------------------------------------------------------


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@example("a" * NAME_MAX_BYTES)
@example("a" * (NAME_MAX_BYTES + 1))
@given(st.text(alphabet=NAME_ALPHABET, min_size=1, max_size=300))
def test_a_manifest_name_is_too_long_exactly_above_255_utf8_bytes(name: str) -> None:
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        plugin = root.joinpath(*PLUGIN.split("/"))
        (plugin / ".claude-plugin").mkdir(parents=True)
        (plugin / MANIFEST_REL).write_text(json.dumps({"name": name}), encoding="utf-8")
        (record,) = discover(root)
    too_long = len(name.encode("utf-8")) > NAME_MAX_BYTES
    expected = ((f"{PLUGIN}/{MANIFEST_REL}", "name-too-long", "name"),) if too_long else ()
    assert triples(record) == expected


def test_folder_names_of_255_bytes_are_not_too_long(tmp_path: Path) -> None:
    folder = "p" * NAME_MAX_BYTES
    skill = "s" * NAME_MAX_BYTES
    base = tmp_path / "plugins" / "core" / folder
    (base / ".claude-plugin").mkdir(parents=True)
    (base / MANIFEST_REL).write_text('{"name": "p", "version": "1.0.0"}', encoding="utf-8")
    skill_dir = base / "skills" / skill
    skill_dir.mkdir(parents=True)
    (skill_dir / SKILL_MD).write_text("---\nname: s\ndescription: Does s.\n---\n", encoding="utf-8")
    (record,) = discover(tmp_path)
    assert (record.dir_name, record.skills[0].path.rsplit("/", 1)[-1]) == (folder, skill)
    assert record.issues == ()


def test_a_256_byte_name_cannot_be_a_folder_and_is_refused_through_the_manifest(
    tmp_path: Path,
) -> None:
    with pytest.raises(OSError):
        (tmp_path / ("p" * (NAME_MAX_BYTES + 1))).mkdir()
    plugin = make_plugin(tmp_path, name="n" * (NAME_MAX_BYTES + 1))
    assert plugin.is_dir()
    (record,) = discover(tmp_path)
    assert triples(record) == ((f"{PLUGIN}/{MANIFEST_REL}", "name-too-long", "name"),)
