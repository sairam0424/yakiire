"""lock.json (S03 step 9, spec 4.2): exact shape, deterministic bytes, refusals, atomic write."""

import copy
import json
import os
import random
import stat
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from tests.install.skillstore.persist_helpers import (
    A64,
    B64,
    BASIC_ROWS,
    C64,
    D64,
    E64,
    NATIVE_SKILLS,
    SCOPE,
    STAMP,
    native_skills,
    row,
)
from tests.install.skillstore.write_helpers import deadline
from tests.install.support import fixtures
from yakiire.core.canonical_json import canonical_sha256
from yakiire.install.errors import InstallError
from yakiire.install.lockfile import (
    LOCK_MAX_BYTES,
    LOCK_VERSION,
    LockAgent,
    LockEntry,
    LockFile,
    LockMarketplace,
    lock_from_bytes,
    lock_from_installs,
    lock_path,
    lock_to_bytes,
    read_lock,
    write_lock,
)

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SAMPLE = {
    "lockVersion": 1,
    "generatedAt": STAMP,
    "marketplaces": {"acme": {"url": "https://git.example.com/acme/skills.git", "sha": "b" * 40}},
    "entries": [
        {
            "kind": "plugin",
            "name": "core-pr",
            "marketplace": "acme",
            "version": "1.4.0",
            "sourceSha256": A64,
            "agents": {
                "claude-code": {"mode": "native"},
                "codex": {"mode": "skills-dir", "installedSha256": B64},
            },
            "skills": ["pr-review"],
        }
    ],
}


def sample_lock(generated_at: Any = STAMP) -> LockFile:
    entry = LockEntry(
        kind="plugin",
        name="core-pr",
        marketplace="acme",
        version="1.4.0",
        source_sha256=A64,
        agents={"claude-code": LockAgent("native"), "codex": LockAgent("skills-dir", B64)},
        skills=("pr-review",),
    )
    market = {"acme": LockMarketplace("https://git.example.com/acme/skills.git", "b" * 40)}
    return LockFile(generated_at=generated_at, marketplaces=market, entries=(entry,))


def bad(**changes: Any) -> Any:
    document: Any = copy.deepcopy(SAMPLE)
    for path, value in changes.items():
        target: Any = document
        *head, last = path.split("__")
        for part in head:
            target = target[0] if part == "0" else target[part]
        target[last] = value
    return document


def test_lock_bytes_match_the_spec_sample_exactly() -> None:
    assert json.loads(lock_to_bytes(sample_lock())) == SAMPLE
    assert LOCK_VERSION == 1


def test_lock_bytes_are_sorted_and_end_with_a_newline() -> None:
    data = lock_to_bytes(sample_lock()).decode()
    assert data.endswith("}\n") and data.index('"entries"') < data.index(
        '"generatedAt"'
    ) < data.index('"lockVersion"')


def test_lock_bytes_do_not_depend_on_the_insertion_order() -> None:
    entries = [
        LockEntry(
            "skill",
            name,
            "acme",
            "1.0.0",
            A64,
            {"codex": LockAgent("skills-dir", B64), "claude-code": LockAgent("skills-dir", C64)},
            (),
        )
        for name in ("zeta", "alpha", "mid")
    ]
    reference = lock_to_bytes(
        LockFile(STAMP, {"acme": LockMarketplace("u", "b" * 40)}, tuple(entries))
    )
    generator = random.Random(7)
    for _ in range(6):
        shuffled = list(entries)
        generator.shuffle(shuffled)
        assert (
            lock_to_bytes(
                LockFile(STAMP, {"acme": LockMarketplace("u", "b" * 40)}, tuple(shuffled))
            )
            == reference
        )
    assert [e["name"] for e in json.loads(reference)["entries"]] == ["alpha", "mid", "zeta"]


def test_lock_skills_are_sorted_and_always_present() -> None:
    plain = LockEntry("skill", "s", "acme", "1", A64, {}, ())
    plug = LockEntry("plugin", "p", "acme", "1", A64, {}, ("z", "a"))
    dumped = json.loads(lock_to_bytes(LockFile(STAMP, {}, (plain, plug))))["entries"]
    by_name = {e["name"]: e["skills"] for e in dumped}
    assert by_name == {"s": [], "p": ["a", "z"]}


def test_lock_round_trips_through_bytes() -> None:
    lock = sample_lock()
    assert lock_from_bytes(lock_to_bytes(lock)) == lock


def test_lock_native_agent_carries_no_installed_hash_and_others_do() -> None:
    parsed = lock_from_bytes(lock_to_bytes(sample_lock()))
    agents = parsed.entries[0].agents
    assert (
        agents["claude-code"].installed_sha256 is None and agents["codex"].installed_sha256 == B64
    )


@pytest.mark.parametrize("version", [2, 0, "1", True, 1.5, None])
def test_lock_unknown_lock_version_is_refused(version: Any) -> None:
    with pytest.raises(InstallError) as caught:
        lock_from_bytes(json.dumps(bad(lockVersion=version)).encode())
    assert (
        caught.value.code == "E_CONFIG_PARSE"
        and caught.value.details["reason"] == "lock_version_unknown"
    )


def test_lock_missing_lock_version_is_refused_as_unknown() -> None:
    document = bad()
    del document["lockVersion"]
    with pytest.raises(InstallError) as caught:
        lock_from_bytes(json.dumps(document).encode())
    assert caught.value.details["reason"] == "lock_version_unknown"


@pytest.mark.parametrize("raw", [b"", b"{", b"[1]", b"null", b"\xff\xfe"])
def test_lock_unparseable_bytes_are_refused(raw: Any) -> None:
    with pytest.raises(InstallError) as caught:
        lock_from_bytes(raw)
    assert (
        caught.value.code == "E_CONFIG_PARSE" and caught.value.details["reason"] == "invalid_json"
    )


@pytest.mark.parametrize(
    "document",
    [
        bad(extra=1),
        bad(generatedAt="yesterday"),
        bad(marketplaces__acme__sha="b" * 39),
        bad(marketplaces__acme__url=5),
        bad(entries__0__extra=1),
        bad(entries__0__kind="tool"),
        bad(entries__0__sourceSha256="sha256:" + A64),
        bad(entries__0__sourceSha256=A64.upper()),
        bad(entries__0__version=1),
        bad(entries__0__skills="pr-review"),
        bad(entries__0__agents__vscode={"mode": "native"}),
        bad(entries__0__agents__codex={"mode": "hardlink"}),
        bad(entries__0__agents__codex={"mode": "skills-dir", "installedSha256": "x"}),
        bad(entries__0__agents__codex={"mode": "skills-dir", "extra": 1}),
        bad(entries="no"),
    ],
)
def test_lock_wrong_shape_is_refused(document: Any) -> None:
    with pytest.raises(InstallError) as caught:
        lock_from_bytes(json.dumps(document).encode())
    assert (
        caught.value.code == "E_CONFIG_PARSE" and caught.value.details["reason"] == "invalid_lock"
    )


def test_lock_locations_follow_the_scope() -> None:
    assert lock_path("user", SCOPE, Path("/h/yh")) == Path("/h/yh/lock.json")
    assert lock_path("project", Path("/repo"), Path("/h/yh")) == Path("/repo/.yakiire/lock.json")


def test_lock_read_of_a_missing_file_is_none(tmp_path: Path) -> None:
    assert read_lock(tmp_path / "lock.json") is None


def test_lock_write_creates_a_private_file_and_directory(tmp_path: Path) -> None:
    path = tmp_path / "repo" / ".yakiire" / "lock.json"
    assert write_lock(path, sample_lock()) is True
    assert path.read_bytes() == lock_to_bytes(sample_lock())
    assert (
        stat.S_IMODE(path.stat().st_mode) == 0o600
        and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    )
    assert read_lock(path) == sample_lock()


def test_lock_write_of_the_same_content_with_a_new_timestamp_does_not_rewrite(
    tmp_path: Path,
) -> None:
    path = tmp_path / "lock.json"
    write_lock(path, sample_lock())
    before = path.stat()
    assert write_lock(path, sample_lock("2027-01-01T00:00:00.000Z")) is False
    after = path.stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert json.loads(path.read_text())["generatedAt"] == STAMP


def test_lock_write_of_changed_content_replaces_the_file(tmp_path: Path) -> None:
    path = tmp_path / "lock.json"
    write_lock(path, sample_lock())
    changed = LockFile(STAMP, sample_lock().marketplaces, ())
    assert write_lock(path, changed) is True and read_lock(path) == changed


@pytest.mark.parametrize(
    "content",
    [json.dumps(bad(lockVersion=2)).encode(), b"{ not json", b"[]"],
)
def test_lock_write_refuses_an_unreadable_or_future_lock_and_never_rewrites_it(
    tmp_path: Path, content: Any
) -> None:
    path = tmp_path / "lock.json"
    path.write_bytes(content)
    before = path.stat()
    with pytest.raises(InstallError) as caught:
        write_lock(path, sample_lock())
    assert caught.value.code == "E_CONFIG_PARSE"
    after = path.stat()
    assert path.read_bytes() == content and (after.st_ino, after.st_mtime_ns) == (
        before.st_ino,
        before.st_mtime_ns,
    )


def test_lock_write_refuses_an_oversize_lock_file(tmp_path: Path) -> None:
    path = tmp_path / "lock.json"
    with path.open("wb") as handle:
        handle.truncate(LOCK_MAX_BYTES + 1)
    with pytest.raises(InstallError) as caught:
        write_lock(path, sample_lock())
    assert caught.value.code == "E_CONFIG_PARSE" and caught.value.details["reason"] == "too_large"


FOUR_MIB = 4 * 1024 * 1024  # a literal, so the tests pin the size instead of reading the code's


def sparse_file(path: Path, size: int) -> Path:
    with path.open("wb") as handle:
        handle.truncate(size)
    return path


def test_lock_cap_on_an_untrusted_lock_file_is_four_mebibytes() -> None:
    assert LOCK_MAX_BYTES == FOUR_MIB


@pytest.mark.parametrize(
    "action",
    [read_lock, lambda path: write_lock(path, sample_lock())],
    ids=["read", "write"],
)
def test_lock_a_file_one_byte_over_four_mebibytes_is_too_large(tmp_path: Path, action: Any) -> None:
    path = sparse_file(tmp_path / "lock.json", FOUR_MIB + 1)
    with pytest.raises(InstallError) as caught:
        action(path)
    assert caught.value.code == "E_CONFIG_PARSE" and caught.value.details["reason"] == "too_large"


def test_lock_a_file_of_exactly_four_mebibytes_passes_the_size_check(tmp_path: Path) -> None:
    path = sparse_file(tmp_path / "lock.json", FOUR_MIB)
    with pytest.raises(InstallError) as caught:
        read_lock(path)
    assert caught.value.code == "E_CONFIG_PARSE" and caught.value.details["reason"] == "not_text"


def test_lock_symlink_at_lock_json_is_never_followed(tmp_path: Path) -> None:
    decoy = tmp_path / "decoy"
    decoy.write_text("keep")
    path = tmp_path / "lock.json"
    path.symlink_to(decoy)
    with pytest.raises(InstallError) as caught:
        write_lock(path, sample_lock())
    assert caught.value.code == "E_PATH_ESCAPE" and decoy.read_text() == "keep"
    with pytest.raises(InstallError):
        read_lock(path)


def test_lock_pipe_at_lock_json_gives_a_typed_error_not_a_hang(tmp_path: Path) -> None:
    path = tmp_path / "lock.json"
    os.mkfifo(path)
    with deadline(10), pytest.raises(InstallError) as caught:
        write_lock(path, sample_lock())
    assert caught.value.code == "E_PATH_ESCAPE"


def test_lock_symlinked_parent_directory_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / ".yakiire").symlink_to(outside)
    with pytest.raises(InstallError) as caught:
        write_lock(tmp_path / ".yakiire" / "lock.json", sample_lock())
    assert caught.value.code == "E_PATH_ESCAPE" and list(outside.iterdir()) == []


def test_lock_loose_parent_directory_is_tightened(tmp_path: Path) -> None:
    parent = tmp_path / ".yakiire"
    parent.mkdir(mode=0o755)
    os.chmod(parent, 0o755)
    write_lock(parent / "lock.json", sample_lock())
    assert stat.S_IMODE(parent.stat().st_mode) == 0o700


# --- building a lock from ins_install rows -------------------------------------------------------

MARKETS = {"acme": LockMarketplace("https://git.example.com/acme/skills.git", "b" * 40)}


def built(rows: Any = BASIC_ROWS, **extra: Any) -> Any:
    return lock_from_installs(
        rows, marketplaces=MARKETS, generated_at=STAMP, native_skills=native_skills, **extra
    )


def test_lock_from_installs_makes_one_entry_per_item_sorted() -> None:
    lock = built()
    assert [(e.kind, e.name) for e in lock.entries] == [
        ("plugin", "acme-tools"),
        ("plugin", "core-pr"),
        ("skill", "lint-md"),
        ("skill", "slugify"),
    ]
    assert lock.generated_at == STAMP and lock.marketplaces == MARKETS


def test_lock_from_installs_bare_skill_entry_has_both_agents_and_the_installed_hash() -> None:
    entry = built().entries[3]
    assert entry.source_sha256 == A64 and entry.skills == ()
    assert entry.agents == {
        "claude-code": LockAgent("symlink", D64),
        "codex": LockAgent("skills-dir", D64),
    }


def test_lock_from_installs_native_plugin_has_no_installed_hash_and_lists_its_skills() -> None:
    entry = built().entries[1]
    assert entry.source_sha256 == E64 and entry.skills == tuple(NATIVE_SKILLS)
    assert entry.agents == {"claude-code": LockAgent("native", None)}


def test_lock_from_installs_flattened_plugin_derives_a_stable_source_hash() -> None:
    derived = canonical_sha256([["review", B64]])
    entry = built().entries[0]
    assert entry.source_sha256 == derived and entry.skills == ("review",)
    assert entry.agents == {"codex": LockAgent("skills-dir", C64)}


def test_lock_from_installs_prefers_the_plugin_source_hash_the_caller_knows() -> None:
    entry = built(plugin_sources={("acme", "acme-tools"): F_SHA}).entries[0]
    assert entry.source_sha256 == F_SHA


F_SHA = "f" * 64


def test_lock_from_installs_skips_removed_rows() -> None:
    removed = [r for r in BASIC_ROWS if r.status == "removed"]
    assert built(removed).entries == ()


def test_lock_from_installs_is_independent_of_the_row_order() -> None:
    assert lock_to_bytes(built(list(reversed(BASIC_ROWS)))) == lock_to_bytes(built())


def test_lock_from_installs_row_with_a_foreign_marketplace_keeps_its_own_entry() -> None:
    lock = built([row(marketplace="other")])
    assert lock.entries[0].marketplace == "other"


# --- fix round: pins found missing by the independent mutation sweep --------------------------


def test_lock_parent_directory_owned_by_someone_else_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = tmp_path / ".yakiire"
    parent.mkdir(mode=0o700)
    stranger = os.geteuid() + 1
    with monkeypatch.context() as patch, pytest.raises(InstallError) as caught:
        patch.setattr(os, "geteuid", lambda: stranger)
        write_lock(parent / "lock.json", sample_lock())
    assert caught.value.code == "E_PATH_ESCAPE"
    assert not (parent / "lock.json").exists()


OLD_STAMP = "2026-11-10T00:00:00.000Z"
NEW_STAMP = "2026-11-11T00:00:00.000Z"
LINK_DEST = SCOPE / ".claude" / "skills" / "slugify"


def disagreeing_skill_rows() -> tuple[Any, Any]:
    old = row(id="ID1", version="1.0.0", source_sha256=A64, updated_at=OLD_STAMP)
    new = row(
        id="ID2",
        agent="claude-code",
        mode="symlink",
        target_path=LINK_DEST,
        version="2.0.0",
        source_sha256=B64,
        updated_at=NEW_STAMP,
    )
    return old, new


@pytest.mark.parametrize("newest_first", [False, True])
def test_lock_from_installs_the_newest_skill_row_decides_version_and_source_hash(
    newest_first: bool,
) -> None:
    old, new = disagreeing_skill_rows()
    entry = built([new, old] if newest_first else [old, new]).entries[0]
    assert (entry.version, entry.source_sha256) == ("2.0.0", B64)


@pytest.mark.parametrize("newest_first", [False, True])
def test_lock_from_installs_the_newest_flattened_plugin_row_decides_the_version(
    newest_first: bool,
) -> None:
    common = {"kind": "plugin", "plugin": "acme-tools"}
    old = row(
        id="ID1",
        skill="a",
        target_path=SCOPE / "a",
        version="1.0.0",
        updated_at=OLD_STAMP,
        **common,
    )
    new = row(
        id="ID2",
        skill="b",
        target_path=SCOPE / "b",
        version="2.0.0",
        updated_at=NEW_STAMP,
        **common,
    )
    entry = built([new, old] if newest_first else [old, new]).entries[0]
    assert (entry.name, entry.version, entry.skills) == ("acme-tools", "2.0.0", ("a", "b"))


@pytest.mark.parametrize("larger_id_first", [False, True])
def test_lock_from_installs_equal_updated_at_is_broken_by_the_larger_row_id(
    larger_id_first: bool,
) -> None:
    old, new = disagreeing_skill_rows()
    tied = [replace(old, updated_at=NEW_STAMP), new]
    entry = built(list(reversed(tied)) if larger_id_first else tied).entries[0]
    assert (entry.version, entry.source_sha256) == ("2.0.0", B64)


MISSING_KEYS = [
    ("generatedAt",),
    ("marketplaces",),
    ("entries",),
    ("marketplaces", "acme", "url"),
    ("marketplaces", "acme", "sha"),
    ("entries", 0, "kind"),
    ("entries", 0, "name"),
    ("entries", 0, "marketplace"),
    ("entries", 0, "version"),
    ("entries", 0, "sourceSha256"),
    ("entries", 0, "agents"),
    ("entries", 0, "skills"),
]


@pytest.mark.parametrize("path", MISSING_KEYS, ids=lambda p: "/".join(str(x) for x in p))
def test_lock_a_document_that_omits_a_required_key_is_refused_with_the_typed_error(
    path: Any,
) -> None:
    document: Any = copy.deepcopy(SAMPLE)
    target: Any = document
    for part in path[:-1]:
        target = target[part]
    del target[path[-1]]
    with pytest.raises(InstallError) as caught:
        lock_from_bytes(json.dumps(document).encode())
    assert (
        caught.value.code == "E_CONFIG_PARSE" and caught.value.details["reason"] == "invalid_lock"
    )
