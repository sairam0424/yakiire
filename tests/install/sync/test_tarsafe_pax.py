"""PAX headers, data layout and entry counts of the tar extractor (S03 5.8, W10-F3).

Security review finding 4: tarfile lays a global PAX header over every member after it, and it does
so after its own offset arithmetic, so a global `size` of -1000000000 reached the byte budget as a
credit and an inflated one made a file read the headers of its neighbours. Implied folders and deep
paths cost memory but were never counted. Every archive here is built by hand with `tarfile`
(tests/install/support/sync_tars.py), no git, and every refusal must leave the arena untouched.

Mutation check (mutants of tarsafe.py, each turns a named test red): drop the size < 0 refusal;
drop the global-header refusal; look for a global header only before the first member; drop the
comment length cap; drop the record caps; drop the data-overlap check; drop the end-of-archive
overlap check; count only members against the entry cap; drop the depth cap.
"""

import tarfile
import tracemalloc
from pathlib import Path

import pytest

from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.sync_tars import (
    DEFAULT_CAPS,
    FIRST_NAME,
    STAGE,
    Arena,
    archive,
    build_arena,
    folder,
    global_between,
    pax_archive,
    pax_global,
    pax_records,
    regular,
    snapshot,
    tree,
)
from yakiire.install.sync.tarsafe import (
    MAX_GLOBAL_COMMENT_CHARS,
    MAX_PATH_DEPTH,
    MAX_PAX_BYTES,
    MAX_PAX_RECORDS,
    TarCaps,
    TarRefused,
    extract_tar,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SHA = "0123456789abcdef0123456789abcdef01234567"
# A PAX record that sets the size of a member without tarfile moving to the next header again.
REALSIZE = "GNU.sparse.realsize"
PEAK_MEMORY_LIMIT = 24 * 1024 * 1024
BIG_CAP_CASE = 1_000


@pytest.fixture
def arena(tmp_path: Path, write_audit: WriteAudit) -> Arena:
    return build_arena(tmp_path, write_audit)


def refusal(arena: Arena, data: bytes, caps: TarCaps = DEFAULT_CAPS) -> TarRefused:
    """The refusal of `data`; the arena must be exactly as it was, not even the stage folder."""
    before = snapshot(arena.base)
    with pytest.raises(TarRefused) as caught:
        extract_tar(data, arena.jail, STAGE, caps)
    assert snapshot(arena.base) == before
    assert not arena.jail.exists(STAGE)
    return caught.value


def extract(arena: Arena, data: bytes, caps: TarCaps = DEFAULT_CAPS) -> int:
    return extract_tar(data, arena.jail, STAGE, caps)


def stored(arena: Arena, name: str) -> bytes:
    return arena.jail.path(f"{STAGE}/{name}").read_bytes()


def records(count: int) -> dict[str, str]:
    return {f"k{index}": "v" for index in range(count)}


def deep_paths(count: int, depth: int) -> dict[str, bytes]:
    """`count` empty files `depth` segments deep that share no folder: each adds `depth` entries."""
    return {
        "/".join([f"p{index}", *(f"s{level}" for level in range(depth - 1))]): b""
        for index in range(count)
    }


# --- global headers --------------------------------------------------------------------------

THREE_FILES = (
    regular(FIRST_NAME),
    regular("a.txt", b"a" * 600),
    regular("b.txt", b"b" * 600),
    regular("c.txt", b"c" * 600),
)
GLOBAL_HEADERS = {
    "negative-size": {"size": "-1000000000"},
    "negative-size-one": {"size": "-1"},
    "inflated-size": {"size": "99999999"},
    "shrunk-size": {"size": "1"},
    "path": {"path": "evil/target.txt"},
    "linkpath": {"linkpath": "/etc"},
    "mtime": {"mtime": "0"},
    "vendor-key": {"SCHILY.xattr.user.k": "v"},
    "comment-and-size": {"comment": SHA, "size": "-5"},
    "comment-and-another-comment": {"comment": SHA, "Comment": SHA},
    "other-key-only": {"Comment": SHA},
    "comment-too-long": {"comment": "c" * (MAX_GLOBAL_COMMENT_CHARS + 1)},
}


@pytest.mark.parametrize("name", sorted(GLOBAL_HEADERS))
def test_a_global_header_other_than_the_git_comment_is_refused(arena: Arena, name: str) -> None:
    data = pax_global(GLOBAL_HEADERS[name], *THREE_FILES)
    # 1800 bytes of files against a cap of 1000: a size taken from the header must not hide it.
    assert refusal(arena, data, TarCaps(max_total_bytes=1000)).reason == "bad_pax"


def test_a_global_header_between_two_members_is_refused(arena: Arena) -> None:
    data = global_between({"size": "-5"}, regular(FIRST_NAME), regular("a.txt", b"x"))
    assert refusal(arena, data).reason == "bad_pax"


def test_the_git_comment_global_header_is_accepted_and_changes_nothing(arena: Arena) -> None:
    long_name = "/".join([f"segment-{index:02d}-long-name" for index in range(7)]) + "/file.txt"
    data = pax_global(
        {"comment": SHA},
        folder("d"),
        regular("d/a.txt", b"hi"),
        regular("b.sh", b"yo", 0o755),
        regular(long_name, b"deep"),
    )
    assert len(long_name) > 100  # tarfile gives this name a local `path` record of its own
    assert extract(arena, data) == 3
    assert stored(arena, "d/a.txt") == b"hi"
    assert stored(arena, "b.sh") == b"yo"
    assert stored(arena, long_name) == b"deep"


def test_a_comment_of_the_longest_allowed_length_is_accepted(arena: Arena) -> None:
    data = pax_global({"comment": "c" * MAX_GLOBAL_COMMENT_CHARS}, regular("a.txt", b"x"))
    assert extract(arena, data) == 1


# --- negative sizes -------------------------------------------------------------------------


def test_a_negative_size_is_refused_before_it_can_open_the_total_budget(arena: Arena) -> None:
    members = [
        regular(FIRST_NAME),
        pax_records("neg.bin", b"x" * 10, {REALSIZE: "-1000000000"}),
        *(regular(name, b"z" * 600) for name in ("a.txt", "b.txt", "c.txt")),
    ]
    caps = TarCaps(max_total_bytes=1000)
    assert refusal(arena, pax_archive(*members), caps).reason == "negative_size"


def test_a_zero_size_file_is_not_a_negative_size(arena: Arena) -> None:
    assert extract(arena, tree({"empty.txt": b""})) == 1
    assert stored(arena, "empty.txt") == b""


# --- records of one member ------------------------------------------------------------------


def test_a_member_with_the_most_records_is_accepted(arena: Arena) -> None:
    data = pax_archive(pax_records("a.txt", b"x", records(MAX_PAX_RECORDS)))
    assert extract(arena, data) == 1
    assert stored(arena, "a.txt") == b"x"


def test_a_member_with_one_record_too_many_is_refused(arena: Arena) -> None:
    data = pax_archive(pax_records("a.txt", b"x", records(MAX_PAX_RECORDS + 1)))
    assert refusal(arena, data).reason == "bad_pax"


def test_records_of_the_most_bytes_are_accepted(arena: Arena) -> None:
    key = "SCHILY.note"
    data = pax_archive(pax_records("a.txt", b"x", {key: "v" * (MAX_PAX_BYTES - len(key))}))
    assert extract(arena, data) == 1


def test_records_of_one_byte_too_many_are_refused(arena: Arena) -> None:
    key = "SCHILY.note"
    data = pax_archive(pax_records("a.txt", b"x", {key: "v" * (MAX_PAX_BYTES - len(key) + 1)}))
    assert refusal(arena, data).reason == "bad_pax"


# --- data ranges never overlap --------------------------------------------------------------


def test_a_size_that_runs_into_the_next_header_is_refused(arena: Arena) -> None:
    data = pax_archive(
        regular(FIRST_NAME),
        pax_records("a.bin", b"x" * 10, {REALSIZE: "1500"}),
        regular("b.bin", b"the secret of b"),
    )
    assert refusal(arena, data).reason == "unreadable"


def test_a_size_that_runs_past_the_last_member_is_refused(arena: Arena) -> None:
    data = pax_archive(regular(FIRST_NAME), pax_records("last.bin", b"x" * 10, {REALSIZE: "600"}))
    assert refusal(arena, data).reason == "unreadable"


def test_a_size_that_ends_inside_its_own_blocks_is_accepted(arena: Arena) -> None:
    data = pax_archive(pax_records("a.bin", b"x" * 10, {REALSIZE: "4"}), regular("b.bin", b"yy"))
    assert extract(arena, data) == 2
    assert stored(arena, "a.bin") == b"xxxx"
    assert stored(arena, "b.bin") == b"yy"


def test_a_folder_that_claims_data_is_refused(arena: Arena) -> None:
    claiming = tarfile.TarInfo("d")
    claiming.type = tarfile.DIRTYPE
    claiming.size = 512
    data = archive(regular(FIRST_NAME), (claiming, b""), regular("d/f.txt", b"x"))
    assert refusal(arena, data).reason == "unreadable"


# --- depth and the entry cap ----------------------------------------------------------------


def test_a_path_of_the_deepest_allowed_depth_is_accepted(arena: Arena) -> None:
    deepest = "/".join(["d"] * (MAX_PATH_DEPTH - 1) + ["f.txt"])
    assert extract(arena, tree({deepest: b"x"})) == 1
    assert stored(arena, deepest) == b"x"


def test_one_segment_more_than_the_deepest_depth_is_refused(arena: Arena) -> None:
    too_deep = "/".join(["d"] * MAX_PATH_DEPTH + ["f.txt"])
    assert refusal(arena, tree({too_deep: b"x"})).reason == "bad_name"


def test_the_entry_cap_counts_the_folders_a_name_implies(arena: Arena) -> None:
    # a, a/b and a/b/c.txt are three entries, though only one of them is a member.
    assert extract(arena, tree({"a/b/c.txt": b"x"}), TarCaps(max_members=3)) == 1


def test_the_entry_cap_refuses_when_the_implied_folders_are_one_too_many(arena: Arena) -> None:
    assert refusal(arena, tree({"a/b/c.txt": b"x"}), TarCaps(max_members=2)).reason == (
        "too_many_members"
    )


def test_a_folder_member_that_was_implied_before_counts_once(arena: Arena) -> None:
    data = archive(regular("a/b/c.txt", b"x"), folder("a"))
    assert extract(arena, data, TarCaps(max_members=3)) == 1


def test_few_members_with_many_distinct_deep_paths_are_refused_by_the_entry_cap(
    arena: Arena,
) -> None:
    caps = TarCaps(max_members=BIG_CAP_CASE)
    data = tree(deep_paths(100, 30))  # 100 members, 3,000 entries
    assert refusal(arena, data, caps).reason == "too_many_members"


# --- the trie keeps the rules of the flat tables --------------------------------------------


@pytest.mark.parametrize(
    ("entries", "reason"),
    [
        ((regular("a/B/c.txt"), regular("a/b/d.txt")), "case_collision"),
        ((regular("a/b/Readme.md"), regular("a/b/README.md")), "case_collision"),
        ((regular("d/caf\u00e9"), regular("d/cafe\u0301")), "case_collision"),
        ((regular("x/y/z"), regular("x/y/z/w")), "duplicate"),
        ((regular("x/y/z/w"), regular("x/y/z")), "duplicate"),
        ((regular("x/y/z"), regular("x/y/z")), "duplicate"),
        ((folder("x/y"), regular("x/y")), "duplicate"),
        ((regular("x/y"), folder("x/y")), "duplicate"),
    ],
)
def test_the_name_rules_hold_below_the_first_folder(
    arena: Arena, entries: tuple[tuple[tarfile.TarInfo, bytes], ...], reason: str
) -> None:
    assert refusal(arena, archive(regular(FIRST_NAME), *entries)).reason == reason


def test_siblings_that_share_folders_extract(arena: Arena) -> None:
    files = {"a/b/c": b"1", "a/b/d": b"2", "a/e": b"3", "f": b"4"}
    assert extract(arena, tree(files)) == len(files)
    for name, data in files.items():
        assert stored(arena, name) == data


# --- the full-size cases (last: a mutant that lets them through is slow) ---------------------


def test_five_thousand_deep_distinct_paths_are_refused_within_bounded_memory(arena: Arena) -> None:
    data = tree(deep_paths(5_000, 30))
    before = snapshot(arena.base)
    tracemalloc.start()
    try:
        with pytest.raises(TarRefused) as caught:
            extract_tar(data, arena.jail, STAGE, DEFAULT_CAPS)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert caught.value.reason == "too_many_members"
    assert peak < PEAK_MEMORY_LIMIT
    assert snapshot(arena.base) == before
