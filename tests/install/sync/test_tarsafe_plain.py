"""The tar extractor on honest archives (S03 5.8, W10-U4): bytes, modes, caps and messages.

The hostile set is in test_tarsafe_hostile.py. Here the same arena takes a normal tree, so a
refusal there cannot be a jail that refuses everything.
"""

import io
import stat
import tarfile
from pathlib import Path

import pytest

from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.sync_tars import (
    DEFAULT_CAPS,
    STAGE,
    Arena,
    archive,
    build_arena,
    folder,
    regular,
    special,
    tree,
)
from yakiire.install.sync.tarsafe import (
    DEFAULT_MAX_MEMBER_BYTES,
    DEFAULT_MAX_MEMBERS,
    DEFAULT_MAX_TOTAL_BYTES,
    TarCaps,
    TarRefused,
    archive_output_limit,
    extract_tar,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SECRET_NAME = "SECRET-MEMBER-NAME"
SHA = "0123456789abcdef0123456789abcdef01234567"


@pytest.fixture
def arena(tmp_path: Path, write_audit: WriteAudit) -> Arena:
    return build_arena(tmp_path, write_audit)


def extract(arena: Arena, data: bytes, caps: TarCaps = DEFAULT_CAPS) -> int:
    return extract_tar(data, arena.jail, STAGE, caps)


def mode_of(arena: Arena, name: str) -> int:
    return stat.S_IMODE(arena.jail.path(f"{STAGE}/{name}").lstat().st_mode)


# --- a normal tree ----------------------------------------------------------------------------


def test_a_normal_tree_extracts_byte_identically(arena: Arena) -> None:
    files = {
        "SKILL.md": b"---\nname: one\n---\nbody\n",
        "scripts/run.sh": b"#!/bin/sh\necho hi\n",
        "docs/deep/guide.md": bytes(range(256)) * 9,
        "empty.txt": b"",
    }
    assert extract(arena, tree(files)) == len(files)
    for name, data in files.items():
        assert arena.jail.path(f"{STAGE}/{name}").read_bytes() == data


def test_the_count_returned_is_the_number_of_regular_files(arena: Arena) -> None:
    data = archive(folder("a"), regular("a/x"), folder("b"), regular("a/y"))
    assert extract(arena, data) == 2


def test_a_file_is_0644_and_one_with_any_execute_bit_is_0755(arena: Arena) -> None:
    data = archive(
        regular("plain.txt", mode=0o600),
        regular("readable.txt", mode=0o664),
        regular("run.sh", mode=0o744),
        regular("group.sh", mode=0o010),
        regular("setuid.sh", mode=0o4755),
    )
    extract(arena, data)
    modes = {name: mode_of(arena, name) for name in ("plain.txt", "readable.txt")}
    assert modes == {"plain.txt": 0o644, "readable.txt": 0o644}
    assert [mode_of(arena, name) for name in ("run.sh", "group.sh", "setuid.sh")] == [0o755] * 3


def test_empty_folders_are_made(arena: Arena) -> None:
    extract(arena, archive(folder("empty"), folder("empty/inner"), regular("file.txt")))
    assert arena.jail.path(f"{STAGE}/empty/inner").is_dir()
    assert arena.jail.path(f"{STAGE}/file.txt").is_file()


def test_an_empty_archive_makes_only_the_stage_folder(arena: Arena) -> None:
    assert extract(arena, archive()) == 0
    assert list(arena.jail.path(STAGE).iterdir()) == []


def test_spaces_and_unicode_names_are_written_as_they_are(arena: Arena) -> None:
    files = {
        "my skill/read me.md": b"a",
        "naïve/日本語.txt": b"b",
        "emoji/😀.txt": b"c",
        "dots/.hidden": b"d",
        "a.b.c/d-e_f": b"e",
    }
    extract(arena, tree(files))
    for name, data in files.items():
        assert arena.jail.path(f"{STAGE}/{name}").read_bytes() == data


def test_the_same_spelling_twice_in_a_tree_of_folders_is_not_a_collision(arena: Arena) -> None:
    extract(arena, archive(folder("Docs"), regular("Docs/a.md"), regular("Docs/b.md")))
    assert sorted(path.name for path in arena.jail.path(f"{STAGE}/Docs").iterdir()) == [
        "a.md",
        "b.md",
    ]


def test_a_git_style_global_header_is_accepted(arena: Arena) -> None:
    buffer = io.BytesIO()
    with tarfile.open(
        fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT, pax_headers={"comment": SHA}
    ) as out:
        info = tarfile.TarInfo("SKILL.md")
        info.size = 2
        out.addfile(info, io.BytesIO(b"hi"))
    assert extract(arena, buffer.getvalue()) == 1
    assert arena.jail.path(f"{STAGE}/SKILL.md").read_bytes() == b"hi"


def test_an_existing_file_is_not_overwritten(arena: Arena) -> None:
    extract(arena, tree({"a.txt": b"first"}))
    with pytest.raises(FileExistsError):
        extract(arena, tree({"a.txt": b"second"}))
    assert arena.jail.path(f"{STAGE}/a.txt").read_bytes() == b"first"


# --- the caps ---------------------------------------------------------------------------------


def test_the_member_cap_passes_at_the_limit_and_refuses_one_over(arena: Arena) -> None:
    caps = TarCaps(max_members=3)
    assert extract(arena, archive(folder("a"), regular("a/x"), regular("a/y")), caps) == 2
    over = archive(folder("b"), regular("b/x"), regular("b/y"), regular("b/z"))
    with pytest.raises(TarRefused) as caught:
        extract(arena, over, caps)
    assert caught.value.reason == "too_many_members"


def test_the_file_cap_passes_at_the_limit_and_refuses_one_over(arena: Arena) -> None:
    caps = TarCaps(max_member_bytes=1024)
    assert extract(arena, tree({"fits.bin": b"x" * 1024}), caps) == 1
    with pytest.raises(TarRefused) as caught:
        extract(arena, tree({"over.bin": b"x" * 1025}), caps)
    assert caught.value.reason == "member_too_large"


def test_the_total_cap_passes_at_the_limit_and_refuses_one_over(arena: Arena) -> None:
    caps = TarCaps(max_total_bytes=1000)
    assert extract(arena, tree({"a": b"a" * 500, "b": b"b" * 500}), caps) == 2
    with pytest.raises(TarRefused) as caught:
        extract(arena, tree({"c": b"c" * 500, "d": b"d" * 501}), caps)
    assert caught.value.reason == "total_too_large"


def test_a_folder_member_does_not_count_against_the_byte_caps(arena: Arena) -> None:
    caps = TarCaps(max_member_bytes=10, max_total_bytes=10)
    assert (
        extract(arena, archive(folder("a"), folder("a/b"), regular("a/b/c", b"x" * 10)), caps) == 1
    )


def test_the_default_caps_are_the_proposed_ones() -> None:
    caps = TarCaps()
    assert (caps.max_members, caps.max_member_bytes, caps.max_total_bytes) == (
        20_000,
        20 * 1024 * 1024,
        256 * 1024 * 1024,
    )
    assert (
        caps.max_members,
        caps.max_member_bytes,
        caps.max_total_bytes,
    ) == (DEFAULT_MAX_MEMBERS, DEFAULT_MAX_MEMBER_BYTES, DEFAULT_MAX_TOTAL_BYTES)


def test_a_negative_cap_is_refused() -> None:
    with pytest.raises(ValueError):
        TarCaps(max_members=-1)


def test_the_output_limit_is_the_total_plus_a_kib_a_member_plus_64_kib() -> None:
    assert archive_output_limit(TarCaps()) == 256 * 1024 * 1024 + 1024 * 20_000 + 64 * 1024
    caps = TarCaps(max_members=10, max_member_bytes=5, max_total_bytes=100)
    assert archive_output_limit(caps) == 100 + 1024 * 10 + 64 * 1024


def test_an_archive_that_fills_every_cap_fits_the_output_limit(arena: Arena) -> None:
    caps = TarCaps(max_members=5, max_member_bytes=700, max_total_bytes=3500)
    data = tree({f"f{index}": b"x" * 700 for index in range(5)})
    assert len(data) <= archive_output_limit(caps)
    assert extract(arena, data, caps) == 5


# --- messages and the destination -------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "caps"),
    [
        (archive(special(SECRET_NAME, tarfile.SYMTYPE, "/etc")), TarCaps()),
        (archive(regular(SECRET_NAME), regular(SECRET_NAME)), TarCaps()),
        (archive(regular(SECRET_NAME + "/../x")), TarCaps()),
        (archive(regular(SECRET_NAME, b"x" * 20)), TarCaps(max_member_bytes=10)),
        (archive(regular(SECRET_NAME, b"x" * 20)), TarCaps(max_members=0)),
        (archive(regular("Ab" + SECRET_NAME), regular("aB" + SECRET_NAME)), TarCaps()),
    ],
)
def test_the_text_of_a_refusal_holds_no_member_name(
    arena: Arena, data: bytes, caps: TarCaps
) -> None:
    with pytest.raises(TarRefused) as caught:
        extract(arena, data, caps)
    error = caught.value
    shown = " ".join([str(error), repr(error), *map(str, error.args), error.reason])
    assert SECRET_NAME.lower() not in shown.lower()
    assert error.__cause__ is None


@pytest.mark.parametrize(
    "dest", [".yakiire/tmp", ".yakiire", "m/releases/x", "x", ".yakiire/tmp/../x", ""]
)
def test_a_destination_outside_the_stage_area_is_refused_before_any_write(
    arena: Arena, dest: str
) -> None:
    with pytest.raises(ValueError):
        extract_tar(tree({"a": b"x"}), arena.jail, dest, TarCaps())
    assert not arena.jail.exists(".yakiire")
