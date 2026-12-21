"""S05 pipeline M1, unit U3: HMAC pseudonyms and the 0600 `pseudonym.key`.

Expected values are computed here with `hmac` directly (not by the module under test) or taken
from RFC 4231, never copied from the code. The file system cases are real: real files, links,
named pipes and directories under tmp_path, a real second thread winning the create race, no
mock of the code under test. No guard module is imported (this module is outside the four
judge-guard families).
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import os
import re
import stat
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from yakiire.core.errors import ConfigError
from yakiire.telemetry import pseudonym as ps

SETTINGS = settings(max_examples=50, deadline=None, derandomize=True)
KEY = bytes(range(32))
OTHER_KEY = bytes(reversed(range(32)))
RAW_ONE = "ur-1"
RAW_THREE = "u-9"
LONG_RAW = "ur-canary-0123456789abcdef0123456789abcdef"
SHAPE = re.compile(r"u_[0-9a-f]{24}")
OLD_MTIME_NS = 1_000_000_000_000_000_000


@contextmanager
def umask(value: int) -> Iterator[None]:
    previous = os.umask(value)
    try:
        yield
    finally:
        os.umask(previous)


def independent_pseudonym(raw: str, key: bytes) -> str:
    digest = hmac.new(key, raw.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
    return "u_" + digest[:24]


def write_key_file(path: Path, data: bytes = KEY, mode: int = 0o600) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, mode)


def make_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "state" / "telemetry"
    directory.mkdir(parents=True)
    return directory


LOADERS: list[Callable[[Path], bytes]] = [ps.load_or_create_key, ps.load_key]
LOADER_IDS = ["load_or_create_key", "load_key"]


# ---------------------------------------------------------------- pseudonymize


@pytest.mark.parametrize("raw", [RAW_ONE, RAW_THREE, LONG_RAW, "a", " ", "ünï-日本-🙂", "x" * 5000])
def test_pseudonym_is_u_plus_24_hex_of_hmac_sha256(raw: str) -> None:
    out = ps.pseudonymize(raw, KEY)
    assert out == independent_pseudonym(raw, KEY)
    assert SHAPE.fullmatch(out)


def test_pseudonym_matches_the_rfc_4231_case_6_vector() -> None:
    key = b"\xaa" * 131
    raw = "Test Using Larger Than Block-Size Key - Hash Key First"
    full_digest = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    assert ps.pseudonymize(raw, key) == "u_" + full_digest[:24]


def test_two_keys_give_two_pseudonyms() -> None:
    assert ps.pseudonymize(RAW_ONE, KEY) != ps.pseudonymize(RAW_ONE, OTHER_KEY)
    flipped = bytes([KEY[0] ^ 1]) + KEY[1:]
    assert ps.pseudonymize(RAW_ONE, KEY) != ps.pseudonymize(RAW_ONE, flipped)
    assert ps.pseudonymize(RAW_ONE, KEY) == ps.pseudonymize(RAW_ONE, KEY)
    assert ps.pseudonymize(RAW_ONE, KEY) != ps.pseudonymize(RAW_THREE, KEY)


def test_the_raw_id_never_occurs_in_the_output() -> None:
    for raw in (RAW_ONE, RAW_THREE, LONG_RAW):
        assert raw not in ps.pseudonymize(raw, KEY)


@SETTINGS
@given(raw=st.text(min_size=27), key=st.binary(min_size=16, max_size=96))
def test_a_long_raw_id_never_occurs_in_the_output(raw: str, key: bytes) -> None:
    out = ps.pseudonymize(raw, key)
    assert raw not in out
    assert SHAPE.fullmatch(out)


@SETTINGS
@given(raw=st.text(min_size=1), key=st.binary(min_size=16, max_size=96))
def test_any_non_empty_raw_gives_the_same_shape_as_the_independent_computation(
    raw: str, key: bytes
) -> None:
    out = ps.pseudonymize(raw, key)
    assert SHAPE.fullmatch(out)
    assert out == independent_pseudonym(raw, key)


def test_empty_raw_raises_value_error() -> None:
    with pytest.raises(ValueError, match="empty"):
        ps.pseudonymize("", KEY)


@pytest.mark.parametrize("length", [0, 1, 15])
def test_short_key_raises_value_error_and_names_neither_raw_nor_key(length: int) -> None:
    short = bytes(range(1, length + 1))
    with pytest.raises(ValueError) as caught:
        ps.pseudonymize(RAW_ONE, short)
    message = str(caught.value)
    assert RAW_ONE not in message
    if short:
        assert short.hex() not in message


def test_a_sixteen_byte_key_is_the_smallest_accepted() -> None:
    assert ps.pseudonymize(RAW_ONE, bytes(range(16))) == independent_pseudonym(
        RAW_ONE, bytes(range(16))
    )


def test_lone_surrogate_raw_id_does_not_crash() -> None:
    raw = "ur-\ud800-1"
    out = ps.pseudonymize(raw, KEY)
    assert out == independent_pseudonym(raw, KEY)
    assert SHAPE.fullmatch(out)
    assert out != ps.pseudonymize("ur-\ud801-1", KEY)
    assert out != ps.pseudonymize("ur-?-1", KEY)


# ---------------------------------------------------------------- the key file


def test_key_path_is_the_file_name_directly_under_the_directory(tmp_path: Path) -> None:
    assert ps.KEY_FILE_NAME == "pseudonym.key"
    assert ps.KEY_BYTES == 32
    assert ps.key_path(tmp_path) == tmp_path / "pseudonym.key"


def test_key_is_created_0600_with_32_bytes_even_under_umask_000(tmp_path: Path) -> None:
    directory = tmp_path / "telemetry"
    with umask(0):
        key = ps.load_or_create_key(directory)
    path = ps.key_path(directory)
    assert len(key) == 32
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_bytes() == key
    with umask(0):
        other = ps.load_or_create_key(tmp_path / "second")
    assert other != key  # two fresh keys are random, not a constant


def test_key_is_0600_under_a_strict_umask_too(tmp_path: Path) -> None:
    with umask(0o277):
        ps.load_or_create_key(tmp_path / "telemetry")
    assert stat.S_IMODE(ps.key_path(tmp_path / "telemetry").stat().st_mode) == 0o600


def test_directory_is_created_0700(tmp_path: Path) -> None:
    directory = tmp_path / "a" / "b" / "telemetry"
    with umask(0):
        ps.load_or_create_key(directory)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700


def test_an_existing_directory_keeps_its_mode(tmp_path: Path) -> None:
    directory = make_dir(tmp_path)
    os.chmod(directory, 0o755)
    ps.load_or_create_key(directory)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o755


def test_second_call_returns_the_same_key_and_never_rewrites(tmp_path: Path) -> None:
    directory = tmp_path / "telemetry"
    first = ps.load_or_create_key(directory)
    path = ps.key_path(directory)
    os.utime(path, ns=(OLD_MTIME_NS, OLD_MTIME_NS))
    before = path.stat()
    second = ps.load_or_create_key(directory)
    third = ps.load_key(directory)
    after = path.stat()
    assert first == second == third
    assert path.read_bytes() == first
    assert after.st_mtime_ns == OLD_MTIME_NS  # a rewrite would give a fresh mtime
    assert after.st_ino == before.st_ino


def test_an_existing_valid_key_is_returned_unchanged(tmp_path: Path) -> None:
    directory = make_dir(tmp_path)
    write_key_file(ps.key_path(directory), OTHER_KEY)
    assert ps.load_or_create_key(directory) == OTHER_KEY
    assert ps.load_key(directory) == OTHER_KEY
    assert ps.key_path(directory).read_bytes() == OTHER_KEY


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660, 0o606, 0o666, 0o670, 0o601])
def test_existing_key_with_group_or_other_bits_is_refused(
    tmp_path: Path, loader: Callable[[Path], bytes], mode: int
) -> None:
    directory = make_dir(tmp_path)
    path = ps.key_path(directory)
    write_key_file(path, KEY, mode)
    with pytest.raises(ConfigError):
        loader(directory)
    assert path.read_bytes() == KEY  # refused, never repaired or rewritten
    assert stat.S_IMODE(path.stat().st_mode) == mode


def build_link_to_a_valid_key(directory: Path) -> None:
    real = directory.parent / "real.key"
    write_key_file(real)
    os.symlink(real, ps.key_path(directory))


def build_dangling_link(directory: Path) -> None:
    os.symlink(directory.parent / "gone.key", ps.key_path(directory))


def build_directory(directory: Path) -> None:
    os.mkdir(ps.key_path(directory), 0o700)


def build_named_pipe(directory: Path) -> None:
    os.mkfifo(ps.key_path(directory), 0o600)


def build_sized(size: int) -> Callable[[Path], None]:
    def build(directory: Path) -> None:
        write_key_file(ps.key_path(directory), bytes(range(1, 256))[:size])

    return build


REFUSED_FILES: dict[str, Callable[[Path], None]] = {
    "symlink-to-a-valid-key": build_link_to_a_valid_key,
    "dangling-symlink": build_dangling_link,
    "directory": build_directory,
    "named-pipe": build_named_pipe,
    "31-bytes": build_sized(31),
    "33-bytes": build_sized(33),
    "empty": build_sized(0),
}


@pytest.mark.parametrize("loader", LOADERS, ids=LOADER_IDS)
@pytest.mark.parametrize("builder", list(REFUSED_FILES.values()), ids=list(REFUSED_FILES))
def test_symlink_directory_and_wrong_size_are_refused(
    tmp_path: Path, loader: Callable[[Path], bytes], builder: Callable[[Path], None]
) -> None:
    directory = make_dir(tmp_path)
    builder(directory)
    with pytest.raises(ConfigError) as caught:
        loader(directory)
    assert caught.value.exit_code == 2


def test_load_key_of_a_missing_file_is_config_error(tmp_path: Path) -> None:
    missing_directory = tmp_path / "nothing-here"
    with pytest.raises(ConfigError) as caught:
        ps.load_key(missing_directory)
    assert caught.value.exit_code == 2
    assert not missing_directory.exists()  # the read-only variant creates nothing

    directory = make_dir(tmp_path)
    with pytest.raises(ConfigError):
        ps.load_key(directory)
    assert not ps.key_path(directory).exists()


def test_a_lost_create_race_reads_the_winners_key(tmp_path: Path) -> None:
    directory = make_dir(tmp_path)
    path = ps.key_path(directory)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # the winner, still empty
    os.close(fd)

    def finish_writing() -> None:
        winner = os.open(path, os.O_WRONLY)
        try:
            os.write(winner, OTHER_KEY)
        finally:
            os.close(winner)

    writer = threading.Timer(0.03, finish_writing)
    writer.start()
    try:
        assert ps.load_or_create_key(directory) == OTHER_KEY
    finally:
        writer.join()


def test_error_messages_hold_no_key_bytes_and_no_path_beyond_the_file_name(
    tmp_path: Path,
) -> None:
    secret = bytes(range(100, 132))
    failures: list[ConfigError] = []

    def collect(action: Callable[[], object]) -> None:
        with pytest.raises(ConfigError) as caught:
            action()
        failures.append(caught.value)

    loose = make_dir(tmp_path / "loose")
    write_key_file(ps.key_path(loose), secret, 0o644)
    collect(lambda: ps.load_key(loose))
    collect(lambda: ps.load_or_create_key(loose))

    short = make_dir(tmp_path / "short")
    write_key_file(ps.key_path(short), secret[:31])
    collect(lambda: ps.load_key(short))

    linked = make_dir(tmp_path / "linked")
    build_link_to_a_valid_key(linked)
    collect(lambda: ps.load_key(linked))

    collect(lambda: ps.load_key(tmp_path / "missing"))

    blocked = tmp_path / "blocked"
    blocked.mkdir()
    (blocked / "file").write_bytes(b"x")
    collect(lambda: ps.load_or_create_key(blocked / "file" / "telemetry"))

    assert len(failures) == 6
    for failure in failures:
        text = f"{failure} | {failure!r}"
        assert ps.KEY_FILE_NAME in str(failure)
        assert failure.__cause__ is None
        assert str(tmp_path) not in text
        assert tmp_path.name not in text
        assert "/" not in str(failure)
        assert secret.hex() not in text
        assert secret[:31].hex() not in text
        assert repr(secret) not in text
        assert secret.decode("latin-1") not in text


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_an_unwritable_parent_is_config_error_and_names_only_the_file(
    tmp_path: Path,
) -> None:
    parent = tmp_path / "locked"
    parent.mkdir()
    os.chmod(parent, 0o500)
    try:
        with pytest.raises(ConfigError) as caught:
            ps.load_or_create_key(parent / "telemetry")
    finally:
        os.chmod(parent, 0o700)
    assert caught.value.exit_code == 2
    assert str(tmp_path) not in str(caught.value)
    assert ps.KEY_FILE_NAME in str(caught.value)


def test_module_starts_no_process_and_opens_no_network() -> None:
    source = Path(ps.__file__).read_text(encoding="utf-8")
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
    forbidden = {"subprocess", "socket", "http", "urllib", "asyncio", "ssl", "multiprocessing"}
    assert not imported & forbidden
    allowed = {
        "__future__",
        "errno",
        "hashlib",
        "hmac",
        "os",
        "secrets",
        "stat",
        "time",
        "pathlib",
        "typing",
        "yakiire",
    }
    assert imported <= allowed
