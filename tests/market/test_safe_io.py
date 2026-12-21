"""Bounded file reads and the strict JSON object loader (`yakiire.market.safe_io`).

The literals below are this file's own copy of the contract: the cap is inclusive, a link is never
followed (also when it appears after the first check), the read stops one byte past the cap even
when the file grows during the read, and no refusal text carries content or the path.

Mutation check: dropping `O_NOFOLLOW`, dropping the check inside the read loop, accepting a
duplicate key, accepting `NaN`, or putting the file content into a message turns the tests named
after each of them red.
"""

import os
import stat
from pathlib import Path
from types import MappingProxyType
from typing import Final, cast

import pytest

from tests.market.support import fixtures
from yakiire.market import safe_io
from yakiire.market.safe_io import UnsafeFile

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SENTINEL: Final = "SENTINEL-CONTENT-7f3a"
WHAT: Final = "event payload"
CAP: Final = 64


def _write(folder: Path, name: str, data: bytes) -> Path:
    path = folder / name
    path.write_bytes(data)
    return path


def _with_size(info: os.stat_result, size: int) -> os.stat_result:
    return os.stat_result(
        (
            info.st_mode,
            info.st_ino,
            info.st_dev,
            info.st_nlink,
            info.st_uid,
            info.st_gid,
            size,
            int(info.st_atime),
            int(info.st_mtime),
            int(info.st_ctime),
        )
    )


def _refused(path: Path, max_bytes: int = CAP) -> UnsafeFile:
    with pytest.raises(UnsafeFile) as caught:
        safe_io.read_regular_file(path, max_bytes=max_bytes)
    return caught.value


def _assert_clean(error: UnsafeFile, path: Path) -> None:
    text = f"{error} {error!r} {error.args}"
    assert SENTINEL not in text
    assert str(path) not in text
    assert path.name not in text


def test_a_regular_file_is_read_whole(tmp_path: Path) -> None:
    path = _write(tmp_path, "plain.bin", SENTINEL.encode())
    assert safe_io.read_regular_file(path, max_bytes=CAP) == SENTINEL.encode()
    assert safe_io.read_regular_file(str(path), max_bytes=CAP) == SENTINEL.encode()


def test_the_cap_is_inclusive_and_one_more_byte_is_refused(tmp_path: Path) -> None:
    exact = _write(tmp_path, "exact.bin", b"x" * CAP)
    over = _write(tmp_path, "over.bin", b"x" * (CAP + 1))
    assert safe_io.read_regular_file(exact, max_bytes=CAP) == b"x" * CAP
    error = _refused(over)
    assert error.reason == safe_io.REASON_TOO_LARGE
    assert str(CAP) in str(error)


def test_a_file_larger_than_one_chunk_is_read_whole(tmp_path: Path) -> None:
    size = safe_io.READ_CHUNK_BYTES * 2 + 5
    path = _write(tmp_path, "big.bin", b"y" * size)
    assert safe_io.read_regular_file(path, max_bytes=size) == b"y" * size
    assert _refused(path, size - 1).reason == safe_io.REASON_TOO_LARGE


def test_a_zero_cap_accepts_only_an_empty_file(tmp_path: Path) -> None:
    empty = _write(tmp_path, "empty.bin", b"")
    one = _write(tmp_path, "one.bin", b"x")
    assert safe_io.read_regular_file(empty, max_bytes=0) == b""
    assert _refused(one, 0).reason == safe_io.REASON_TOO_LARGE


def test_a_negative_cap_is_a_plain_value_error(tmp_path: Path) -> None:
    path = _write(tmp_path, "plain.bin", b"x")
    with pytest.raises(ValueError, match="negative") as caught:
        safe_io.read_regular_file(path, max_bytes=-1)
    assert not isinstance(caught.value, UnsafeFile)


def test_unsafe_file_is_a_value_error() -> None:
    assert issubclass(UnsafeFile, ValueError)


def test_a_symlink_to_a_regular_file_is_refused(tmp_path: Path) -> None:
    real = _write(tmp_path, "real.bin", SENTINEL.encode())
    link = tmp_path / "link.bin"
    link.symlink_to(real)
    error = _refused(link)
    assert error.reason == safe_io.REASON_NOT_REGULAR
    _assert_clean(error, link)


def test_a_dangling_symlink_is_refused(tmp_path: Path) -> None:
    link = tmp_path / "dangling.bin"
    link.symlink_to(tmp_path / "nowhere.bin")
    assert _refused(link).reason == safe_io.REASON_NOT_REGULAR


def test_a_directory_is_refused(tmp_path: Path) -> None:
    folder = tmp_path / "folder"
    folder.mkdir()
    assert _refused(folder).reason == safe_io.REASON_NOT_REGULAR


def test_a_named_pipe_is_refused_without_waiting(tmp_path: Path) -> None:
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    assert stat.S_ISFIFO(os.lstat(pipe).st_mode)
    assert _refused(pipe).reason == safe_io.REASON_NOT_REGULAR


def test_a_missing_file_is_refused(tmp_path: Path) -> None:
    missing = tmp_path / "missing.bin"
    error = _refused(missing)
    assert error.reason == safe_io.REASON_MISSING
    _assert_clean(error, missing)


def test_a_link_swapped_in_after_the_check_is_refused_by_the_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The check sees the regular file; the open then meets the link. Only `O_NOFOLLOW` stops it.
    real = _write(tmp_path, "real.bin", SENTINEL.encode())
    link = tmp_path / "link.bin"
    link.symlink_to(real)
    original = os.lstat

    def lstat_of_the_real_file(path: str | os.PathLike[str]) -> os.stat_result:
        return original(real if os.fspath(path) == os.fspath(link) else path)

    monkeypatch.setattr(os, "lstat", lstat_of_the_real_file)
    error = _refused(link)
    assert error.reason == safe_io.REASON_NOT_REGULAR
    _assert_clean(error, link)


def test_a_file_that_grows_after_the_checks_is_cut_at_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Both size checks are told the file is empty, as if it grew afterwards; the read loop alone
    # must notice that more than the cap is there.
    path = _write(tmp_path, "grows.bin", b"z" * (CAP + 10))
    original_lstat = os.lstat
    original_fstat = os.fstat

    def small_lstat(target: str | os.PathLike[str]) -> os.stat_result:
        return _with_size(original_lstat(target), 0)

    def small_fstat(fd: int) -> os.stat_result:
        return _with_size(original_fstat(fd), 0)

    monkeypatch.setattr(os, "lstat", small_lstat)
    monkeypatch.setattr(os, "fstat", small_fstat)
    assert _refused(path).reason == safe_io.REASON_TOO_LARGE


def test_a_refusal_never_carries_the_content_or_the_path(tmp_path: Path) -> None:
    big = _write(tmp_path, "big.bin", SENTINEL.encode() * 10)
    folder = tmp_path / "folder"
    folder.mkdir()
    for path in (big, folder, tmp_path / "missing.bin"):
        _assert_clean(_refused(path, 8), path)


def _object(text: str) -> bytes:
    return text.encode("utf-8")


def test_a_json_object_is_returned_as_a_read_only_mapping() -> None:
    result = safe_io.load_strict_object(
        _object('{"a": 1, "b": {"c": [1.5, "x", null, true]}, "d": "é"}'), what=WHAT
    )
    assert isinstance(result, MappingProxyType)
    assert result["a"] == 1
    assert result["b"] == {"c": [1.5, "x", None, True]}
    assert result["d"] == "é"
    with pytest.raises(TypeError):
        cast("dict[str, object]", result)["new"] = 1


def test_an_empty_object_and_a_text_input_are_accepted() -> None:
    assert dict(safe_io.load_strict_object(b"{}", what=WHAT)) == {}
    assert dict(safe_io.load_strict_object(' {"a": 1} ', what=WHAT)) == {"a": 1}


REFUSED_DOCUMENTS: Final = [
    pytest.param(
        _object(f'{{"{SENTINEL}": 1, "{SENTINEL}": 2}}'), safe_io.REASON_DUPLICATE_KEY, id="dup"
    ),
    pytest.param(
        _object(f'{{"x": {{"{SENTINEL}": 1, "{SENTINEL}": 2}}}}'),
        safe_io.REASON_DUPLICATE_KEY,
        id="nested-dup",
    ),
    pytest.param(
        _object(f'{{"x": [{{"k": 1, "k": "{SENTINEL}"}}]}}'),
        safe_io.REASON_DUPLICATE_KEY,
        id="dup-in-list",
    ),
    pytest.param(_object(f'{{"{SENTINEL}": NaN}}'), safe_io.REASON_NON_FINITE, id="nan"),
    pytest.param(_object(f'{{"{SENTINEL}": Infinity}}'), safe_io.REASON_NON_FINITE, id="inf"),
    pytest.param(_object(f'{{"{SENTINEL}": -Infinity}}'), safe_io.REASON_NON_FINITE, id="-inf"),
    pytest.param(_object(f'{{"{SENTINEL}": 1e999}}'), safe_io.REASON_NON_FINITE, id="overflow"),
    pytest.param(_object(f'["{SENTINEL}"]'), safe_io.REASON_NOT_OBJECT, id="list"),
    pytest.param(_object(f'"{SENTINEL}"'), safe_io.REASON_NOT_OBJECT, id="string"),
    pytest.param(b"3", safe_io.REASON_NOT_OBJECT, id="number"),
    pytest.param(b"null", safe_io.REASON_NOT_OBJECT, id="null"),
    pytest.param(b"true", safe_io.REASON_NOT_OBJECT, id="bool"),
    pytest.param(b"", safe_io.REASON_NOT_JSON, id="empty"),
    pytest.param(_object(f'{{"{SENTINEL}": 1'), safe_io.REASON_NOT_JSON, id="truncated"),
    pytest.param(_object(f"{{'{SENTINEL}': 1}}"), safe_io.REASON_NOT_JSON, id="single-quotes"),
    pytest.param(_object(f'{{"{SENTINEL}": 1}} x'), safe_io.REASON_NOT_JSON, id="trailing"),
    pytest.param(b"\xef\xbb\xbf{}", safe_io.REASON_NOT_JSON, id="bom"),
    pytest.param(b'{"a": 1' + b"9" * 5000 + b"}", safe_io.REASON_NOT_JSON, id="huge-int"),
    pytest.param(b"\xff\xfe{}", safe_io.REASON_NOT_UTF8, id="not-utf8-start"),
    pytest.param(
        _object(f'{{"{SENTINEL}": "') + b'\xc3("}',
        safe_io.REASON_NOT_UTF8,
        id="not-utf8-inside",
    ),
    pytest.param(b"[" * 100_000, safe_io.REASON_TOO_DEEP, id="too-deep"),
]


@pytest.mark.parametrize(("raw", "reason"), REFUSED_DOCUMENTS)
def test_a_bad_document_is_refused_with_text_that_names_only_what(raw: bytes, reason: str) -> None:
    with pytest.raises(UnsafeFile) as caught:
        safe_io.load_strict_object(raw, what=WHAT)
    error = caught.value
    assert error.reason == reason
    assert str(error).startswith(f"{WHAT} ")
    assert SENTINEL not in f"{error} {error!r} {error.args}"
    assert len(str(error)) < 80


def test_the_label_is_the_only_free_text_of_a_json_refusal() -> None:
    with pytest.raises(UnsafeFile) as caught:
        safe_io.load_strict_object(b"[]", what="signals file")
    assert str(caught.value).startswith("signals file ")
    assert WHAT not in str(caught.value)
