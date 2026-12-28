"""S12 step 6: the strict parse of `skills.lock` (S12 4.2, 5.7).

Every refusal is a typed error that names the place and the kind of problem and never echoes the
text that caused it: a lock is a file in a repository, so every byte of it is untrusted.
"""

import copy
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.contracts.w2_pins import BASIC_FOLDER_HASH
from tests.supplychain.lock_support import (
    BASIC_KEY,
    SENTINEL,
    basic_entry,
    golden_object,
    golden_text,
    lock_of,
)

type Mutation = Callable[[dict[str, Any]], None]


def _entry(obj: dict[str, Any]) -> dict[str, Any]:
    entry: dict[str, Any] = obj["entries"][BASIC_KEY]
    return entry


def _set(path: tuple[str, ...], value: object) -> Mutation:
    def apply(obj: dict[str, Any]) -> None:
        target: Any = _entry(obj)
        for step in path[:-1]:
            target = target[step]
        target[path[-1]] = value

    return apply


def _drop(path: tuple[str, ...]) -> Mutation:
    def apply(obj: dict[str, Any]) -> None:
        target: Any = _entry(obj)
        for step in path[:-1]:
            target = target[step]
        del target[path[-1]]

    return apply


def _rename(new_key: str, **fields: object) -> Mutation:
    def apply(obj: dict[str, Any]) -> None:
        entry = obj["entries"].pop(BASIC_KEY)
        entry.update(fields)
        obj["entries"][new_key] = entry

    return apply


def _top(key: str, value: object) -> Mutation:
    def apply(obj: dict[str, Any]) -> None:
        obj[key] = value

    return apply


def _drop_top(key: str) -> Mutation:
    def apply(obj: dict[str, Any]) -> None:
        del obj[key]

    return apply


CORRUPT: dict[str, Mutation] = {
    "hash empty": _set(("folder_hash",), ""),
    "hash prefix only": _set(("folder_hash",), "sha256:"),
    "hash without prefix": _set(("folder_hash",), BASIC_FOLDER_HASH),
    "hash upper case": _set(("folder_hash",), "sha256:" + BASIC_FOLDER_HASH.upper()),
    "hash short": _set(("folder_hash",), "sha256:" + BASIC_FOLDER_HASH[:63]),
    "hash long": _set(("folder_hash",), "sha256:" + BASIC_FOLDER_HASH + "0"),
    "hash not text": _set(("folder_hash",), 5),
    "hash null": _set(("folder_hash",), None),
    "other algorithm": _set(("folder_hash",), "sha512:" + BASIC_FOLDER_HASH),
    "skills value malformed": _set(("skills",), {"a": "not-a-hash"}),
    "skills not an object": _set(("skills",), ["a"]),
    "skills for a skill name": _set(("skills",), {"..": "sha256:" + BASIC_FOLDER_HASH}),
    "unknown top-level key": _top("extra", 1),
    "missing hashAlgorithm": _drop_top("hashAlgorithm"),
    "other hashAlgorithm": _top("hashAlgorithm", "sha1"),
    "missing entries": _drop_top("entries"),
    "entries not an object": _top("entries", []),
    "unknown entry key": _set(("extra",), 1),
    "missing entry key": _drop(("tier",)),
    "missing scan key": _drop(("scan", "tool")),
    "unknown scan key": _set(("scan", "extra"), 1),
    "unknown source key": _set(("source", "extra"), 1),
    "unknown provenance key": _set(("provenance", "extra"), 1),
    "name disagrees with the key": _set(("name",), "other"),
    "kind disagrees with the key": _set(("kind",), "plugin"),
    "origin disagrees with the key": _set(("origin",), "acme"),
    "key without a kind": _rename("basic@local"),
    "key without an origin": _rename("skill:basic"),
    "key with an empty origin": _rename("skill:basic@", origin=""),
    "key with an unknown kind": _rename("tool:basic@local", kind="tool"),
    "key with an empty name": _rename("skill:@local", name=""),
    "key with a space": _rename("skill:ba sic@local", name="ba sic"),
    "key with a NUL": _rename("skill:ba\x00sic@local", name="ba\x00sic"),
    "key with two dots": _rename("skill:basic@git:github.com/../x", origin="git:github.com/../x"),
    "key with a newline": _rename("skill:basic@lo\ncal", origin="lo\ncal"),
    "source path with two dots": _set(("source", "path"), "skills/../x"),
    "source path leading two dots": _set(("source", "path"), "../x"),
    "source path with a NUL": _set(("source", "path"), "skills/ba\x00sic"),
    "source path absolute": _set(("source", "path"), "/etc/passwd"),
    "source path empty": _set(("source", "path"), ""),
    "unknown tier": _set(("tier",), "gold"),
    "unknown approved tier": _set(("approved_at_tier",), "gold"),
    "unknown risk class": _set(("risk_class",), "R9"),
    "unknown recommendation": _set(("scan", "recommendation"), "MAYBE"),
    "negative file count": _set(("file_count",), -1),
    "file count a boolean": _set(("file_count",), True),
    "file count a float": _set(("file_count",), 3.0),
    "total bytes a string": _set(("total_bytes",), "49"),
    "has_scripts a string": _set(("has_scripts",), "yes"),
    "external_urls not a list": _set(("external_urls",), "x.example"),
    "external_urls with a number": _set(("external_urls",), [5]),
    "provenance level too high": _set(("provenance", "level"), 9),
    "provenance level negative": _set(("provenance", "level"), -1),
    "provenance level a boolean": _set(("provenance", "level"), True),
    "scan complete a string": _set(("scan", "complete"), "true"),
    "control character in a field": _set(("scan", "tool"), "yakiire\x1b[31m-scan"),
}


def _parse(text: str) -> object:
    from yakiire.supplychain.lockfile import parse_lock

    return parse_lock(text, source="skills.lock")


@pytest.mark.parametrize("name", sorted(CORRUPT))
def test_a_lock_that_breaks_the_format_is_corrupt(name: str) -> None:
    from yakiire.supplychain.errors import LockCorrupt

    obj = copy.deepcopy(golden_object())
    CORRUPT[name](obj)
    with pytest.raises(LockCorrupt):
        _parse(json.dumps(obj))


def test_the_golden_parses_to_the_model_of_the_entry() -> None:
    assert _parse(golden_text()) == lock_of(basic_entry())


@pytest.mark.parametrize("version", [2, 0, 99, -1])
def test_another_lock_version_is_unsupported(version: int) -> None:
    from yakiire.supplychain.errors import LockVersionUnsupported

    obj = golden_object()
    obj["lockVersion"] = version
    with pytest.raises(LockVersionUnsupported) as caught:
        _parse(json.dumps(obj))
    assert caught.value.reason == "lock_version_unsupported"


@pytest.mark.parametrize("version", ["1", True, 1.0, None, [1]])
def test_a_lock_version_that_is_not_the_integer_one_is_corrupt(version: object) -> None:
    from yakiire.supplychain.errors import LockCorrupt

    obj = golden_object()
    obj["lockVersion"] = version
    with pytest.raises(LockCorrupt):
        _parse(json.dumps(obj))


def test_a_missing_lock_version_is_corrupt() -> None:
    from yakiire.supplychain.errors import LockCorrupt

    obj = golden_object()
    del obj["lockVersion"]
    with pytest.raises(LockCorrupt):
        _parse(json.dumps(obj))


GOOD: str = golden_text()
TEXT_REFUSALS: dict[str, str] = {
    "empty": "",
    "not json": "{",
    "a list": "[]",
    "a string": '"skills.lock"',
    "NaN": GOOD.replace('"file_count": 3', '"file_count": NaN'),
    "Infinity": GOOD.replace('"file_count": 3', '"file_count": Infinity'),
    "duplicate lockVersion": GOOD.replace(
        '"lockVersion": 1', '"lockVersion": 1,\n  "lockVersion": 1'
    ),
    "duplicate entry key": GOOD.replace(
        '"file_count": 3,', '"file_count": 3,\n      "file_count": 3,'
    ),
    "trailing text": GOOD + "}",
    "two documents": GOOD + GOOD,
}


@pytest.mark.parametrize("name", sorted(TEXT_REFUSALS))
def test_text_that_is_not_one_json_object_is_corrupt(name: str) -> None:
    from yakiire.supplychain.errors import LockCorrupt

    with pytest.raises(LockCorrupt):
        _parse(TEXT_REFUSALS[name])


def test_a_duplicate_entry_key_is_refused_even_when_the_values_agree() -> None:
    from yakiire.supplychain.errors import LockCorrupt

    body = json.dumps(golden_object()["entries"][BASIC_KEY])
    text = (
        f'{{"entries": {{"skill:basic@local": {body}, "skill:basic@local": {body}}}, '
        '"hashAlgorithm": "yakiire-tree-sha256-v2", "lockVersion": 1}'
    )
    with pytest.raises(LockCorrupt):
        _parse(text)


def _leaky(obj: dict[str, Any]) -> None:
    obj[f"{SENTINEL}\x1b[31m"] = 1


def _leaky_hash(obj: dict[str, Any]) -> None:
    _entry(obj)["folder_hash"] = f"{SENTINEL}\x1b[31m"


def _leaky_key(obj: dict[str, Any]) -> None:
    _rename(f"skill:{SENTINEL}\x1b[31m@local", name=f"{SENTINEL}\x1b[31m")(obj)


def _leaky_nested(obj: dict[str, Any]) -> None:
    _entry(obj)["scan"][f"{SENTINEL}\x1b[31m"] = 1


def _leaky_path(obj: dict[str, Any]) -> None:
    _entry(obj)["source"]["path"] = f"../{SENTINEL}\x1b[31m"


@pytest.mark.parametrize("leak", [_leaky, _leaky_hash, _leaky_key, _leaky_nested, _leaky_path])
def test_no_error_echoes_the_text_that_caused_it(leak: Mutation) -> None:
    from yakiire.supplychain.errors import LockCorrupt

    obj = golden_object()
    leak(obj)
    with pytest.raises(LockCorrupt) as caught:
        _parse(json.dumps(obj))
    shown = str(caught.value)
    assert SENTINEL not in shown
    assert "\x1b" not in shown
    assert "skills.lock" in shown


def test_text_over_four_mebibytes_is_refused() -> None:
    from yakiire.supplychain.errors import LockCorrupt
    from yakiire.supplychain.lockfile import MAX_LOCK_BYTES

    assert MAX_LOCK_BYTES == 4 * 1024 * 1024
    padding = " " * (MAX_LOCK_BYTES + 1 - len(GOOD.encode("utf-8")))
    with pytest.raises(LockCorrupt):
        _parse(GOOD + padding)


def test_load_lock_reads_a_file_and_refuses_one_over_four_mebibytes(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LockCorrupt
    from yakiire.supplychain.lockfile import MAX_LOCK_BYTES, load_lock

    path = tmp_path / "skills.lock"
    path.write_text(GOOD, encoding="utf-8")
    assert load_lock(path) == lock_of(basic_entry())
    path.write_bytes(GOOD.encode("utf-8") + b" " * (MAX_LOCK_BYTES + 1 - len(GOOD)))
    with pytest.raises(LockCorrupt):
        load_lock(path)


def test_load_lock_refuses_invalid_utf8_a_symlink_and_a_folder(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LockCorrupt
    from yakiire.supplychain.lockfile import load_lock

    bad = tmp_path / "bad.lock"
    bad.write_bytes(b'{"entries": {}, "x": "\xff"}')
    real = tmp_path / "real.lock"
    real.write_text(GOOD, encoding="utf-8")
    link = tmp_path / "link.lock"
    os.symlink(real, link)
    folder = tmp_path / "folder.lock"
    folder.mkdir()
    for path in (bad, link, folder):
        with pytest.raises(LockCorrupt):
            load_lock(path)


def test_a_missing_file_is_a_file_not_found_and_load_lock_or_empty_gives_an_empty_lock(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.lockfile import Lockfile, load_lock, load_lock_or_empty

    with pytest.raises(FileNotFoundError):
        load_lock(tmp_path / "skills.lock")
    empty = load_lock_or_empty(tmp_path / "skills.lock")
    assert empty == Lockfile()
    assert dict(empty.entries) == {}


def test_with_entry_and_without_entry_return_new_locks() -> None:
    from yakiire.supplychain.lockfile import Lockfile, with_entry, without_entry

    base = Lockfile()
    added = with_entry(base, BASIC_KEY, basic_entry())
    assert dict(base.entries) == {}
    assert list(added.entries) == [BASIC_KEY]
    replaced = with_entry(added, BASIC_KEY, basic_entry(file_count=9))
    assert replaced.entries[BASIC_KEY].file_count == 9
    assert added.entries[BASIC_KEY].file_count == 3
    removed = without_entry(replaced, BASIC_KEY)
    assert dict(removed.entries) == {}
    assert list(replaced.entries) == [BASIC_KEY]
    assert without_entry(removed, BASIC_KEY) == removed


def test_with_entry_refuses_a_key_that_is_not_the_key_of_the_entry() -> None:
    from yakiire.supplychain.lockfile import Lockfile, with_entry

    with pytest.raises(ValueError, match="key"):
        with_entry(Lockfile(), "skill:other@local", basic_entry())


def test_the_entries_of_a_lock_cannot_be_changed_in_place() -> None:
    from yakiire.supplychain.lockfile import Lockfile

    lock = lock_of(basic_entry())
    assert isinstance(lock, Lockfile)
    entries: Any = lock.entries
    with pytest.raises(TypeError):
        entries["skill:x@local"] = basic_entry()


# --- boundaries of the grammar (fix round of S12 step 6) ----------------------------------------


@pytest.mark.parametrize(
    "character",
    ["\u2028", "\u2029", "\u202e", "\u200b"],
    ids=["line separator Zl", "paragraph separator Zp", "bidi override Cf", "zero width space Cf"],
)
def test_a_line_separator_or_a_formatting_character_in_a_text_field_is_corrupt(
    character: str,
) -> None:
    from yakiire.supplychain.errors import LockCorrupt

    obj = copy.deepcopy(golden_object())
    _set(("scan", "tool"), f"yakiire{character}-scan")(obj)
    with pytest.raises(LockCorrupt):
        _parse(json.dumps(obj))
    with pytest.raises(LockCorrupt):
        _parse(json.dumps(obj, ensure_ascii=False))


def test_a_visible_non_ascii_letter_in_a_text_field_is_still_accepted() -> None:
    from yakiire.supplychain.lockfile import parse_lock

    obj = copy.deepcopy(golden_object())
    _set(("scan", "tool"), "yakiire-\u00e9")(obj)
    parsed = parse_lock(json.dumps(obj, ensure_ascii=False), source="skills.lock")
    assert parsed.entries[BASIC_KEY].scan.tool == "yakiire-\u00e9"


@pytest.mark.parametrize("level", [4, 5, -1, 2**40])
def test_a_provenance_level_outside_zero_to_three_is_corrupt(level: int) -> None:
    from yakiire.supplychain.errors import LockCorrupt

    obj = copy.deepcopy(golden_object())
    _set(("provenance", "level"), level)(obj)
    with pytest.raises(LockCorrupt):
        _parse(json.dumps(obj))


@pytest.mark.parametrize("level", [0, 1, 2, 3])
def test_a_provenance_level_from_zero_to_three_is_accepted(level: int) -> None:
    from yakiire.supplychain.lockfile import parse_lock

    obj = copy.deepcopy(golden_object())
    _set(("provenance", "level"), level)(obj)
    parsed = parse_lock(json.dumps(obj), source="skills.lock")
    assert parsed.entries[BASIC_KEY].provenance.level == level


@pytest.mark.parametrize(
    "commit",
    ["a" * 40 + "\n", "a" * 41, "a" * 40 + "g", "a" * 64, "a" * 39, "A" * 40, ""],
    ids=[
        "trailing newline",
        "41 characters",
        "trailing letter",
        "64 characters",
        "39",
        "upper",
        "empty",
    ],
)
def test_a_source_commit_that_is_not_exactly_40_lowercase_hex_characters_is_corrupt(
    commit: str,
) -> None:
    from yakiire.supplychain.errors import LockCorrupt

    obj = copy.deepcopy(golden_object())
    _set(("source", "commit"), commit)(obj)
    with pytest.raises(LockCorrupt):
        _parse(json.dumps(obj))


def test_a_source_commit_of_exactly_40_lowercase_hex_characters_is_accepted() -> None:
    from yakiire.supplychain.lockfile import parse_lock

    obj = copy.deepcopy(golden_object())
    _set(("source", "commit"), "0123456789abcdef" * 2 + "01234567")(obj)
    parsed = parse_lock(json.dumps(obj), source="skills.lock")
    assert parsed.entries[BASIC_KEY].source.commit == "0123456789abcdef" * 2 + "01234567"


def test_the_size_cap_accepts_a_text_of_exactly_the_cap_and_refuses_one_byte_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain import lockfile
    from yakiire.supplychain.errors import LockCorrupt

    size = len(GOOD.encode("utf-8"))
    path = tmp_path / "skills.lock"
    path.write_text(GOOD, encoding="utf-8")
    monkeypatch.setattr(lockfile, "MAX_LOCK_BYTES", size)
    assert _parse(GOOD) == lock_of(basic_entry())
    assert lockfile.load_lock(path) == lock_of(basic_entry())
    monkeypatch.setattr(lockfile, "MAX_LOCK_BYTES", size - 1)
    with pytest.raises(LockCorrupt):
        _parse(GOOD)
    with pytest.raises(LockCorrupt):
        lockfile.load_lock(path)
