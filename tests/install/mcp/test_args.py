"""`parse_args`: the arguments of `mcp call` from `--args`, `--args-file` and `--arg K=V`.

Every refusal is `E_GATEWAY_BAD_ARGS` (exit 2) whose details are the reason slug only. A canary
word placed in the input must never come back in a message, a detail or a chained exception.
The FIFO and directory cases run in a daemon thread so a hang fails the test instead of the run.
"""

import json
import os
import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.core.safeio import Reason, UnsafeFile
from yakiire.install import exitmap
from yakiire.install.errors import InstallError
from yakiire.install.mcp import args as args_module
from yakiire.install.mcp.args import ARGS_MAX_BYTES, parse_args

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

EXIT_USAGE: Final = 2
CODE: Final = "E_GATEWAY_BAD_ARGS"
CANARY: Final = "canaryword"
JOIN_SECONDS: Final = 5
ENVELOPE_BYTES: Final = len('{"k":""}')


def refusal(
    *, args_json: str | None = None, args_file: Path | None = None, pairs: Sequence[str] = ()
) -> InstallError:
    with pytest.raises(InstallError) as caught:
        parse_args(args_json, args_file, pairs)
    return caught.value


def assert_bad_args(error: InstallError, reason: str) -> None:
    assert error.code == CODE
    assert error.exit_code == EXIT_USAGE
    assert exitmap.exit_status(error.code) == EXIT_USAGE
    assert dict(error.details) == {"reason": reason}
    shown = f"{error} {error.message} {dict(error.details)} {error.args!r}"
    assert CANARY not in shown
    assert error.__cause__ is None


def of_size(size: int) -> str:
    """A JSON object of exactly `size` bytes whose only member is a long ASCII string."""
    return '{"k":"' + "a" * (size - ENVELOPE_BYTES) + '"}'


def run_bounded(call: Callable[[], object]) -> InstallError:
    """Run `call` in a daemon thread, fail when it does not finish, return the refusal it raised."""
    caught: list[InstallError] = []

    def target() -> None:
        try:
            call()
        except InstallError as exc:
            caught.append(exc)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(JOIN_SECONDS)
    assert not thread.is_alive(), "parse_args hung"
    assert len(caught) == 1
    return caught[0]


# --- the sources and their layering -------------------------------------------------------------


def test_no_source_gives_an_empty_new_dict() -> None:
    first = parse_args(None, None, ())
    assert first == {}
    assert first is not parse_args(None, None, ())


def test_json_gives_the_object() -> None:
    assert parse_args('{"a": 1, "b": [true, null], "c": {"d": "e"}}', None, ()) == {
        "a": 1,
        "b": [True, None],
        "c": {"d": "e"},
    }


def test_pairs_layer_on_top_of_the_json_and_win_on_a_repeated_key() -> None:
    merged = parse_args('{"a": "1", "b": 2}', None, ["a=9", "c=3"])
    assert merged == {"a": "9", "b": 2, "c": "3"}


def test_pairs_alone_make_the_arguments() -> None:
    assert parse_args(None, None, ["a=1", "b=two"]) == {"a": "1", "b": "two"}


def test_the_file_gives_the_object_and_the_pairs_layer_on_it(tmp_path: Path) -> None:
    path = tmp_path / "args.json"
    path.write_text('{"a": 1, "b": {"c": 2}}', encoding="utf-8")
    assert parse_args(None, path, ["a=x"]) == {"a": "x", "b": {"c": 2}}


def test_the_inputs_are_not_changed(tmp_path: Path) -> None:
    path = tmp_path / "args.json"
    path.write_text('{"a": 1}', encoding="utf-8")
    before = path.read_bytes()
    pairs = ["a=1", "b=2"]
    parse_args(None, path, pairs)
    parse_args('{"z": []}', None, pairs)
    assert pairs == ["a=1", "b=2"]
    assert path.read_bytes() == before


def test_the_result_is_a_new_dict_each_time_and_changing_it_changes_nothing_else() -> None:
    source = '{"a": {"b": 1}}'
    first = parse_args(source, None, ())
    nested = first["a"]
    assert isinstance(nested, dict)
    nested["b"] = 2
    assert parse_args(source, None, ()) == {"a": {"b": 1}}


def test_both_json_sources_are_refused_before_either_is_read(tmp_path: Path) -> None:
    missing = tmp_path / "never-read.json"
    assert_bad_args(refusal(args_json="{}", args_file=missing), "args_sources_conflict")
    assert not missing.exists()


# --- the size limit, in UTF-8 bytes -------------------------------------------------------------


def test_a_json_source_of_exactly_one_mib_is_accepted_and_one_byte_more_is_refused() -> None:
    value = parse_args(of_size(ARGS_MAX_BYTES), None, ())["k"]
    assert isinstance(value, str)
    assert len(value) == ARGS_MAX_BYTES - ENVELOPE_BYTES
    assert_bad_args(refusal(args_json=of_size(ARGS_MAX_BYTES + 1)), "args_too_large")


def test_a_file_of_exactly_one_mib_is_accepted_and_one_byte_more_is_refused(
    tmp_path: Path,
) -> None:
    ok = tmp_path / "ok.json"
    ok.write_text(of_size(ARGS_MAX_BYTES), encoding="utf-8")
    assert "k" in parse_args(None, ok, ())
    big = tmp_path / "big.json"
    big.write_text(of_size(ARGS_MAX_BYTES + 1), encoding="utf-8")
    assert_bad_args(refusal(args_file=big), "args_file_too_large")


def test_the_json_limit_counts_utf8_bytes_not_characters() -> None:
    wide = '{"k":"' + "é" * (ARGS_MAX_BYTES // 2) + '"}'
    assert len(wide) < ARGS_MAX_BYTES < len(wide.encode("utf-8"))
    assert_bad_args(refusal(args_json=wide), "args_too_large")


def test_the_file_limit_counts_utf8_bytes_not_characters(tmp_path: Path) -> None:
    path = tmp_path / "wide.json"
    path.write_text('{"k":"' + "é" * (ARGS_MAX_BYTES // 2) + '"}', encoding="utf-8")
    assert_bad_args(refusal(args_file=path), "args_file_too_large")


def test_a_pair_that_pushes_the_merged_arguments_over_the_limit_is_refused() -> None:
    assert_bad_args(refusal(args_json=of_size(ARGS_MAX_BYTES), pairs=["z=1"]), "args_too_large")


def test_a_number_that_grows_when_written_back_is_caught_by_the_merged_check() -> None:
    source = '{"k":[' + "1e5," * 200_000 + "1e5]}"
    assert len(source.encode("utf-8")) < ARGS_MAX_BYTES
    assert_bad_args(refusal(args_json=source), "args_too_large")


def test_a_lone_surrogate_cannot_be_encoded() -> None:
    assert_bad_args(refusal(args_json='{"k":"\udc80"}'), "args_not_text")
    assert_bad_args(refusal(pairs=["k=\udc80"]), "args_not_text")
    assert_bad_args(refusal(args_json='{"k":"\\udc80"}'), "args_not_text")


# --- strict JSON --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        '{"a":1,"a":2}',
        '{"a":1,"a":1}',
        '{"x":{"a":1,"a":2}}',
        '{"x":[{"a":1,"a":2}]}',
        '{"a":1,"\\u0061":2}',
        '{"x":{"y":{"z":1,"z":2}}}',
    ],
)
def test_duplicate_keys_at_any_depth_are_refused(source: str) -> None:
    assert_bad_args(refusal(args_json=source), "duplicate_key")


@pytest.mark.parametrize(
    "source",
    [
        '{"a":NaN}',
        '{"a":Infinity}',
        '{"a":-Infinity}',
        '{"a":[1,NaN]}',
        '{"a":1e999}',
        '{"a":-1e999}',
    ],
)
def test_non_finite_numbers_are_refused(source: str) -> None:
    assert_bad_args(refusal(args_json=source), "non_finite_number")


@pytest.mark.parametrize("source", ["[]", "[1]", '"text"', "null", "1", "true", "1.5"])
def test_a_top_level_that_is_not_an_object_is_refused(source: str) -> None:
    assert_bad_args(refusal(args_json=source), "not_object")


@pytest.mark.parametrize(
    "source",
    ["", " ", "{", "}", '{"a":}', "{'a':1}", '{"a":1,}', '{"a" 1}', "{a:1}", "\ufeff{}", "{}x"],
)
def test_invalid_json_is_refused(source: str) -> None:
    assert_bad_args(refusal(args_json=source), "invalid_json")


def test_the_parser_text_is_never_echoed() -> None:
    error = refusal(args_json='{"a": ' + CANARY + "}")
    assert_bad_args(error, "invalid_json")
    for fragment in ("Expecting", "line ", "column", "char "):
        assert fragment not in f"{error} {error.message}"


def test_a_number_with_too_many_digits_is_invalid_json_not_a_crash() -> None:
    assert_bad_args(refusal(args_json='{"a":' + "9" * 5000 + "}"), "invalid_json")


def test_a_depth_bomb_is_refused_quickly() -> None:
    assert_bad_args(refusal(args_json="[" * 100_000), "too_deep")
    assert_bad_args(refusal(args_json='{"a":' * 100_000), "too_deep")


def test_nesting_of_64_levels_is_accepted_and_65_is_refused() -> None:
    def nested(levels: int) -> str:
        return '{"a":' + "[" * (levels - 1) + "]" * (levels - 1) + "}"

    assert "a" in parse_args(nested(64), None, ())
    assert_bad_args(refusal(args_json=nested(65)), "too_deep")


def test_brackets_inside_strings_do_not_count_as_nesting() -> None:
    value = '"[' * 500 + "{" * 500
    assert parse_args(json.dumps({"a": value}), None, ()) == {"a": value}


def test_a_strict_number_form_and_unicode_are_accepted() -> None:
    assert parse_args('{"a": 1e2, "b": -0.5, "c": "é😀"}', None, ()) == {
        "a": 100.0,
        "b": -0.5,
        "c": "é😀",
    }


# --- --arg pairs --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pair", "expected"),
    [
        ("a=b", {"a": "b"}),
        ("a=b=c", {"a": "b=c"}),
        ("a=", {"a": ""}),
        ("a==", {"a": "="}),
        ("a= x y ", {"a": " x y "}),
        ("a=1", {"a": "1"}),
        ("a=true", {"a": "true"}),
        ('a={"b":1}', {"a": '{"b":1}'}),
        ("_a=x", {"_a": "x"}),
        ("A.b-c_1=x", {"A.b-c_1": "x"}),
        ("a" * 64 + "=x", {"a" * 64: "x"}),
        ("a=é\n", {"a": "é\n"}),
    ],
)
def test_a_pair_splits_at_the_first_equals_and_the_value_is_a_string(
    pair: str, expected: dict[str, str]
) -> None:
    assert parse_args(None, None, [pair]) == expected


@pytest.mark.parametrize(
    "pair",
    ["=x", "1a=x", "a b=x", "a/b=x", "é=x", "a" * 65 + "=x", "-a=x", ".a=x", "a\n=x", "a$=x"],
)
def test_a_bad_key_is_refused_without_naming_it(pair: str) -> None:
    assert_bad_args(refusal(pairs=[pair]), "bad_arg_key")


def test_a_key_that_is_a_canary_is_not_echoed() -> None:
    assert_bad_args(refusal(pairs=[CANARY + "!=1"]), "bad_arg_key")


@pytest.mark.parametrize("pair", ["", "novalue", CANARY])
def test_a_pair_without_an_equals_sign_is_refused(pair: str) -> None:
    assert_bad_args(refusal(pairs=[pair]), "bad_arg_pair")


def test_a_key_repeated_across_pairs_is_refused() -> None:
    assert_bad_args(refusal(pairs=["a=1", "b=2", "a=3"]), "duplicate_arg")


def test_the_first_bad_pair_wins_before_any_file_is_read(tmp_path: Path) -> None:
    missing = tmp_path / "never-read.json"
    assert_bad_args(refusal(args_file=missing, pairs=["1=x"]), "bad_arg_key")


# --- the arguments file -------------------------------------------------------------------------


def test_a_missing_file_is_refused(tmp_path: Path) -> None:
    assert_bad_args(refusal(args_file=tmp_path / "absent.json"), "args_file_missing")


def test_a_file_below_a_regular_file_is_refused(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.write_text("{}", encoding="utf-8")
    assert_bad_args(refusal(args_file=plain / "inner.json"), "args_file_missing")


def test_a_symlink_is_refused_not_followed(tmp_path: Path) -> None:
    target = tmp_path / "real.json"
    target.write_text('{"a": 1}', encoding="utf-8")
    link = tmp_path / "link.json"
    os.symlink(target, link)
    error = refusal(args_file=link)
    assert_bad_args(error, "args_file_symlink")
    assert link.name not in f"{error} {error.message}"


def test_a_dangling_symlink_is_a_symlink_refusal(tmp_path: Path) -> None:
    link = tmp_path / "dangling.json"
    os.symlink(tmp_path / "nowhere.json", link)
    assert_bad_args(refusal(args_file=link), "args_file_symlink")


def test_a_directory_is_refused_without_a_hang(tmp_path: Path) -> None:
    folder = tmp_path / "folder.json"
    folder.mkdir()
    error = run_bounded(lambda: parse_args(None, folder, ()))
    assert_bad_args(error, "args_file_not_regular")


def test_a_fifo_is_refused_without_being_opened(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    error = run_bounded(lambda: parse_args(None, fifo, ()))
    assert_bad_args(error, "args_file_not_regular")


def test_a_file_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "latin.json"
    path.write_bytes(b'{"a":"\xe9\xff"}')
    assert_bad_args(refusal(args_file=path), "args_file_not_text")


def test_a_file_with_a_byte_order_mark_is_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "bom.json"
    path.write_bytes(b"\xef\xbb\xbf{}")
    assert_bad_args(refusal(args_file=path), "invalid_json")


def test_a_file_is_parsed_as_strictly_as_a_string(tmp_path: Path) -> None:
    cases = {
        '{"a":1,"a":2}': "duplicate_key",
        '{"a":NaN}': "non_finite_number",
        "[1]": "not_object",
        "{": "invalid_json",
        "[" * 1000: "too_deep",
    }
    for index, (body, reason) in enumerate(cases.items()):
        path = tmp_path / f"case-{index}.json"
        path.write_text(body, encoding="utf-8")
        assert_bad_args(refusal(args_file=path), reason)


@pytest.mark.parametrize(
    ("unsafe", "reason"),
    [
        ("symlink", "args_file_symlink"),
        ("not_regular", "args_file_not_regular"),
        ("too_large", "args_file_too_large"),
        ("unreadable", "args_file_unreadable"),
        ("changed", "args_file_changed"),
        ("not_text", "args_file_not_text"),
    ],
)
def test_every_unsafe_file_reason_has_an_args_file_reason(
    unsafe: Reason, reason: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "args.json"
    path.write_text("{}", encoding="utf-8")

    def refuse(name: object, **_: object) -> bytes:
        raise UnsafeFile(unsafe, str(name))

    monkeypatch.setattr(args_module, "read_untrusted_bytes", refuse)
    error = refusal(args_file=path)
    assert_bad_args(error, reason)
    assert path.name not in f"{error} {error.message}"


def test_a_refused_file_is_left_as_it_was(tmp_path: Path) -> None:
    path = tmp_path / "args.json"
    path.write_bytes(b'{"a":1,"a":2}')
    before = (path.read_bytes(), path.stat().st_mtime_ns, sorted(os.listdir(tmp_path)))
    refusal(args_file=path)
    assert (path.read_bytes(), path.stat().st_mtime_ns, sorted(os.listdir(tmp_path))) == before
