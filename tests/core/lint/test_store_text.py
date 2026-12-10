"""What the store does to the text of a row (S01 4.3 and 7: "at most 80-character excerpts",
"through the redaction layer").

The text an author or a tool wrote reaches the database in five columns: the `message` and the
`hint` of a finding, every string inside its `data`, the `skill_name` of a result and the
`claude_version` of a run. Each goes through the redactor of the context first and is cut to 80
characters after, so a secret that straddles the cut is gone before the cut is made. A path, a rule
id, a hash, a key of `data` and a number are not text of the author and are stored as they are. A
blank text is stored as a blank text, a lone surrogate (a file name the system could not decode) as
its escape.
"""

import json
import sqlite3
from collections.abc import Callable

import pytest

from tests.core.lint.store_helpers import (
    SHA_A,
    context,
    dump,
    keep_text,
    lint_report,
    new_db,
    record,
    rows,
    rule_finding,
    skill_result,
)
from tests.core.redact_helpers import aws_access_key, github_token
from yakiire.core.lint.models import LintContext

CUT = 80
BLANKS = [" ", "\t", "\n", "\r\n", " \t\n "]
FRAGMENT = 8


def _store(
    text_of: Callable[[str], str] = keep_text,
    *,
    message: str = "a message",
    hint: str | None = "a hint",
    data: dict[str, object] | None = None,
    name: str | None = "demo",
    version: str | None = "2.1.337",
    ctx: LintContext | None = None,
    file: str = "skills/demo/SKILL.md",
    path: str = "skills/demo",
) -> sqlite3.Connection:
    """A database with one run of one result of one finding made of the given texts."""
    conn = new_db()
    found = rule_finding(message=message, hint=hint, data=data or {}, file=file)
    shown = skill_result(path, name=name, findings=[found])
    record(conn, lint_report(shown, claude_version=version), ctx=ctx or context(text_of))
    return conn


def _finding(conn: sqlite3.Connection) -> sqlite3.Row:
    return rows(conn, "cat_lint_finding")[0]


def _result(conn: sqlite3.Connection) -> sqlite3.Row:
    return rows(conn, "cat_lint_skill_result")[0]


def _run(conn: sqlite3.Connection) -> sqlite3.Row:
    return rows(conn, "cat_lint_run")[0]


def _all_texts(length: int) -> sqlite3.Connection:
    return _store(
        message="m" * length,
        hint="h" * length,
        data={"s": "d" * length, "n": ["l" * length], "o": {"k": "o" * length}},
        name="a" * length,
        version="v" * length,
    )


# --- the cut -------------------------------------------------------------------------------------


@pytest.mark.parametrize("length", [0, 1, 79, 80])
def test_a_text_of_up_to_eighty_characters_is_kept_whole_in_every_column(length: int) -> None:
    conn = _all_texts(length)
    assert _finding(conn)["message"] == "m" * length
    assert _finding(conn)["hint"] == "h" * length
    assert _finding(conn)["data_json"] == (
        f'{{"n":["{"l" * length}"],"o":{{"k":"{"o" * length}"}},"s":"{"d" * length}"}}'
    )
    assert _result(conn)["skill_name"] == "a" * length
    assert _run(conn)["claude_version"] == "v" * length


@pytest.mark.parametrize("length", [81, 82, 200, 5000])
def test_a_longer_text_is_cut_to_eighty_characters_in_every_column(length: int) -> None:
    conn = _all_texts(length)
    assert _finding(conn)["message"] == "m" * CUT
    assert _finding(conn)["hint"] == "h" * CUT
    assert _finding(conn)["data_json"] == (
        f'{{"n":["{"l" * CUT}"],"o":{{"k":"{"o" * CUT}"}},"s":"{"d" * CUT}"}}'
    )
    assert _result(conn)["skill_name"] == "a" * CUT
    assert _run(conn)["claude_version"] == "v" * CUT


@pytest.mark.parametrize("char", ["é", "日", "😀", "\u200b"])
def test_the_cut_counts_characters_not_bytes(char: str) -> None:
    conn = _store(message=char * 100)
    assert _finding(conn)["message"] == char * CUT


def test_the_cut_keeps_the_first_characters_not_the_last() -> None:
    text = "".join(chr(ord("a") + index % 26) for index in range(200))
    assert _finding(_store(message=text))["message"] == text[:CUT]


def test_the_data_of_a_finding_is_cut_at_every_depth() -> None:
    long = "x" * 200
    data: dict[str, object] = {"a": [[long, {"b": (long, long)}], long], "c": {"d": {"e": long}}}
    stored = _finding(_store(data=data))["data_json"]
    short = "x" * CUT
    assert stored == (
        f'{{"a":[["{short}",{{"b":["{short}","{short}"]}}],"{short}"],"c":{{"d":{{"e":"{short}"}}}}}}'
    )


def test_a_path_a_hash_a_rule_id_and_a_key_of_the_data_are_not_cut() -> None:
    long_file = "d/" * 100 + "SKILL.md"
    long_path = "p/" * 100
    long_key = "k" * 200
    conn = new_db()
    shown = skill_result(
        long_path,
        findings=[rule_finding(file=long_file, data={long_key: 1})],
    )
    record(conn, lint_report(shown))
    assert _result(conn)["skill_path"] == long_path
    assert _finding(conn)["file"] == long_file
    assert _finding(conn)["data_json"] == f'{{"{long_key}":1}}'
    assert _result(conn)["skill_sha256"] == SHA_A


# --- blank text ----------------------------------------------------------------------------------


@pytest.mark.parametrize("blank", BLANKS)
def test_a_blank_text_is_stored_as_it_is_in_every_column(blank: str) -> None:
    conn = _store(message=blank, hint=blank, data={"s": blank}, name=blank, version=blank)
    assert _finding(conn)["message"] == blank
    assert _finding(conn)["hint"] == blank
    assert _finding(conn)["data_json"] == f'{{"s":{json.dumps(blank, ensure_ascii=False)}}}'
    assert _result(conn)["skill_name"] == blank
    assert _run(conn)["claude_version"] == blank


def test_an_empty_text_is_stored_as_an_empty_text_not_as_null() -> None:
    conn = _store(message="", hint="", name="", version="")
    assert _finding(conn)["message"] == ""
    assert _finding(conn)["hint"] == ""
    assert _result(conn)["skill_name"] == ""
    assert _run(conn)["claude_version"] == ""


@pytest.mark.parametrize("blank", BLANKS)
def test_a_blank_text_is_not_trimmed_before_or_after_the_cut(blank: str) -> None:
    text = blank + "x" * 100
    assert _finding(_store(message=text))["message"] == text[:CUT]


# --- the redactor --------------------------------------------------------------------------------


def test_the_redactor_is_given_exactly_the_text_of_the_author_and_of_the_tool() -> None:
    seen: list[str] = []

    def spy(text: str) -> str:
        seen.append(text)
        return text

    data: dict[str, object] = {"k": "v1", "n": 5, "f": 1.5, "t": True, "z": None, "l": ["v2", 7]}
    _store(spy, message="the message", hint="the hint", data=data, name="the name", version="9.9.9")
    assert sorted(seen) == sorted(
        ["the message", "the hint", "v1", "v2", "the name", "9.9.9"],
    )


def test_the_redactor_is_not_asked_about_a_missing_hint_name_or_version() -> None:
    seen: list[str] = []

    def spy(text: str) -> str:
        seen.append(text)
        return text

    _store(spy, message="m", hint=None, data={}, name=None, version=None)
    assert seen == ["m"]


def test_the_redactor_is_given_the_whole_text_and_what_it_returns_is_cut_afterwards() -> None:
    seen: list[str] = []

    def padding(text: str) -> str:
        seen.append(text)
        return text + "Z" * 100

    conn = _store(padding, message="m" * 200, hint=None, name=None, version=None)
    assert seen == ["m" * 200]
    assert _finding(conn)["message"] == "m" * CUT


def test_what_the_redactor_returns_is_what_is_stored() -> None:
    conn = _store(
        str.upper,
        message="the message",
        hint="the hint",
        data={"key": "value", "list": ["item"]},
        name="the name",
        version="v1",
    )
    assert _finding(conn)["message"] == "THE MESSAGE"
    assert _finding(conn)["hint"] == "THE HINT"
    assert _finding(conn)["data_json"] == '{"key":"VALUE","list":["ITEM"]}'
    assert _result(conn)["skill_name"] == "THE NAME"
    assert _run(conn)["claude_version"] == "V1"


def test_the_paths_the_hash_the_rule_the_source_and_the_numbers_are_not_redacted() -> None:
    conn = _store(
        str.upper,
        data={"count": 3, "ratio": 1.5, "flag": False, "none": None},
        file="skills/demo/SKILL.md",
        path="skills/demo",
    )
    assert _finding(conn)["file"] == "skills/demo/SKILL.md"
    assert _finding(conn)["rule_id"] == "SK-TST-001"
    assert _finding(conn)["source"] == "yakiire"
    assert _finding(conn)["severity"] == "warn"
    assert _finding(conn)["data_json"] == '{"count":3,"flag":false,"none":null,"ratio":1.5}'
    assert _result(conn)["skill_path"] == "skills/demo"
    assert _result(conn)["skill_sha256"] == SHA_A
    assert _result(conn)["gate"] == "fail"
    assert _run(conn)["tier"] == "core"
    assert _run(conn)["targets_json"] == '["claude-code","agent-skills"]'


def test_a_key_of_the_data_is_not_redacted() -> None:
    conn = _store(str.upper, data={"lower": "x"})
    assert _finding(conn)["data_json"] == '{"lower":"X"}'


# --- the real redaction layer --------------------------------------------------------------------


def _leaks(text: str, secret: str) -> bool:
    return any(secret[start : start + FRAGMENT] in text for start in range(len(secret) - FRAGMENT))


def test_a_secret_at_the_end_of_a_message_is_replaced_before_the_cut() -> None:
    token = github_token()
    conn = _store(message="x" * 70 + token, ctx=LintContext())
    assert _finding(conn)["message"] == "x" * 70 + "<redacted>"
    assert len(_finding(conn)["message"]) == CUT


def test_a_secret_that_straddles_the_cut_leaves_no_piece_of_itself() -> None:
    token = github_token()
    conn = _store(message="y" * 75 + token, ctx=LintContext())
    assert _finding(conn)["message"] == "y" * 75 + "<reda"
    assert not _leaks(dump(conn), token)


def test_a_secret_before_the_text_is_replaced_and_the_text_after_it_kept() -> None:
    token = github_token()
    conn = _store(message=token + " and the rest", ctx=LintContext())
    assert _finding(conn)["message"] == "<redacted> and the rest"


def test_a_secret_in_the_hint_the_data_the_name_and_the_version_is_replaced() -> None:
    token = github_token()
    key = aws_access_key()
    conn = _store(
        hint="see " + key,
        data={"a": ["z", {"b": token}]},
        name=token,
        version="1.2.3 " + token,
        ctx=LintContext(),
    )
    assert _finding(conn)["hint"] == "see <redacted>"
    assert _finding(conn)["data_json"] == '{"a":["z",{"b":"<redacted>"}]}'
    assert _result(conn)["skill_name"] == "<redacted>"
    assert _run(conn)["claude_version"] == "1.2.3 <redacted>"
    text = dump(conn)
    assert not _leaks(text, token)
    assert not _leaks(text, key)


def test_a_secret_cut_by_the_80_characters_of_a_long_data_value_leaves_no_piece() -> None:
    token = github_token()
    conn = _store(data={"v": "q" * 60 + token + "r" * 100}, ctx=LintContext())
    assert not _leaks(dump(conn), token)
    stored = _finding(conn)["data_json"]
    assert stored == '{"v":"' + "q" * 60 + "<redacted>" + "r" * 10 + '"}'


def test_the_context_redactor_is_the_real_redaction_layer_unless_one_is_given() -> None:
    token = github_token()
    conn = _store(message=token, ctx=LintContext())
    assert _finding(conn)["message"] == "<redacted>"


def test_a_redactor_that_keeps_the_text_stores_what_it_is_given_up_to_the_cut() -> None:
    token = github_token()
    conn = _store(message=token, ctx=context(keep_text))
    assert _finding(conn)["message"] == token


# --- text the database cannot hold ----------------------------------------------------------------


def test_a_lone_surrogate_is_stored_as_its_escape_in_every_column() -> None:
    conn = _store(
        message="a\udcffb",
        hint="c\udcffd",
        data={"k\udcff": "e\udcfff", "list": ["g\udcffh"]},
        name="n\udcff",
        version="v\udcff",
        file="f\udcff/SKILL.md",
        path="p\udcff",
    )
    assert _finding(conn)["message"] == "a\\udcffb"
    assert _finding(conn)["hint"] == "c\\udcffd"
    assert _finding(conn)["data_json"] == '{"k\\\\udcff":"e\\\\udcfff","list":["g\\\\udcffh"]}'
    assert _result(conn)["skill_name"] == "n\\udcff"
    assert _run(conn)["claude_version"] == "v\\udcff"
    assert _finding(conn)["file"] == "f\\udcff/SKILL.md"
    assert _result(conn)["skill_path"] == "p\\udcff"


def test_the_escape_of_a_surrogate_is_made_before_the_cut() -> None:
    conn = _store(message="x" * 79 + "\udcff")
    assert _finding(conn)["message"] == "x" * 79 + "\\"
    assert len(_finding(conn)["message"]) == CUT


def test_text_with_no_surrogate_is_not_touched_by_the_escape() -> None:
    text = "back\\slash \\udcff literal and é日本😀"
    assert _finding(_store(message=text))["message"] == text


# --- the data as JSON ----------------------------------------------------------------------------


def test_the_data_is_canonical_json_sorted_compact_and_in_utf_8() -> None:
    data: dict[str, object] = {
        "z": 1,
        "a": {"y": [1, 2.5, True, None], "b": "é日本"},
        "s": frozenset({"b", "a"}),
        "t": ("x", "y"),
    }
    stored = _finding(_store(data=data))["data_json"]
    assert stored == '{"a":{"b":"é日本","y":[1,2.5,true,null]},"s":["a","b"],"t":["x","y"],"z":1}'


def test_no_data_is_an_empty_object() -> None:
    assert _finding(_store(data={}))["data_json"] == "{}"


def test_the_redactor_sees_the_text_as_it_is_before_a_surrogate_is_escaped() -> None:
    seen: list[str] = []

    def spy(text: str) -> str:
        seen.append(text)
        return text.upper()

    conn = _store(spy, message="ab\udcffcd", hint=None, name=None, version=None)
    assert seen == ["ab\udcffcd"]
    assert _finding(conn)["message"] == "AB\\udcffCD"


@pytest.mark.parametrize("blank", BLANKS)
def test_a_blank_only_path_file_and_key_are_stored_as_they_are(blank: str) -> None:
    conn = new_db()
    shown = skill_result(blank, findings=[rule_finding(file=blank, data={blank: "x"})])
    record(conn, lint_report(shown))
    assert _result(conn)["skill_path"] == blank
    assert _finding(conn)["file"] == blank
    assert _finding(conn)["data_json"] == f'{{{json.dumps(blank)}:"x"}}'
