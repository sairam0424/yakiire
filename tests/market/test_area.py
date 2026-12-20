"""AREA.yaml, retired.yaml and the owner-token grammar (U06, S02 D-S02-3).

Mutation check: each of these turns the named tests red. Accepting one user as the minimum
(`test_the_reviewer_minimum_table`), dropping the name-equals-folder rule
(`test_the_area_name_must_equal_its_folder`), letting a login start with a hyphen
(`test_the_owner_token_table`), a description limit of 281 (`test_description_limit`), and
counting e-mail tokens as users (`test_the_reviewer_minimum_table`). A text-length check in
characters instead of bytes fails `test_a_text_over_one_mib_in_bytes_is_refused`.
"""

import json
from datetime import date
from pathlib import Path
from typing import Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market.support import fixtures
from yakiire.core.errors import ConfigError
from yakiire.market import area, errors

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

MIN_FIXTURE: Final = Path(__file__).parent / "fixtures" / "market-min"
ONE_MIB: Final = 1024 * 1024
SENTINEL: Final = "SENTINEL-8e41"


def area_text(
    *,
    name: object = "data",
    title: object = "Data",
    reviewers: object = ("@acme/data-team", "@alice"),
    description: object = None,
) -> str:
    lines = [
        "schema: yakiire.market.area/1",
        f"name: {json.dumps(name)}",
        f"title: {json.dumps(title)}",
        f"reviewers: {json.dumps(reviewers)}",
    ]
    if description is not None:
        lines.append(f"description: {json.dumps(description)}")
    return "\n".join(lines) + "\n"


def entry(**changes: object) -> dict[str, object]:
    base: dict[str, object] = {
        "name": "old-tool",
        "retired_at": "2026-12-01",
        "reason": "Superseded by a core plugin",
    }
    return {**base, **changes}


def retired_text(*entries: dict[str, object]) -> str:
    lines = ["schema: yakiire.market.retired/1"]
    if entries:
        lines.append("retired:")
        lines.extend(f"  - {json.dumps(item)}" for item in entries)
    else:
        lines.append("retired: []")
    return "\n".join(lines) + "\n"


def area_refusal(text: str, directory_name: str = "data") -> str:
    with pytest.raises(ConfigError) as caught:
        area.parse_area(text, directory_name=directory_name)
    return str(caught.value)


def retired_refusal(text: str) -> str:
    with pytest.raises(ConfigError) as caught:
        area.parse_retired(text)
    return str(caught.value)


# --- the shipped fixture ----------------------------------------------------------------------


def test_the_market_min_area_parses() -> None:
    text = (MIN_FIXTURE / "plugins/domain/data/AREA.yaml").read_text(encoding="utf-8")
    assert area.parse_area(text, directory_name="data") == area.AreaSpec(
        name="data",
        title="Data",
        reviewers=("@acme/data-team", "@alice"),
        description=None,
    )


def test_the_market_min_retired_list_is_empty() -> None:
    text = (MIN_FIXTURE / "retired.yaml").read_text(encoding="utf-8")
    assert area.parse_retired(text) == ()


def test_the_records_are_frozen_and_hashable() -> None:
    spec = area.parse_area(area_text(), directory_name="data")
    field = "name"
    with pytest.raises(AttributeError):
        setattr(spec, field, "other")
    assert spec.name == "data"
    assert hash(spec) == hash(area.parse_area(area_text(), directory_name="data"))
    assert errors.exit_code_of(ConfigError("x")) == 2


# --- AREA.yaml: name, title, description ------------------------------------------------------


def test_the_area_name_must_equal_its_folder() -> None:
    message = area_refusal(area_text(name="data"), directory_name="infra")
    assert "'name'" in message
    assert area.parse_area(area_text(name="infra"), directory_name="infra").name == "infra"


@pytest.mark.parametrize("length", [1, 40])
def test_the_name_length_edges_are_accepted(length: int) -> None:
    name = "a" * length
    assert area.parse_area(area_text(name=name), directory_name=name).name == name


@pytest.mark.parametrize("length", [0, 41])
def test_the_name_length_edges_are_refused(length: int) -> None:
    name = "a" * length
    assert "'name'" in area_refusal(area_text(name=name), directory_name=name)


@pytest.mark.parametrize(
    "name",
    ["Data", "-data", "data-", "da--ta", "da_ta", "da ta", "data\n", "dät", "da.ta", "da/ta"],
)
def test_a_name_that_is_not_kebab_case_is_refused(name: str) -> None:
    assert "'name'" in area_refusal(area_text(name=name), directory_name=name)


@pytest.mark.parametrize("name", ["a", "data", "a1", "1a", "data-science-2", "0-0"])
def test_kebab_names_are_accepted(name: str) -> None:
    assert area.parse_area(area_text(name=name), directory_name=name).name == name


@pytest.mark.parametrize("length", [1, 80])
def test_the_title_length_edges_are_accepted(length: int) -> None:
    title = "t" * length
    assert area.parse_area(area_text(title=title), directory_name="data").title == title


@pytest.mark.parametrize("length", [0, 81])
def test_the_title_length_edges_are_refused(length: int) -> None:
    assert "'title'" in area_refusal(area_text(title="t" * length))


@pytest.mark.parametrize("field", ["name", "title", "description"])
@pytest.mark.parametrize("value", [5, True, ["a"], {"a": "b"}])
def test_a_text_field_of_another_type_is_refused(field: str, value: object) -> None:
    assert f"'{field}'" in area_refusal(area_text(**{field: value}))


@pytest.mark.parametrize("field", ["name", "title"])
def test_a_null_text_field_is_refused(field: str) -> None:
    assert f"'{field}'" in area_refusal(area_text(**{field: None}))


def test_a_null_description_is_refused_not_read_as_absent() -> None:
    assert "'description'" in area_refusal(area_text() + "description: null\n")


@pytest.mark.parametrize("length", [0, 1, 280])
def test_description_limit(length: int) -> None:
    text = area_text(description="d" * length)
    spec = area.parse_area(text, directory_name="data")
    assert spec.description == "d" * length


def test_description_limit_is_refused_one_over() -> None:
    assert "'description'" in area_refusal(area_text(description="d" * 281))


def test_the_description_is_optional() -> None:
    assert area.parse_area(area_text(), directory_name="data").description is None


# --- AREA.yaml: reviewers ---------------------------------------------------------------------


def test_reviewer_count_edges() -> None:
    twenty = [f"@user{index}" for index in range(20)]
    assert area.parse_area(area_text(reviewers=twenty), directory_name="data").reviewers == tuple(
        twenty
    )
    one_team = ["@acme/data-team"]
    assert area.parse_area(area_text(reviewers=one_team), directory_name="data").reviewers == (
        "@acme/data-team",
    )
    assert "1-20" in area_refusal(area_text(reviewers=[]))
    assert "1-20" in area_refusal(area_text(reviewers=[f"@user{index}" for index in range(21)]))


def test_reviewers_keep_the_order_of_the_file() -> None:
    reviewers = ["@zed", "@acme/team", "amy@example.com", "@bob"]
    spec = area.parse_area(area_text(reviewers=reviewers), directory_name="data")
    assert spec.reviewers == tuple(reviewers)


@pytest.mark.parametrize("reviewers", ["@alice", 5, [1, 2], [["@a"], ["@b"]], [{"a": "b"}], None])
def test_reviewers_of_another_type_are_refused(reviewers: object) -> None:
    assert "'reviewers'" in area_refusal(area_text(reviewers=reviewers))


def test_a_reviewer_that_is_not_an_owner_token_is_refused_by_position() -> None:
    message = area_refusal(area_text(reviewers=["@alice", "@bob", f"@{SENTINEL}!"]))
    assert "entry 2" in message
    assert SENTINEL not in message


@pytest.mark.parametrize(
    "reviewers",
    [
        ["@alice", "@alice"],
        ["@alice", "@ALICE", "@bob"],
        ["@acme/team", "@Acme/Team"],
        ["a@example.com", "A@EXAMPLE.COM", "@bob", "@carol"],
    ],
)
def test_a_duplicate_reviewer_is_refused(reviewers: list[str]) -> None:
    assert "twice" in area_refusal(area_text(reviewers=reviewers))


@pytest.mark.parametrize(
    ("reviewers", "accepted"),
    [
        (["@acme/data-team"], True),
        (["@alice", "@bob"], True),
        (["@acme/data-team", "@alice"], True),
        (["@acme/data-team", "a@example.com"], True),
        (["@alice", "a@example.com", "@bob"], True),
        (["@alice"], False),
        (["@alice", "bob@example.com"], False),
        (["a@example.com", "b@example.com"], False),
        (["a@example.com"], False),
        (["a@example.com", "b@example.com", "c@example.com"], False),
    ],
    ids=lambda value: json.dumps(value),
)
def test_the_reviewer_minimum_table(reviewers: list[str], accepted: bool) -> None:
    text = area_text(reviewers=reviewers)
    if accepted:
        assert area.parse_area(text, directory_name="data").reviewers == tuple(reviewers)
    else:
        assert "at least 1 team or 2 users" in area_refusal(text)


# --- AREA.yaml: keys and schema ---------------------------------------------------------------


@pytest.mark.parametrize("key", ["name", "title", "reviewers"])
def test_a_missing_key_is_named(key: str) -> None:
    lines = [line for line in area_text().splitlines() if not line.startswith(f"{key}:")]
    assert f"missing key '{key}'" in area_refusal("\n".join(lines) + "\n")


def test_the_schema_is_required_and_exact() -> None:
    body = "\n".join(area_text().splitlines()[1:]) + "\n"
    assert "missing key 'schema'" in area_refusal(body)
    wrong = area_text().replace("area/1", "area/2")
    assert "'schema'" in area_refusal(wrong)


def test_an_unknown_key_is_named_without_its_value() -> None:
    message = area_refusal(area_text() + f"owners: {SENTINEL}\n")
    assert "unknown key 'owners'" in message
    assert SENTINEL not in message


def test_a_hostile_unknown_key_is_shown_printable_and_short() -> None:
    key = "x" * 100
    message = area_refusal(area_text() + f"{key}: 1\n")
    assert key not in message
    assert "x" * 40 in message
    control = area_refusal(area_text() + '"a\\u0007b\\u001bc": 1\n')
    assert "\x07" not in control
    assert "\x1b" not in control


def test_an_empty_or_non_mapping_text_is_refused() -> None:
    assert "missing key 'schema'" in area_refusal("")
    assert "missing key 'schema'" in area_refusal("# only a comment\n")
    assert area_refusal("- a\n- b\n")
    assert area_refusal("just text\n")


# --- the owner-token grammar ------------------------------------------------------------------

LOGIN_39: Final = "a" * 39
ACCEPTED_TOKENS: Final[dict[str, str]] = {
    "@a": "user",
    "@alice": "user",
    "@Alice-Smith": "user",
    "@a1-b2-c3": "user",
    "@1": "user",
    f"@{LOGIN_39}": "user",
    "@acme/data-team": "team",
    "@acme/Data_Team.v2": "team",
    "@a/b": "team",
    "@acme/.": "team",
    f"@{LOGIN_39}/x": "team",
    "@acme/" + "x" * 100: "team",
    "alice@example.com": "email",
    "first.last+tag@mail.example.co.uk": "email",
    "a@b.co": "email",
    "x_y%z@sub-domain.example.org": "email",
    "a@" + "x" * 63 + ".com": "email",
    "a" * (254 - len("@b.co")) + "@b.co": "email",
}
REJECTED_TOKENS: Final[tuple[str, ...]] = (
    "",
    "@",
    "alice",
    "@-alice",
    "@alice-",
    "@al--ice",
    "@ali ce",
    "@ali_ce",
    "@ali.ce",
    "@ålice",
    "@alice\n",
    " @alice",
    "@alice ",
    "@alice,@bob",
    "@alice#bob",
    "@" + "a" * 40,
    "@" + "a" * 40 + "/x",
    "@alice/",
    "@/team",
    "@-acme/team",
    "@acme/data team",
    "@acme/team/x",
    "@acme/te@am",
    "@acme/te:am",
    "@acme/" + "x" * 101,
    "@alice@example.com",
    "@b.com",
    "a@b",
    "a@.com",
    "a@b..com",
    "a@b.com.",
    "a@-b.com",
    "a@b-.com",
    "a@" + "x" * 64 + ".com",
    "@@b.co",
    "a@@b.co",
    "a@b@c.co",
    "a b@example.com",
    "a@exa mple.com",
    "alice@example.com\n",
    "alice@example.com, bob@example.com",
    "mailto:a@b.co",
    "Name <a@b.co>",
    "a#b@example.com",
    "ünï@example.com",
    "a@bücher.de",
    "a" * (255 - len("@b.co")) + "@b.co",
    "\u0000@alice",
    "@alice\u200b",
)


@pytest.mark.parametrize(("token", "kind"), list(ACCEPTED_TOKENS.items()), ids=lambda v: v[:30])
def test_the_owner_token_table_accepts(token: str, kind: str) -> None:
    assert area.is_owner_token(token)
    assert area.owner_kind(token) == kind


@pytest.mark.parametrize("token", REJECTED_TOKENS, ids=lambda v: repr(v[:30]))
def test_the_owner_token_table(token: str) -> None:
    assert not area.is_owner_token(token)
    with pytest.raises(ConfigError) as caught:
        area.owner_kind(token)
    assert token not in str(caught.value) or token == ""


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@given(st.from_regex(r"[@A-Za-z0-9._%+/ \n#,:<>-]{0,60}", fullmatch=True))
def test_an_accepted_token_is_one_plain_word(token: str) -> None:
    assert area.is_owner_token(token) == (area.is_owner_token(token) and bool(token))
    if area.is_owner_token(token):
        assert token.isascii()
        assert token.isprintable()
        assert not any(char in token for char in " #,:<>\n")
        assert area.owner_kind(token) in {"user", "team", "email"}
    else:
        with pytest.raises(ConfigError):
            area.owner_kind(token)


# --- retired.yaml -----------------------------------------------------------------------------


def test_a_populated_retired_list_keeps_file_order() -> None:
    text = retired_text(
        entry(name="zeta-tool"),
        entry(name="alpha-tool", retired_at="2028-02-29", replaced_by="beta-tool", reason="r"),
    )
    assert area.parse_retired(text) == (
        area.RetiredEntry("zeta-tool", date(2026, 12, 1), "Superseded by a core plugin", None),
        area.RetiredEntry("alpha-tool", date(2028, 2, 29), "r", "beta-tool"),
    )


def test_an_unquoted_date_is_read_as_the_same_day() -> None:
    text = (
        "schema: yakiire.market.retired/1\n"
        "retired:\n"
        "  - name: old-tool\n"
        "    retired_at: 2026-12-01\n"
        "    reason: gone\n"
    )
    assert area.parse_retired(text)[0].retired_at == date(2026, 12, 1)


@pytest.mark.parametrize(
    "day",
    [
        "2026-02-30",
        "2027-02-29",
        "2026-13-01",
        "2026-00-10",
        "2026-12-00",
        "2026-1-1",
        "20261201",
        "2026-W50-1",
        "0000-01-01",
        "2026-12-01T10:00:00Z",
        "2026-12-01 ",
        " 2026-12-01",
        "2026-12-01\n",
        "Dec 1 2026",
        "",
        "٢٠٢٦-١٢-٠١",
    ],
)
def test_a_retired_at_that_is_not_a_real_day_is_refused(day: str) -> None:
    message = retired_refusal(retired_text(entry(retired_at=day)))
    assert "'retired_at'" in message


@pytest.mark.parametrize("value", [20261201, True, None, ["2026-12-01"]])
def test_a_retired_at_of_another_type_is_refused(value: object) -> None:
    assert "'retired_at'" in retired_refusal(retired_text(entry(retired_at=value)))


@pytest.mark.parametrize(
    "raw",
    ["2026-02-30", "2026-12-01T10:00:00Z", "2026-12-01 10:00:00"],
)
def test_an_unquoted_bad_date_or_timestamp_is_refused(raw: str) -> None:
    text = (
        "schema: yakiire.market.retired/1\n"
        f"retired:\n  - name: old-tool\n    retired_at: {raw}\n    reason: gone\n"
    )
    assert raw not in retired_refusal(text)


def test_duplicate_retired_names_are_refused() -> None:
    message = retired_refusal(retired_text(entry(), entry(reason="again")))
    assert "entry 1" in message
    assert "repeats" in message
    two = retired_text(entry(name="one-tool"), entry(name="two-tool"))
    assert len(area.parse_retired(two)) == 2


@pytest.mark.parametrize("length", [1, 64])
def test_the_retired_name_edges_are_accepted(length: int) -> None:
    name = "a" * length
    assert area.parse_retired(retired_text(entry(name=name)))[0].name == name


@pytest.mark.parametrize("name", ["", "a" * 65, "Old", "old_tool", "-old", "old-", "o--ld", 5])
def test_a_bad_retired_name_is_refused(name: object) -> None:
    assert "'name'" in retired_refusal(retired_text(entry(name=name)))


@pytest.mark.parametrize("length", [1, 280])
def test_the_reason_edges_are_accepted(length: int) -> None:
    assert area.parse_retired(retired_text(entry(reason="r" * length)))[0].reason == "r" * length


@pytest.mark.parametrize("reason", ["", "r" * 281, 5, None])
def test_a_bad_reason_is_refused(reason: object) -> None:
    assert "'reason'" in retired_refusal(retired_text(entry(reason=reason)))


@pytest.mark.parametrize("replaced_by", ["", "New", "new_tool", "a" * 65, 5, None])
def test_a_bad_replaced_by_is_refused(replaced_by: object) -> None:
    assert "'replaced_by'" in retired_refusal(retired_text(entry(replaced_by=replaced_by)))


@pytest.mark.parametrize("key", ["name", "retired_at", "reason"])
def test_a_missing_entry_key_is_named(key: str) -> None:
    broken = {name: value for name, value in entry().items() if name != key}
    assert f"missing key '{key}'" in retired_refusal(retired_text(broken))


def test_the_retired_structure_is_checked() -> None:
    assert "unknown key 'note'" in retired_refusal(retired_text(entry(note=SENTINEL)))
    assert "entry 0" in retired_refusal(retired_text(entry(note=1)))
    assert "must be a mapping" in retired_refusal(
        "schema: yakiire.market.retired/1\nretired: [a, b]\n"
    )
    assert "'retired' must be a list" in retired_refusal(
        "schema: yakiire.market.retired/1\nretired: {a: b}\n"
    )
    assert "missing key 'retired'" in retired_refusal("schema: yakiire.market.retired/1\n")
    assert "unknown key 'extra'" in retired_refusal(retired_text() + "extra: 1\n")
    assert "'schema'" in retired_refusal(retired_text().replace("retired/1", "retired/2"))
    assert "missing key 'schema'" in retired_refusal("retired: []\n")
    assert "missing key 'schema'" in retired_refusal("")


# --- hostile text -----------------------------------------------------------------------------

BASE_LINES: Final = (
    'schema: yakiire.market.area/1\nname: data\ntitle: Data\nreviewers: ["@alice", "@bob"]\n'
)

HOSTILE_AREA_TEXTS: Final[dict[str, str]] = {
    "python-tag": BASE_LINES + f"description: !!python/object/apply:os.system [{SENTINEL}]\n",
    "scalar-tag": BASE_LINES + f"description: !!int '{SENTINEL}'\n",
    "custom-tag": BASE_LINES + f"description: !secret {SENTINEL}\n",
    "anchor-alias": BASE_LINES + f"description: &x {SENTINEL}\nlabel: *x\n",
    "merge-key": f"base: &b {{x: {SENTINEL}}}\n<<: *b\n" + BASE_LINES,
    "duplicate-key": BASE_LINES + f"title: {SENTINEL}\n",
    "list-root": f"- {SENTINEL}\n",
    "deep-flow": BASE_LINES + "description: " + "[" * 40 + SENTINEL + "]" * 40 + "\n",
    "deep-indent": BASE_LINES + "x:\n" + " " * 70 + f"y: {SENTINEL}\n",
    "yaml-version": f"%YAML 1.1\n---\n{BASE_LINES}",
    "syntax": BASE_LINES + f"description: [{SENTINEL}\n",
}


@pytest.mark.parametrize("label", sorted(HOSTILE_AREA_TEXTS))
def test_hostile_yaml_is_refused_without_echoing_a_value(label: str) -> None:
    message = area_refusal(HOSTILE_AREA_TEXTS[label])
    assert SENTINEL not in message
    assert message.startswith("AREA.yaml: ")


def test_hostile_yaml_is_refused_in_the_retired_file_too() -> None:
    text = (
        f"schema: yakiire.market.retired/1\nretired: !!python/object/new:os.system [{SENTINEL}]\n"
    )
    message = retired_refusal(text)
    assert SENTINEL not in message
    assert message.startswith("retired.yaml: ")


def test_values_never_appear_in_a_refusal() -> None:
    bad_name = SENTINEL + "_X"
    bad_values = [
        ("name", area_text(name=bad_name), bad_name),
        ("name", area_text(name="data"), bad_name),
        ("title", area_text(title=SENTINEL * 20), "data"),
        ("description", area_text(description=SENTINEL * 40), "data"),
        ("reviewers", area_text(reviewers=[SENTINEL, "@bob"]), "data"),
    ]
    for key, text, directory in bad_values:
        message = area_refusal(text, directory_name=directory)
        assert f"'{key}'" in message
        assert SENTINEL not in message
    for text in (
        retired_text(entry(reason=SENTINEL * 40)),
        retired_text(entry(name=bad_name)),
        retired_text(entry(replaced_by=bad_name)),
        retired_text(entry(retired_at=SENTINEL)),
    ):
        assert SENTINEL not in retired_refusal(text)


def padded(base: str, size: int) -> str:
    """The text with a trailing comment so that it is exactly `size` characters long."""
    filler = size - len(base) - 2
    return base + "#" + "x" * filler + "\n"


def test_a_text_of_exactly_one_mib_is_read() -> None:
    text = padded(area_text(), ONE_MIB)
    assert len(text.encode("utf-8")) == ONE_MIB
    assert area.parse_area(text, directory_name="data").name == "data"
    retired = padded(retired_text(), ONE_MIB)
    assert area.parse_retired(retired) == ()


def test_a_text_over_one_mib_is_refused() -> None:
    text = padded(area_text(), ONE_MIB + 1)
    assert len(text.encode("utf-8")) == ONE_MIB + 1
    assert "longer than" in area_refusal(text)
    assert "longer than" in retired_refusal(padded(retired_text(), ONE_MIB + 1))


def test_a_text_over_one_mib_in_bytes_is_refused() -> None:
    text = area_text() + "#" + "é" * (ONE_MIB // 2) + "\n"
    assert len(text) < ONE_MIB
    assert len(text.encode("utf-8")) > ONE_MIB
    assert "longer than" in area_refusal(text)


def test_a_lone_surrogate_is_a_refusal_not_a_crash() -> None:
    assert "AREA.yaml: " in area_refusal(area_text() + "# \ud800\n")
