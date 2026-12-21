"""S05 pipeline M3, unit U2: `yakiire.dash.names`, the one door from a skill key to a file name."""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from tests.dash import support
from yakiire.dash.names import (
    HEALTH_FILE,
    INDEX_FILE,
    MARKER_NAME,
    PAGE_NAME_PATTERN,
    SKILL_KEY_PATTERN,
    SKILLS_DIR,
    page_name,
)

# the longest key: a 64 character name, a colon and another 64 character name
LONGEST_KEY = "a" * 64 + ":" + "b" * 64


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


def test_constants() -> None:
    assert MARKER_NAME == ".yakiire-dash.json"
    assert INDEX_FILE == "index.html"
    assert HEALTH_FILE == "health.html"
    assert SKILLS_DIR == "skills"


@pytest.mark.parametrize(
    ("key", "name"),
    [
        ("alpha", "skills/alpha.html"),
        ("probe-plug:plug-skill", "skills/probe-plug~plug-skill.html"),
        ("invalid:0123456789ab", "skills/invalid~0123456789ab.html"),
        ("a", "skills/a.html"),
        ("A.b_c-d", "skills/A.b_c-d.html"),
        ("0lead", "skills/0lead.html"),
        ("a..b", "skills/a..b.html"),
        ("trail.", "skills/trail..html"),
    ],
)
def test_page_name_table(key: str, name: str) -> None:
    assert page_name(key) == name


@pytest.mark.parametrize(
    "key",
    [
        "",
        "..",
        ".",
        "../x",
        "a/b",
        "/abs",
        "a\\b",
        "a\x00b",
        "x" * 65,
        "x" * 64 + ":" + "y" * 65,
        "x" * 130,
        "a:b:c",
        ":b",
        "a:",
        "a: b",
        "a b",
        "é",
        "alpha\u00e9",
        "\uff21lpha",
        ".hidden",
        "-flag",
        "_under",
        "a:.b",
        "a:-b",
        "alpha\n",
        "\nalpha",
        "alpha\r\n",
        "alpha ",
        "a~b",
    ],
)
def test_page_name_refuses_a_hostile_key(key: str) -> None:
    with pytest.raises(ValueError, match="not a valid skill key"):
        page_name(key)


def test_the_refusal_does_not_echo_the_key() -> None:
    with pytest.raises(ValueError) as caught:
        page_name("../etc/passwd\x1b[31m")
    assert "passwd" not in str(caught.value)
    assert "\x1b" not in str(caught.value)


def test_a_newline_suffix_is_refused_by_the_pattern_itself() -> None:
    assert SKILL_KEY_PATTERN.fullmatch("alpha") is not None
    assert SKILL_KEY_PATTERN.fullmatch("alpha\n") is None
    assert PAGE_NAME_PATTERN.fullmatch("index.html\n") is None


def test_the_longest_valid_key_gives_a_name_under_255_bytes() -> None:
    name = page_name(LONGEST_KEY)
    file_name = name.removeprefix("skills/")
    assert len(file_name.encode("utf-8")) == 134
    assert len(file_name.encode("utf-8")) < 255
    assert PAGE_NAME_PATTERN.fullmatch(name) is not None


def _generated_keys() -> list[str]:
    alphabet = ["a", "Z", "0", ".", "_", "-"]
    names = [
        "".join(letters)
        for size in (1, 2, 3)
        for letters in itertools.product(alphabet, repeat=size)
        if letters[0] not in ".-_"
    ]
    plain = names[:60]
    return [*names, *(f"{left}:{right}" for left in plain for right in plain)]


def test_page_name_is_injective_over_generated_valid_keys() -> None:
    keys = _generated_keys()
    assert len(keys) > 3000
    assert len(set(keys)) == len(keys)
    names = [page_name(key) for key in keys]
    assert len(set(names)) == len(keys)


def test_a_colon_and_an_underscore_do_not_collide() -> None:
    assert page_name("a:b") != page_name("a_b")
    assert page_name("a:b") != page_name("a-b")
    assert page_name("a:b") != page_name("a.b")


def test_no_result_holds_a_slash_beyond_the_skills_prefix() -> None:
    for key in [*_generated_keys()[::37], LONGEST_KEY, "probe-plug:plug-skill"]:
        name = page_name(key)
        assert name.startswith("skills/")
        rest = name.removeprefix("skills/")
        assert "/" not in rest
        assert "\\" not in rest
        assert ":" not in rest
        assert rest.endswith(".html")
        assert PAGE_NAME_PATTERN.fullmatch(name) is not None


@pytest.mark.parametrize(
    "name",
    [
        "index.html",
        "health.html",
        "skills/alpha.html",
        "skills/probe-plug~plug-skill.html",
        "skills/" + "x" * 140 + ".html",
        "skills/a.html",
    ],
)
def test_page_name_pattern_accepts_the_pages_of_a_build(name: str) -> None:
    assert PAGE_NAME_PATTERN.fullmatch(name) is not None


@pytest.mark.parametrize(
    "name",
    [
        "",
        "../x.html",
        "/etc/x",
        "/index.html",
        "skills/../x.html",
        "skills/a/b.html",
        "skills/.html",
        "skills/" + "x" * 141 + ".html",
        "skills/a.htm",
        "skills/a.html/",
        "skills/a b.html",
        "skills/a:b.html",
        "skills\\a.html",
        "other/a.html",
        "index.htm",
        "index.html ",
        "health.html\n",
        ".yakiire-dash.json",
        "skills/a\x00.html",
        "skills/é.html",
    ],
)
def test_page_name_pattern_refuses_everything_else(name: str) -> None:
    assert PAGE_NAME_PATTERN.fullmatch(name) is None
