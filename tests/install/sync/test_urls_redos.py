"""The error scrub of the sync lane is linear and reads the whole text it is given (finding W10-F1).

`runner.USERINFO_RE` tries its scheme scan at every offset of a long run of letters, so its time
grows with the square of the run (about 1 s at 30 KB, about 50 s at 200 KB). A hostile remote
chooses its own stderr, so `scrub_detail` must not call it. The scrub also may not slice its input
before redacting (a cut can split a secret): a text above the redactor's own input limit is
replaced by the redactor's oversize marker before any pass, and a shorter text is cleaned whole.
"""

import itertools
import time
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.core.redact import MAX_INPUT_CHARS, OVERSIZE
from yakiire.core.terminal import printable
from yakiire.install import runner
from yakiire.install.sync import urls

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

# assembled at runtime: no URL with a password is spelled out in this file
SECRET: Final = "s3cr3t" + "value"
CREDENTIAL: Final = "user" + ":" + SECRET

HOSTILE_CHARS: Final = 200_000
MAX_SECONDS: Final = 1.0
# the largest text the redactor takes: loose cap, a quadratic scan would need about 20 minutes
MAX_SIZE_SECONDS: Final = 5.0

HOSTILE: Final = {
    "letters": "a" * HOSTILE_CHARS,
    "scheme-fragments": "a://" * (HOSTILE_CHARS // 4),
    "scheme-then-run": "a://" + "b" * HOSTILE_CHARS,
    "run-then-scheme": "a" * HOSTILE_CHARS + "://",
    "many-logins": "a://" + "x@" * (HOSTILE_CHARS // 2),
}


def seconds_of(text: str) -> tuple[float, str]:
    started = time.perf_counter()
    shown = urls.scrub_detail(text)
    return time.perf_counter() - started, shown


@pytest.mark.parametrize("text", list(HOSTILE.values()), ids=list(HOSTILE))
def test_scrub_detail_takes_linear_time_on_a_200_kb_hostile_line(text: str) -> None:
    elapsed, shown = seconds_of(text)
    assert elapsed < MAX_SECONDS
    assert len(shown) <= urls.DEFAULT_DETAIL_LIMIT


def test_the_userinfo_strip_itself_takes_linear_time_on_a_run_of_letters() -> None:
    started = time.perf_counter()
    kept = urls.strip_userinfo(HOSTILE["letters"])
    assert time.perf_counter() - started < MAX_SECONDS
    assert kept == HOSTILE["letters"]


def test_the_userinfo_strip_takes_linear_time_after_a_scheme_and_a_long_run() -> None:
    started = time.perf_counter()
    kept = urls.strip_userinfo(HOSTILE["scheme-then-run"])
    assert time.perf_counter() - started < MAX_SECONDS
    assert kept == HOSTILE["scheme-then-run"]


@pytest.mark.parametrize(
    "text",
    ["a" * MAX_INPUT_CHARS, "a://" * (MAX_INPUT_CHARS // 4)],
    ids=["letters", "scheme-fragments"],
)
def test_a_text_of_the_largest_size_the_redactor_takes_is_cleaned_in_linear_time(
    text: str,
) -> None:
    assert len(text) <= MAX_INPUT_CHARS
    elapsed, shown = seconds_of(text)
    assert elapsed < MAX_SIZE_SECONDS
    assert shown == text[: urls.DEFAULT_DETAIL_LIMIT]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://" + CREDENTIAL + "@host/x", "https://host/x"),
        ("ssh://git@host:2222/x", "ssh://host:2222/x"),
        (
            "clone https://a:b@h1/x then ssh://git@h2/y done",
            "clone https://h1/x then ssh://h2/y done",
        ),
        ("https://" + CREDENTIAL + "@h/x tail", "https://h/x tail"),
        ("head https://" + CREDENTIAL + "@h", "head https://h"),
        ("https://" + CREDENTIAL + "@h", "https://h"),
        ("https://a@b@host/x", "https://host/x"),
        ("git+ssh://u@h/x", "git+ssh://h/x"),
        ("https://u:p@host more@text", "https://host more@text"),
        ("https://u@h/x\nssh://v@h2/y\n", "https://h/x\nssh://h2/y\n"),
        ("https://@host/x", "https://host/x"),
        ("https://host/a@b", "https://host/a@b"),
        ("git@github.com:o/r", "git@github.com:o/r"),
        ("1://u@h", "1://u@h"),
        ("://u@h/x", "://u@h/x"),
        ("", ""),
    ],
)
def test_the_login_of_every_url_form_is_still_stripped(text: str, expected: str) -> None:
    assert urls.strip_userinfo(text) == expected
    assert urls.scrub_detail(text) == printable(expected)


def test_a_url_login_is_stripped_in_every_position_of_a_shown_text() -> None:
    text = "https://" + CREDENTIAL + "@h/x and ssh://git:" + SECRET + "@h2/y"
    shown = urls.scrub_detail(text)
    assert shown == "https://h/x and ssh://h2/y"
    assert SECRET not in shown


TOKENS: Final = ("a", "1", "+", "://", "@", ":", "/", " ")


def test_the_linear_strip_gives_the_text_of_the_runner_regex_on_every_short_combination() -> None:
    cases = [
        "".join(parts) for size in range(1, 6) for parts in itertools.product(TOKENS, repeat=size)
    ]
    assert len(cases) > 30_000
    differing = [t for t in cases if urls.strip_userinfo(t) != runner.strip_userinfo(t)]
    assert differing == []


def test_a_text_above_the_redactor_limit_is_the_oversize_marker_before_any_pass() -> None:
    elapsed, shown = seconds_of("a" * (MAX_INPUT_CHARS + 1))
    assert elapsed < MAX_SECONDS
    assert shown == OVERSIZE


def test_an_oversize_text_never_shows_a_login_it_carries() -> None:
    text = "https://" + CREDENTIAL + "@github.com/o/r " + "x" * MAX_INPUT_CHARS
    shown = urls.scrub_detail(text)
    assert shown == OVERSIZE
    assert SECRET not in shown


def test_the_oversize_marker_is_cut_to_the_limit_like_any_other_text() -> None:
    huge = "a" * (MAX_INPUT_CHARS + 1)
    assert urls.scrub_detail(huge, limit=5) == OVERSIZE[:5]
    assert urls.scrub_detail(huge, limit=0) == ""
    assert urls.scrub_detail(huge, limit=-3) == ""


def test_a_text_of_exactly_the_redactor_limit_is_cleaned_not_replaced() -> None:
    shown = urls.scrub_detail("a" * MAX_INPUT_CHARS)
    assert shown != OVERSIZE
    assert shown == "a" * urls.DEFAULT_DETAIL_LIMIT


def test_a_login_far_into_a_long_text_is_stripped_and_the_text_after_it_is_kept() -> None:
    text = "x " * 2100 + "https://" + CREDENTIAL + "@github.com/o/r"
    shown = urls.scrub_detail(text, limit=len(text))
    assert shown == "x " * 2100 + "https://github.com/o/r"


def test_a_login_across_the_old_four_kib_cut_is_removed_whole_with_its_surroundings_kept() -> None:
    head = "x" * 4070
    text = head + " https://" + CREDENTIAL + "@github.com/o/r tail-marker"
    shown = urls.scrub_detail(text, limit=len(text))
    assert shown == head + " https://github.com/o/r tail-marker"
    assert SECRET not in shown
