"""R-5, the path scrubber of the security events (`yakiire.supplychain.events.clean_text`).

A payload never names the user's folders, so a value that holds a path becomes `<path>`. The
scrubber used to see a path only at the start of the text or right after a space: "cannot read
(/Users/alice/x)", "path=/home/alice/.ssh/id", "'/Users/a/b'", "<file:///Users/a/x>" and
"a,/home/b/c" came back unchanged. A path now starts also after one of `= ( [ { < " ' : , ;` and
after the scheme `file://`. An origin ("git:github.com/o/r"), an identity URL and ordinary text with
a slash ("and/or", "a/b", "1/2") stay what they are. The scrubber must also stay linear on a hostile
text (the ratio contract: four times the text takes under eight times as long).
"""

import inspect
import time
from collections.abc import Callable
from typing import Final

import pytest

from tests.supplychain.store_support import TOKEN
from yakiire.supplychain import events

PLACEHOLDER: Final = "<path>"

BECOMES_PLACEHOLDER: Final[list[str]] = [
    # the five texts of the finding
    "cannot read (/Users/alice/x)",
    "path=/home/alice/.ssh/id",
    "'/Users/a/b'",
    "<file:///Users/a/x>",
    "a,/home/b/c",
    # each boundary character on its own
    '"/Users/a/b"',
    "[/home/a/b]",
    "{/home/a/b}",
    "x;/home/a/b",
    "failed:/home/a/b",
    "x=/home/a/b",
    "x</home/a/b>",
    "(/home/a/b",
    # a home, a current or a parent folder after a boundary
    "open(~/skills/demo)",
    "path=./x/y",
    "path=../x/y",
    "path='~/.ssh/id'",
    # the scheme file://, with an empty host, a host and in capitals
    "file:///Users/a/x",
    "see file:///home/a/x",
    "FILE:///Users/a/x",
    "file://localhost/Users/a/x",
    # the scheme file:// after a `+`, a `-` or a `.`: a VCS file URL names a folder as well
    "git+file:///Users/a/x",
    "hg+file:///home/a/r",
    "(git+file:///Users/alice/repo)",
    "pip install git+file:///home/a/r#egg=x",
    "x-file:///Users/a/x",
    "x.file:///Users/a/x",
    # a drive letter or a UNC share after a boundary
    "(C:\\Users\\alice\\x)",
    "path=D:/work/x",
    "x=\\\\server\\share\\y",
    # a line break is a boundary too
    "line one\n/home/a/b",
    # what the scrubber knew before
    "/Users/alice/.claude/skills/demo",
    "~/skills/demo",
    "./x/y",
    "../x",
    "C:\\Users\\a\\skills",
    "see /home/bob/skills",
    "\\\\server\\share",
    # a path past the 200th character is still found (the check runs before the cut)
    "x" * 300 + " (/home/a/b)",
]

STAYS_UNCHANGED: Final[list[str]] = [
    # an origin, an identity URL and a name are not paths
    "git:github.com/o/r",
    "git:github.com/acme/skills",
    "https://github.com/o/r",
    "https://github.com/acme/skills-marketplace/.github/workflows/yakiire-release.yml@refs/heads/main",
    "plugin:data-analyst@acme",
    "skill:basic@local",
    "sha256:ab12cd34",
    "profile://host/x",
    "mobile://h/x",
    "9file://h/x",
    # ordinary text with a slash that follows no boundary
    "and/or",
    "a/b",
    "1/2",
    "read/write access",
    "TCP/IP",
    "w/o",
    "x=a/b",
    "(a/b)",
    "'a/b'",
    "<a/b>",
    "x,a/b",
    "x;a/b",
    "x:a/b",
    "a / b",
    "a // b",
    "see http://example.com/a/b",
    "x=1&y=2",
    # no slash, no path
    "<path>",
    "a=b",
    "x",
    "",
]

BOUNDARY_PATHS: Final[list[str]] = ["cannot read (/Users/alice/x)", "path=/home/alice/.ssh/id"]


@pytest.mark.parametrize("value", BECOMES_PLACEHOLDER, ids=repr)
def test_a_path_after_a_boundary_makes_the_whole_value_the_placeholder(value: str) -> None:
    assert events.clean_text(value) == PLACEHOLDER


@pytest.mark.parametrize("value", STAYS_UNCHANGED, ids=repr)
def test_an_origin_an_identity_and_ordinary_text_are_not_paths(value: str) -> None:
    assert events.clean_text(value) == value


def test_the_free_text_of_the_provenance_event_is_scrubbed_after_a_boundary() -> None:
    payload = events.provenance_verified(
        subject_name="data-analyst",
        subject_sha256="0" * 64,
        level=1,
        backend="cosign",
        verified=False,
        reason="cannot read (/Users/alice/x)",
    )

    assert payload["reason"] == PLACEHOLDER
    assert payload["subject_name"] == "data-analyst"
    assert "alice" not in repr(payload)


def test_a_long_ordinary_text_with_slashes_is_cut_and_not_replaced() -> None:
    value = "and/or " * 100

    assert events.clean_text(value) == value[: events.MAX_VALUE_CHARS]


def test_a_secret_next_to_a_boundary_is_redacted_and_not_taken_for_a_path() -> None:
    value = events.clean_text(f"token={TOKEN} and (a/b)")

    assert TOKEN not in value
    assert "<redacted>" in value
    assert value != PLACEHOLDER


def _is_text(annotation: object) -> bool:
    return str(annotation) in {"<class 'str'>", "str | None"}


def _call_with(builder: str, **changes: object) -> dict[str, object]:
    """The builder called with a harmless value for each parameter, then with `changes`."""
    kwargs: dict[str, object] = {}
    for name, param in inspect.signature(getattr(events, builder)).parameters.items():
        if _is_text(param.annotation):
            kwargs[name] = "x"
        elif param.annotation is bool:
            kwargs[name] = False
        else:
            kwargs[name] = 0
    result: dict[str, object] = getattr(events, builder)(**{**kwargs, **changes})
    return result


def _text_fields() -> list[tuple[str, str]]:
    return [
        (builder, name)
        for builder in (
            "scan_finished",
            "provenance_verified",
            "integrity_drift",
            "revocation_hit",
            "lock_changed",
            "discovery_finished",
        )
        for name, param in inspect.signature(getattr(events, builder)).parameters.items()
        if _is_text(param.annotation)
    ]


def test_there_are_twenty_text_fields_to_check() -> None:
    assert len(_text_fields()) == 20


@pytest.mark.parametrize("value", BOUNDARY_PATHS, ids=repr)
@pytest.mark.parametrize(
    ("builder", "field"), _text_fields(), ids=[f"{each[0]}.{each[1]}" for each in _text_fields()]
)
def test_every_text_field_of_every_builder_hides_a_path_after_a_boundary(
    builder: str, field: str, value: str
) -> None:
    payload = _call_with(builder, **{field: value})

    assert payload[field] == PLACEHOLDER
    untouched = _call_with(builder)
    assert {key: each for key, each in payload.items() if key != field} == {
        key: each for key, each in untouched.items() if key != field
    }


# A hostile text: a few hundred KB of slashes and boundary characters, in shapes that start no path
# (so the scrubber must read all of the text) and one that starts with a slash.
SMALL_SIZE: Final = 100_000
LARGE_SIZE: Final = 4 * SMALL_SIZE
FLOOR_S: Final = 0.05
RATIO_LIMIT: Final = 8.0
CLEAN_LIMIT_S: Final = 2.0

HOSTILE_SHAPES: Final[dict[str, Callable[[int], str]]] = {
    "equals-and-slashes": lambda n: "=///" * (n // 4),
    "colon-and-slashes": lambda n: ":///" * (n // 4),
    "quote-and-slashes": lambda n: "'//" * (n // 3),
    "space-and-slashes": lambda n: " //" * (n // 3),
    "boundary-characters": lambda n: "=(['\"<{:,; " * (n // 11),
    "boundary-and-dots": lambda n: "=.." * (n // 3),
    "boundary-and-drive-letters": lambda n: ":a:" * (n // 3),
    "file-scheme-repeated": lambda n: "file://" * (n // 7),
    "file-scheme-long-host": lambda n: "file://" + "a" * n,
    "spaces": lambda n: " " * n,
    "slashes": lambda n: "/" * n,
}


def _best_of(runs: int, work: Callable[[], object]) -> float:
    best = float("inf")
    for _ in range(runs):
        start = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - start)
    return best


@pytest.mark.parametrize("shape", list(HOSTILE_SHAPES))
def test_a_hostile_text_of_hundreds_of_kb_is_cleaned_quickly(shape: str) -> None:
    text = HOSTILE_SHAPES[shape](LARGE_SIZE)
    assert len(text) >= LARGE_SIZE - 10

    start = time.perf_counter()
    cleaned = events.clean_text(text)
    elapsed = time.perf_counter() - start

    assert elapsed < CLEAN_LIMIT_S
    assert len(cleaned) <= events.MAX_VALUE_CHARS
    assert (cleaned == PLACEHOLDER) == (shape == "slashes")


@pytest.mark.parametrize("shape", list(HOSTILE_SHAPES))
def test_the_path_pattern_takes_under_eight_times_as_long_for_four_times_the_text(
    shape: str,
) -> None:
    small = HOSTILE_SHAPES[shape](SMALL_SIZE)
    large = HOSTILE_SHAPES[shape](LARGE_SIZE)
    pattern = events._PATH

    small_s = _best_of(5, lambda: pattern.search(small))
    large_s = _best_of(3, lambda: pattern.search(large))

    assert large_s < RATIO_LIMIT * max(small_s, FLOOR_S)
