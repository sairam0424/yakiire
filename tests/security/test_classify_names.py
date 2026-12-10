"""Which names make a file known bad (S12 5.2 step 2, SCAN-AST-002), the last component included.

The spec says any `__pycache__/` path and the plan says any `__pycache__` component. A component is
a name between slashes, so the name of the file itself is one: a file called `__pycache__` is
reported like a file below such a folder, and is not read as text.
"""

from typing import Final

import pytest

from yakiire.security.classify import FileClass, classify

MAX_FILE: Final = 8 * 1024 * 1024


def run(rel: str, head: bytes = b"plain text\n", *, executable: bool = False) -> FileClass:
    return classify(rel, head, len(head), executable, MAX_FILE)


@pytest.mark.parametrize(
    "rel", ["__pycache__", "a/__pycache__", "a/b/__pycache__", "__PYCACHE__", "a/__PyCache__"]
)
def test_a_file_that_is_itself_named_pycache_is_known_bad_like_one_below_such_a_folder(
    rel: str,
) -> None:
    assert run(rel) == FileClass("asset_bad", "asset", False, "pycache")


def test_a_file_named_pycache_keeps_the_executable_flag_and_is_never_a_size_problem() -> None:
    assert run("a/__pycache__", b"#!/bin/sh\n", executable=True) == FileClass(
        "asset_bad", "asset", True, "pycache"
    )
    assert classify("a/__pycache__", b"", MAX_FILE + 1, False, MAX_FILE) == FileClass(
        "asset_bad", "asset", False, "pycache"
    )


@pytest.mark.parametrize(
    "rel",
    [
        "a/__pycache__x",
        "a/x__pycache__",
        "a/_pycache__",
        "a/__pycache_",
        "a/__pycache__.txt",
        "a/pycache",
    ],
)
def test_a_name_that_only_contains_or_resembles_pycache_is_text(rel: str) -> None:
    assert run(rel) == FileClass("text", "instruction", False, None)


def test_a_script_whose_name_starts_with_pycache_is_still_a_script() -> None:
    assert run("a/__pycache__.py") == FileClass("text", "code", True, None)
