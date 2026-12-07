"""What the tests of the scan commands share: running one, and reading what it printed.

Not a test module (pytest collects only `test_*.py`). Typer colours and boxes its usage errors when
the CI variable is set, so a message is read after the colour codes are taken out and the box
characters are folded to blanks.
"""

import json
import re
from pathlib import Path
from typing import Final

from typer.testing import CliRunner, Result

from tests.security import fixtures
from tests.security.fixtures import Fixture, materialize
from tests.support.paths import FIXTURES
from yakiire.cli import app

COMMITTED: Final = FIXTURES / "security"
F01_DIR: Final = COMMITTED / "f01-clean"
F02_DIR: Final = COMMITTED / "f02-curlbash"

ANSI_CODES: Final = re.compile(r"\x1b\[[0-9;]*m")
BOX: Final = str.maketrans(
    {"\u2502": " ", "\u256d": " ", "\u2570": " ", "\u2500": " ", "\u256e": " ", "\u256f": " "}
)
# Every character a terminal or a reader can act on, the line break apart.
UNSAFE: Final = re.compile(
    r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)
PARTIAL_NOTE: Final = "reason: partial_coverage"

runner = CliRunner()


def run(*args: str, input: bytes | str | None = None) -> Result:
    """`yakiire scan ARGS...`, in this process."""
    return runner.invoke(app, ["scan", *args], input=input)


def plain(text: str) -> str:
    return ANSI_CODES.sub("", text)


def flat(text: str) -> str:
    """The message of a usage error or a help text as one line of single blanks."""
    return " ".join(plain(text).translate(BOX).split())


def json_lines(result: Result) -> list[dict[str, object]]:
    """The documents a command printed, one on each line of its standard output."""
    documents: list[dict[str, object]] = []
    for line in result.stdout.splitlines():
        document = json.loads(line)
        assert isinstance(document, dict)
        documents.append(document)
    return documents


def build(fixture: Fixture, root: Path, name: str) -> str:
    """Write `fixture` as the folder `name` of `root`; return its path as the command takes it."""
    return str(materialize(fixture, root / name))


def build_all(root: Path) -> dict[str, str]:
    """Four folders: a clean skill, one at CAUTION, one at DO_NOT_INSTALL and one that is
    incomplete (and clean), by the names clean, caution, bad and partial."""
    return {
        "clean": build(fixtures.f01(), root, "clean"),
        "caution": build(fixtures.f16(), root, "caution"),
        "bad": build(fixtures.f02(), root, "bad"),
        "partial": build(fixtures.f07(), root, "partial"),
    }
