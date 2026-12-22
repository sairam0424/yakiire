"""R-2 for the install command: nothing in `cli_install.py` or `cli_report.py` prints on its own
(W9-U5a).

The scan is over a CLOSED, NAMED file list (never a glob of `cli*.py`, so a parallel wave cannot
turn it red). Mutation check: `typer.echo(str(error))`, a `print(...)` of the outcome line or of a
plan line in `cli_report.py` turns `test_only_cli_out_prints_in_the_install_files` red. The walker
is itself checked on sources that do print, so an empty scan cannot pass.
"""

import ast
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.support.paths import SRC

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

CLOSED_FILES: Final = ("cli_install.py", "cli_report.py")
PRINTING_NAMES: Final = frozenset({"print", "echo", "secho", "write", "writelines"})
STREAM_NAMES: Final = frozenset({"stdout", "stderr"})
INSTALL_DIR: Final = SRC / "yakiire" / "install"


def printing_names_in(source: str) -> list[str]:
    """The calls that print or write, and the uses of stdout or stderr, in one source text."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name in PRINTING_NAMES:
                found.append(name)
        elif isinstance(node, ast.Attribute) and node.attr in STREAM_NAMES:
            found.append(node.attr)
    return found


@pytest.mark.parametrize("name", CLOSED_FILES)
def test_only_cli_out_prints_in_the_install_files(name: str) -> None:
    source = (INSTALL_DIR / name).read_text(encoding="utf-8")

    assert printing_names_in(source) == []


@pytest.mark.parametrize(
    "source",
    [
        "typer.echo(str(error))",
        "print(line)",
        "click.echo(line, err=True)",
        "from typer import echo\necho(line)",
        "typer.secho(line)",
        "sys.stdout.write(line)",
        "sys.stderr.write(line)",
        "out = sys.stdout",
    ],
)
def test_the_walker_sees_every_way_of_printing(source: str) -> None:
    assert printing_names_in(source)


def test_the_walker_leaves_the_scrubbed_output_functions_alone() -> None:
    assert printing_names_in("say(line)\nsay_json(value)\nsay(line, err=True)") == []
