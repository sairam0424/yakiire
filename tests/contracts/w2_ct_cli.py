"""Shared by the CT-02, CT-03 and CT-22 contract tests: a fresh interpreter that reports what it
loaded, the command tree of the command line, and the command rows of the README."""

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Final

import typer

from yakiire.cli import app

README: Final = Path(__file__).resolve().parents[2] / "README.md"
MARK: Final = "@@loaded@@"
# the command groups wave 2 plans to add, as they are named on the command line
NEW_GROUPS: Final = (
    "lock",
    "market",
    "install",
    "plugin",
    "skill",
    "agent",
    "config",
    "persona",
    "sync",
    "mcp",
    "dash",
    "scan baseline",
)


def loaded_after(code: str, cwd: Path, *, stdin: str = "") -> frozenset[str]:
    """The modules a fresh `python -I` holds after it ran `code`."""
    tail = f"\nimport json, sys\nsys.stdout.write('\\n{MARK}' + json.dumps(sorted(sys.modules)))\n"
    done = subprocess.run(
        [sys.executable, "-I", "-c", code + tail],
        cwd=cwd,
        input=stdin,
        env={"HOME": str(cwd), "PATH": "/usr/bin:/bin", "COLUMNS": "200"},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return frozenset(json.loads(done.stdout.rsplit(MARK, 1)[1]))


def command_at(path: str) -> Any:
    """The command of the command line named by the words of `path`, or None."""
    found: Any = typer.main.get_command(app)
    for word in path.split():
        found = getattr(found, "commands", {}).get(word)
        if found is None:
            return None
    return found


def paths_below(path: str) -> list[list[str]]:
    """The words of `path` and of every command below it."""
    below = getattr(command_at(path), "commands", {})
    found = [path.split()]
    for name in list(below):
        found += paths_below(f"{path} {name}")
    return found


def readme_rows() -> dict[str, str]:
    """command -> description, for the rows of "What it does" and the row of `scan baseline`."""
    text = README.read_text(encoding="utf-8")
    section = text.split("\n## What it does\n", 1)[1].split("\n## ", 1)[0]
    rows = dict(re.findall(r"^\| `yakiire ([a-z-]+)` \| (.*) \|$", section, re.MULTILINE))
    for row in re.findall(r"^\| `yakiire scan baseline` \| (.*) \|$", text, re.MULTILINE):
        rows["scan baseline"] = row
    return rows
