"""Running `yakiire lint ...` through the Typer runner, and the builders its tests share.

`lint` runs the real application (`yakiire.cli.app`), so a test sees what the console script
would do: the exit code, standard output and standard error apart. Typer colours and boxes its
own usage errors, so `plain` strips that before a test looks for words in one. Skills built here
sit in `tmp_path`, with the working folder moved there, so the paths a report shows are short.
"""

import re
from pathlib import Path
from typing import Final

from typer.testing import CliRunner, Result

from tests.core.lint.helpers import copy_skill, write_file, write_files
from yakiire.cli import app

runner: Final = CliRunner()

_ANSI: Final = re.compile(r"\x1b\[[0-9;]*m")
_BOX: Final = "│╭╰╮╯─"
ULID_RE: Final = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}")
WIDE: Final = "200"
SPEC: Final = ("--select", "@spec")  # only the rules of the spec: bad-colon then has one finding

BAD_COLON: Final = (
    "---\n"
    "name: pdf\n"
    "description: Use this skill when: the user asks about PDFs\n"
    "---\n"
    "\n"
    "# Bad colon\n"
)
BAD_COLON_LINES: Final = (
    "bad-colon/SKILL.md:3:33: error SK-FM-003 YAML 1.2 parse error: mapping values are not "
    "allowed here",
    '  hint: quote the value, e.g. description: "Use this skill when: the user asks about PDFs"',
    "1 skill, 1 error, 0 warnings, 0 infos; blocking 1; gate FAIL (tier domain)",
)


def lint(*args: str) -> Result:
    """`yakiire lint <args>`, on a terminal 200 columns wide so that help text is not wrapped
    in the middle of a flag."""
    return runner.invoke(app, ["lint", *args], env={"COLUMNS": WIDE})


def plain(text: str) -> str:
    """`text` without colour codes and box lines, its white space folded to single blanks."""
    stripped = _ANSI.sub("", text)
    return " ".join("".join(" " if char in _BOX else char for char in stripped).split())


def out_lines(result: Result) -> list[str]:
    return result.stdout.splitlines()


def bad_colon(parent: Path, name: str = "bad-colon") -> Path:
    """The skill the transcript of S01 4.1 is about: a description with an unquoted colon."""
    return write_file(parent / name, "SKILL.md", BAD_COLON).parent


def good_skill(parent: Path, name: str = "checking-api-health") -> Path:
    """A copy of the clean fixture: it passes every rule at every tier."""
    return copy_skill(parent, name)


def skill_with_unknown_keys(parent: Path, count: int) -> Path:
    """The skill `parent/demo` with `count` frontmatter keys no rule knows: SK-FM-005 warns once
    for each of them."""
    keys = "".join(f"k{index:03d}: 1\n" for index in range(count))
    text = f"---\nname: demo\ndescription: Use when asked.\n{keys}---\n"
    return write_files(parent / "demo", {"SKILL.md": text})


def crowded_skills_folder(parent: Path, count: int) -> Path:
    """The folder `parent/skills` with `count` one-line skills `s000`, `s001`, ..."""
    files = {
        f"s{index:03d}/SKILL.md": f"---\nname: s{index:03d}\ndescription: Use when asked.\n---\n"
        for index in range(count)
    }
    return write_files(parent / "skills", files)
