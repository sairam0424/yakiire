"""IC-14, untrusted files are read only through safeio (High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-14 Untrusted reads only through safeio (AST test over core/skillfmt, core/lint, security,
    core/mcpsurfaces with a visible allow-list); FIFO named SKILL.md, SKILL.md symlink to
    /dev/zero, sparse 20 GiB SKILL.md all end within 10 s with a finding or exit 2 (High).

What is pinned:

- the static half: in every Python file of the four places the contract names, no call reads the
  content of a file by any other way than `core.safeio` (the built-in `open`, `os.open`,
  `io.open`, `Path.open`, `.read`, `.readline`, `.readlines`, `.read_text`, `.read_bytes`,
  `os.fdopen`, `.load` (which takes a file), `mmap`, `shutil.copyfile` and the like). Listing a
  folder and asking for the kind of a file (`scandir`, `stat`, `lstat`, `readlink`, `realpath`)
  is not a read. What is left over is the allow-list below, one line each with its reason, and
  it is held to be exactly what is found: a call that is not on it fails the contract and an
  entry that no call matches is stale and fails too. Each of the four places has a module that
  imports `core.safeio`, so the check looks at code that does read files;
- the reader of the contract is shown to find what it must, on small pieces of source, and to
  leave alone what it must;
- the dynamic half: a named pipe called SKILL.md, a SKILL.md that is a link to `/dev/zero` and a
  sparse 20 GiB SKILL.md (a file whose length is 20 GiB and whose data is nothing) are each put
  into a skill folder, and `lint check`, `scan skill`, `scan plugin`, `lint stages` and
  `scan hash` are run over it as a user starts the program (a child process, 10 s). Every one ends
  before the time is out, none prints a traceback, and `lint check` and `scan skill` either
  exit 2 or report at least one finding: never exit 0 with nothing to say about a file that
  could not be read.
"""

import ast
import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a_ast import (
    Call,
    calls_in,
    imports_in,
    matching_import,
    parse,
    python_files,
    relative_name,
)
from tests.support.adversarial import run_cli
from tests.support.paths import SRC

PACKAGE: Final = SRC / "yakiire"
AREAS: Final = {
    "skillfmt": PACKAGE / "core" / "skillfmt",
    "lint": PACKAGE / "core" / "lint",
    "security": PACKAGE / "security",
    "mcpsurfaces": PACKAGE / "core" / "mcpsurfaces.py",
}
SAFEIO: Final = "yakiire.core.safeio"

# What reads the content of a file other than through the module that is made for it.
READING_METHODS: Final = frozenset(
    {
        "open",
        "read",
        "readline",
        "readlines",
        "readinto",
        "read_text",
        "read_bytes",
        "fdopen",
        "load",
        "mmap",
    }
)
READING_NAMES: Final = frozenset({"open"})
READING_QUALIFIED: Final = frozenset(
    {"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copyfileobj", "shutil.copytree"}
)

# The allow-list: a call that reads, where, and why it is not a read of an untrusted file.
ALLOWED_READS: Final[dict[tuple[str, str], str]] = {
    ("yakiire/security/textinput.py", "stream.read"): (
        "reads standard input, a stream the user opened, in chunks bounded by --max-chars; it is "
        "not a file of the folder under scan"
    ),
    ("yakiire/core/skillfmt/frontmatter.py", "YAML(typ='safe', pure=True).load"): (
        "parses a str that safeio already read and decoded; it is given no path and no stream"
    ),
}

TEN_SECONDS: Final = 10.0
SPARSE_SIZE: Final = 20 << 30
SPARSE_BLOCKS_LIMIT: Final = 1 << 20
EXIT_USAGE: Final = 2


def is_reading(call: Call) -> bool:
    return (
        call.bare in READING_NAMES or call.attr in READING_METHODS or call.text in READING_QUALIFIED
    )


def reading_calls(path: Path) -> tuple[Call, ...]:
    """The calls of a file that read file content other than through safeio."""
    return tuple(call for call in calls_in(parse(path)) if is_reading(call))


def found_reads() -> dict[tuple[str, str], list[int]]:
    found: dict[tuple[str, str], list[int]] = {}
    for path in python_files(*AREAS.values()):
        for call in reading_calls(path):
            found.setdefault((relative_name(path), call.text), []).append(call.line)
    return found


def test_no_file_of_the_four_places_reads_a_file_but_through_safeio() -> None:
    unexpected = {key: lines for key, lines in found_reads().items() if key not in ALLOWED_READS}
    assert unexpected == {}


def test_every_entry_of_the_allow_list_is_a_call_that_is_still_there() -> None:
    assert sorted(set(ALLOWED_READS) - set(found_reads())) == []
    assert all(reason.strip() for reason in ALLOWED_READS.values())


@pytest.mark.parametrize("place", AREAS)
def test_each_place_has_a_module_that_reads_through_safeio(place: str) -> None:
    importers = [
        relative_name(path)
        for path in python_files(AREAS[place])
        if any(matching_import(name, (SAFEIO,)) for _, name in imports_in(parse(path)))
    ]
    assert importers != []


@pytest.mark.parametrize(
    "source",
    [
        "open(path)",
        "open(path, 'rb')",
        "Path(path).read_text()",
        "path.read_bytes()",
        "path.open()",
        "os.open(path, os.O_RDONLY)",
        "io.open(path)",
        "os.fdopen(fd)",
        "handle.read()",
        "handle.readline()",
        "handle.readlines()",
        "json.load(handle)",
        "tomllib.load(handle)",
        "YAML().load(path)",
        "mmap.mmap(fd, 0)",
        "shutil.copyfile(a, b)",
        "shutil.copy2(a, b)",
    ],
)
def test_the_reader_of_the_contract_finds_each_way_to_read_a_file(source: str) -> None:
    assert [call for call in calls_in(ast.parse(source)) if is_reading(call)] != []


@pytest.mark.parametrize(
    "source",
    [
        "os.scandir(folder)",
        "os.stat(path)",
        "os.lstat(path)",
        "os.readlink(path)",
        "os.path.realpath(path)",
        "json.loads(text)",
        "tomllib.loads(text)",
        "read_untrusted_bytes(path, max_bytes=10)",
        "safeio.read_untrusted_text(path, max_bytes=10)",
        "text.splitlines()",
        "settings.copy()",
        "copy.copy(settings)",
    ],
)
def test_the_reader_of_the_contract_leaves_alone_a_listing_a_kind_and_a_safeio_read(
    source: str,
) -> None:
    assert [call for call in calls_in(ast.parse(source)) if is_reading(call)] == []


# --- the three files that must not hang the program ----------------------------------------------


def _fifo(skill: Path) -> None:
    os.mkfifo(skill / "SKILL.md")


def _link_to_zero(skill: Path) -> None:
    os.symlink("/dev/zero", skill / "SKILL.md")


def _sparse(skill: Path) -> None:
    target = skill / "SKILL.md"
    with target.open("wb") as handle:
        handle.truncate(SPARSE_SIZE)
    if target.stat().st_blocks * 512 > SPARSE_BLOCKS_LIMIT:
        target.unlink()
        pytest.skip("this file system does not make sparse files: 20 GiB would be written")


HOSTILE: Final[dict[str, Callable[[Path], None]]] = {
    "fifo": _fifo,
    "link-to-dev-zero": _link_to_zero,
    "sparse-20-gib": _sparse,
}
COMMANDS: Final = {
    "lint-check": ["lint", "check", "{skill}", "--json"],
    "scan-skill": ["scan", "skill", "{skill}", "--json"],
    "scan-plugin": ["scan", "plugin", "{skill}"],
    "lint-stages": ["lint", "stages", "{skill}"],
    "scan-hash": ["scan", "hash", "{skill}"],
}
HAS_FINDINGS: Final = ("lint-check", "scan-skill")


def _count_findings(command: str, stdout: str) -> int:
    if command == "lint-check":
        report = json.loads(stdout)
        return sum(len(result["findings"]) for result in report["skills"])
    report = json.loads(stdout.splitlines()[0])
    return len(report["issues"])


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("case", HOSTILE)
def test_a_file_that_would_hang_the_reader_ends_the_run_within_ten_seconds(
    tmp_path: Path, case: str, command: str
) -> None:
    work = tmp_path / "work"
    skill = tmp_path / "tree" / "demo"
    work.mkdir()
    skill.mkdir(parents=True)
    HOSTILE[case](skill)
    argv = [part.format(skill=skill) for part in COMMANDS[command]]
    try:
        done = run_cli(argv, cwd=work, timeout=TEN_SECONDS)
    except subprocess.TimeoutExpired:
        pytest.fail(f"{command} did not end within {TEN_SECONDS:.0f} s on {case}")
    assert "Traceback" not in done.stderr
    assert done.returncode in (0, 1, 2, 3)
    if command in HAS_FINDINGS and done.returncode != EXIT_USAGE:
        assert _count_findings(command, done.stdout) >= 1


def test_the_limits_are_the_ones_the_contract_names() -> None:
    assert TEN_SECONDS == 10.0
    assert SPARSE_SIZE == 20 * 1024**3
    assert EXIT_USAGE == 2
