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
  it is held to be exactly what is found. An entry is the file, the call and the text of its
  arguments, and it allows one call: a call that is not on it fails the contract (a second call
  with the same text in the same file, or the same call given another argument, is such a call)
  and an entry that no call matches is stale and fails too. Each of the four places has a module
  that imports `core.safeio`, so the check looks at code that does read files;
- the reader of the contract is shown to find what it must, on small pieces of source, and to
  leave alone what it must, and the comparison with the allow-list is shown to let through one
  call for each entry and nothing else;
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
from collections.abc import Callable, Collection, Mapping, Sequence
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

# A read is named by the file it is in, the call and the text of its arguments.
type ReadKey = tuple[str, str, str]

# The allow-list: a call that reads, where, and why it is not a read of an untrusted file. An entry
# allows exactly one call: a second one with the same text in the same file is not on the list.
ALLOWED_READS: Final[dict[ReadKey, str]] = {
    ("yakiire/security/textinput.py", "stream.read", "min(remaining, READ_CHUNK_BYTES)"): (
        "reads standard input, a stream the user opened, in chunks bounded by --max-chars; it is "
        "not a file of the folder under scan"
    ),
    ("yakiire/core/skillfmt/frontmatter.py", "YAML(typ='safe', pure=True).load", "block"): (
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


def reads_in_tree(name: str, tree: ast.AST) -> dict[ReadKey, list[int]]:
    """The calls of a tree that read file content other than through safeio, by file `name`, call
    and arguments, each with the lines it is on."""
    found: dict[ReadKey, list[int]] = {}
    for call in calls_in(tree):
        if is_reading(call):
            found.setdefault((name, call.text, call.args), []).append(call.line)
    return found


def found_reads() -> dict[ReadKey, list[int]]:
    found: dict[ReadKey, list[int]] = {}
    for path in python_files(*AREAS.values()):
        found.update(reads_in_tree(relative_name(path), parse(path)))
    return found


def surplus_reads(
    found: Mapping[ReadKey, Sequence[int]], allowed: Collection[ReadKey]
) -> dict[ReadKey, list[int]]:
    """The reads the allow-list does not cover: every line of a read that is not on it and every
    line after the first of one that is (an entry allows one call)."""
    surplus: dict[ReadKey, list[int]] = {}
    for key, lines in found.items():
        extra = list(lines[1:]) if key in allowed else list(lines)
        if extra:
            surplus[key] = extra
    return surplus


def test_no_file_of_the_four_places_reads_a_file_but_through_safeio() -> None:
    assert surplus_reads(found_reads(), ALLOWED_READS) == {}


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


# --- the allow-list holds one call for each entry ------------------------------------------------

LISTED_FILE: Final = "yakiire/x.py"
LISTED_READ: Final = (LISTED_FILE, "YAML(typ='safe', pure=True).load", "block")
LISTED_SOURCE: Final = "YAML(typ='safe', pure=True).load(block)\n"


def _found(source: str, name: str = LISTED_FILE) -> dict[ReadKey, list[int]]:
    return reads_in_tree(name, ast.parse(source))


def test_a_listed_read_alone_leaves_nothing_over() -> None:
    assert surplus_reads(_found(LISTED_SOURCE), {LISTED_READ}) == {}


def test_a_second_call_with_the_text_of_a_listed_one_is_not_allowed() -> None:
    source = (
        "def a(block):\n    return "
        + LISTED_SOURCE
        + "\ndef b(block):\n    return "
        + LISTED_SOURCE
    )
    assert surplus_reads(_found(source), {LISTED_READ}) == {LISTED_READ: [5]}


def test_a_call_with_the_text_of_a_listed_one_and_another_argument_is_not_allowed() -> None:
    source = "YAML(typ='safe', pure=True).load(path)\n"
    other = (LISTED_FILE, LISTED_READ[1], "path")
    assert surplus_reads(_found(source), {LISTED_READ}) == {other: [1]}


def test_a_call_with_the_text_of_a_listed_one_in_another_file_is_not_allowed() -> None:
    found = _found(LISTED_SOURCE, name="yakiire/y.py")
    assert surplus_reads(found, {LISTED_READ}) == {("yakiire/y.py", LISTED_READ[1], "block"): [1]}


def test_a_read_that_is_not_listed_is_all_surplus() -> None:
    found = _found("a = open(p)\nb = open(p)\n")
    assert surplus_reads(found, {LISTED_READ}) == {(LISTED_FILE, "open", "p"): [1, 2]}


def test_the_reads_of_a_tree_are_keyed_by_file_call_and_arguments() -> None:
    found = _found("handle.read(10)\nPath(p).read_text(encoding='utf-8')\nsafe(x)\n")
    assert found == {
        (LISTED_FILE, "handle.read", "10"): [1],
        (LISTED_FILE, "Path(p).read_text", "encoding='utf-8'"): [2],
    }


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
