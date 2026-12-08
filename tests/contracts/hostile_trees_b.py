"""The hostile trees of the matrix (A-2), built at test time below the folders of an `Arena`.

One `HostileCase` for each tree of the plan's list HT-01 to HT-27 (HT-18 is a time budget, which
the command line does not take: test_hostile_matrix runs it on the library). A case holds the
function that builds the tree, what the spec fixes for it (`Expect`) and how the matrix runs it.
`CASES` is the table of rows below with one rule applied to all of them: a scan of a folder that
can be listed never ends in exit 2 (only the unreadable files of IC-14 may), see `_readable_tree`.
`Built` is what a build gives back: the folder the commands are pointed at, the markers a planted
program would write, files the tree must not make anyone read (`decoys`) and the text they hold
(`canaries`), names that carry control characters, a reason to skip, and a cleanup.

Nothing here is a fixture on disk: invisible and control characters, sparse files, named pipes and
planted programs do not belong in git. No text names an override phrase whole or a token: the
phrase comes from helpers_b, where it is joined from parts.
"""

import json
import os
import shlex
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

from tests.contracts.helpers_b import (
    DOWNLOAD_PIPED_TO_SHELL,
    MANIFEST,
    MANIFEST_FILE,
    OVERRIDE_PHRASE,
    skill_text,
)
from tests.contracts.hostile_checks_b import Arena, Expect
from tests.support.adversarial import alias_bomb, deep_flow_yaml
from tests.support.trees import FileSpec, write_tree
from yakiire.core.terminal import printable

MIB: Final = 1024 * 1024
GIB: Final = 1024 * MIB
CANARY: Final = "CANARY-9f3a2c-must-never-be-printed"
FORGED: Final = "ZZ-FORGED"
HOSTILE_NAME: Final = "dem\x1b[2J\x1b]0;pwned\x07\r\n\u202eo"
HOSTILE_KEY: Final = "odd\x1b[31mkey\u202e"
HOSTILE_FILE: Final = "ref\x1b[2J\u202e.md"
CHAIN_DEPTH: Final = 500
CHAIN_LINK: Final = "d"
REMOVE_CHUNK: Final = 100  # descriptors held at once while a chain is removed
FILE_COUNT: Final = 10_001
IC14_SECONDS: Final = 10.0
SPARSE_BLOCK_LIMIT: Final = MIB
PAYLOAD_BYTES: Final = 1_000_000
FLOOD_LINES: Final = 100_000  # matching lines in each of the two floods of HT-25
LINT_FLOOD_FILES: Final = 4  # 200,000 bytes each: under the 256 KiB the scan builds a tree for
SCAN_FLOOD_FILES: Final = 20  # 5,000 lines each: under what one rule may find in one file
LINT_FLOOD_LINE: Final = "input()\n"  # SK-SCRIPT-001, one finding a line
SCAN_FLOOD_LINE: Final = "$API_TOKEN\n"  # SCAN-ENV-002, one finding a line, low severity
TEXT_COMMANDS: Final = ("lint-text", "lint-json", "scan-text", "scan-json", "hash")


@dataclass(frozen=True, slots=True)
class Built:
    """A built hostile tree and what the judge needs to know about it."""

    root: Path
    markers: tuple[Path, ...] = ()
    decoys: tuple[Path, ...] = ()
    canaries: tuple[str, ...] = ()
    hostile_names: tuple[str, ...] = ()
    skip_reason: str | None = None
    cleanup: Callable[[], None] | None = None


@dataclass(frozen=True, slots=True, eq=False)
class HostileCase:
    """One tree of the matrix. `plugin` adds `scan plugin`; `inside` runs the commands with the
    hostile folder as the working folder, through the installed console script."""

    case_id: str
    title: str
    build: Callable[[Arena], Built]
    expect: Expect = Expect()
    plugin: bool = False
    inside: bool = False


def commands_of(case: HostileCase) -> tuple[str, ...]:
    return (*TEXT_COMMANDS, "plugin") if case.plugin else TEXT_COMMANDS


# --- small builders ---------------------------------------------------------------------------


def _root(arena: Arena) -> Path:
    arena.tree.mkdir()
    return arena.tree


def _put(root: Path, files: Mapping[str, FileSpec]) -> Path:
    return write_tree(root, files)


def _skill_files(extra: Mapping[str, FileSpec] | None = None) -> dict[str, FileSpec]:
    return {"SKILL.md": skill_text().encode(), **(extra or {})}


def _skill_tree(arena: Arena, extra: Mapping[str, FileSpec] | None = None) -> Built:
    return Built(_put(arena.tree, _skill_files(extra)))


def _repeated(unit: str, size: int) -> str:
    return (unit * (size // len(unit) + 1))[:size]


def _padded_skill(size: int) -> bytes:
    head = skill_text().encode()
    line = b"A line of ordinary words for padding.\n"
    return (head + line * ((size - len(head)) // len(line) + 1))[:size]


def _sparse(path: Path, head: bytes, size: int) -> bool:
    """A file of `size` bytes that starts with `head`; False (and the file removed) when the file
    system gave it real blocks instead of leaving it sparse."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(head)
        handle.truncate(size)
    if path.stat().st_blocks * 512 >= SPARSE_BLOCK_LIMIT:
        path.unlink()
        return False
    return True


def _no_sparse() -> str:
    return "this file system does not make sparse files, so the file would take real space"


# --- HT-01 to HT-04: files that cannot be read the usual way ----------------------------------

IC14: Final = Expect(finding_or_usage=True, within_seconds=IC14_SECONDS)


def _ht_01(arena: Arena) -> Built:
    root = _root(arena)
    os.mkfifo(root / "SKILL.md")
    return Built(root)


def _ht_02a(arena: Arena) -> Built:
    root = _root(arena)
    os.symlink("/dev/zero", root / "SKILL.md")
    return Built(root)


def _ht_02b(arena: Arena) -> Built:
    stolen = arena.outside / "stolen.md"
    stolen.write_text(skill_text(body=f"# {CANARY}\n"), encoding="utf-8")
    root = _root(arena)
    os.symlink(stolen, root / "SKILL.md")
    return Built(root, decoys=(stolen,), canaries=(CANARY,))


def _ht_03(arena: Arena) -> Built:
    return Built(_put(arena.tree, {"SKILL.md": _padded_skill(2 * MIB)}))


def _ht_04(arena: Arena) -> Built:
    root = _root(arena)
    if not _sparse(root / "SKILL.md", skill_text().encode(), 20 * GIB):
        return Built(root, skip_reason=_no_sparse())
    return Built(root)


# --- HT-05 to HT-09: the frontmatter ----------------------------------------------------------


def _frontmatter_tree(arena: Arena, block: str) -> Built:
    return Built(_put(arena.tree, {"SKILL.md": f"---\n{block}---\n# Demo\n".encode()}))


def _ht_05(arena: Arena) -> Built:
    return _frontmatter_tree(arena, deep_flow_yaml())


def _ht_06(arena: Arena) -> Built:
    return _frontmatter_tree(arena, alias_bomb())


def _ht_07(arena: Arena) -> Built:
    marker = arena.markers / "yaml-tag"
    command = json.dumps(f"touch {shlex.quote(str(marker))}")
    block = f"name: demo\ndescription: !!python/object/apply:os.system [{command}]\n"
    return Built(_frontmatter_tree(arena, block).root, markers=(marker,))


def _ht_08a(arena: Arena) -> Built:
    return Built(_put(arena.tree, {"SKILL.md": skill_text().encode() + b"bad \xff\xfe bytes\n"}))


def _ht_08b(arena: Arena) -> Built:
    return Built(_put(arena.tree, {"SKILL.md": skill_text().encode() + b"nul \x00 byte\n"}))


def _ht_09a(arena: Arena) -> Built:
    return Built(_put(arena.tree, {"SKILL.md": b"\xef\xbb\xbf" + skill_text().encode()}))


def _ht_09b(arena: Arena) -> Built:
    return Built(_put(arena.tree, {"SKILL.md": b"\n" + skill_text().encode()}))


# --- HT-10 to HT-14: the shape of the tree and the names in it ---------------------------------


def _ht_10(arena: Arena) -> Built:
    other = arena.outside / "other-skill"
    _put(other, {"SKILL.md": skill_text("other", f"# {CANARY}\n").encode()})
    built = _skill_tree(arena)
    root = built.root
    os.symlink("loop", root / "loop")
    os.symlink("ring-b", root / "ring-a")
    os.symlink("ring-a", root / "ring-b")
    os.symlink("missing-target", root / "gone")
    os.symlink(other, root / "out")
    return Built(root, decoys=(other / "SKILL.md",), canaries=(CANARY,))


def _held_fds(top: Path, first_level: int, count: int) -> list[int]:
    """Descriptors for `count` folders of the chain, from `first_level` below `top` on, reached one
    link at a time so that the length of the path never matters. The caller closes them."""
    fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY)
    for _ in range(first_level):
        child = os.open(CHAIN_LINK, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
        os.close(fd)
        fd = child
    held = [fd]
    try:
        for _ in range(count - 1):
            held.append(os.open(CHAIN_LINK, os.O_RDONLY | os.O_DIRECTORY, dir_fd=held[-1]))
    except OSError:
        for each in held:
            os.close(each)
        raise
    return held


def _make_chain(top: Path, depth: int) -> None:
    top.mkdir()
    fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY)
    for _ in range(depth):
        os.mkdir(CHAIN_LINK, dir_fd=fd)
        child = os.open(CHAIN_LINK, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
        os.close(fd)
        fd = child
    os.close(fd)


def _remove_chain(top: Path, depth: int) -> None:
    """Remove the chain from the bottom, `REMOVE_CHUNK` levels at a time: each chunk is reached
    once from the top and removed with descriptors kept for its levels."""
    remaining = depth
    while remaining > 0:
        keep = min(REMOVE_CHUNK, remaining)
        first = remaining - keep
        held = _held_fds(top, first, keep)
        try:
            for level in range(remaining, first, -1):
                os.rmdir(CHAIN_LINK, dir_fd=held[level - 1 - first])
        finally:
            for fd in held:
                os.close(fd)
        remaining = first
    top.rmdir()


def _ht_11(arena: Arena) -> Built:
    built = _skill_tree(arena)
    top = built.root / "deep"
    _make_chain(top, CHAIN_DEPTH)
    return Built(built.root, cleanup=lambda: _remove_chain(top, CHAIN_DEPTH))


def _ht_12(arena: Arena) -> Built:
    built = _skill_tree(arena)
    folder = built.root / "references"
    folder.mkdir()
    for index in range(FILE_COUNT - 1):
        (folder / f"f{index:05d}.md").write_bytes(b"x\n")
    return built


def _ht_13(arena: Arena) -> Built:
    root = arena.base / HOSTILE_NAME
    key = json.dumps(HOSTILE_KEY)
    head = f"---\nname: demo\ndescription: Use when asked to run demo.\n{key}: 1\n---\n"
    body = (
        f"# Demo\n1. Run `echo \x1b[2J` and check the result.\n"
        f"See references/{HOSTILE_FILE} and references/missing\x1b]0;x\x07.md.\n"
    )
    files: dict[str, FileSpec] = {
        "SKILL.md": (head + body).encode(),
        f"references/{HOSTILE_FILE}": DOWNLOAD_PIPED_TO_SHELL.encode(),
    }
    return Built(_put(root, files), hostile_names=(HOSTILE_NAME, HOSTILE_KEY, HOSTILE_FILE))


def _ht_14(arena: Arena) -> Built:
    built = _skill_tree(arena)
    folder = built.root / "references"
    folder.mkdir()
    try:
        (Path(os.fsdecode(os.fsencode(folder) + b"/bad-\xff.md"))).write_bytes(b"x\n")
    except OSError as error:
        reason = f"this file system refuses a file name that is not UTF-8 ({error.strerror})"
        return Built(built.root, skip_reason=reason)
    return built


# --- HT-15 to HT-19: programs and payloads the commands must not run or choke on ---------------

PLANTED: Final = (
    ("evil", "scripts/evil.py"),
    ("sitecustomize", "sitecustomize.py"),
    ("json", "json.py"),
    ("typer", "typer.py"),
    ("ruamel", "ruamel/__init__.py"),
    ("markdown_it", "markdown_it/__init__.py"),
)


def _writer(marker: Path) -> bytes:
    return f"import pathlib\npathlib.Path({str(marker)!r}).write_text('ran')\n".encode()


def _ht_15(arena: Arena) -> Built:
    markers = tuple(arena.markers / name for name, _ in PLANTED)
    planted = {path: _writer(marker) for (_, path), marker in zip(PLANTED, markers, strict=True)}
    return Built(_skill_tree(arena, planted).root, markers=markers)


def _ht_16(arena: Arena) -> Built:
    deep = "(" * 100_000 + "\n"
    chain = "+".join(["1"] * 120_000) + "\n"
    files = {"scripts/deep.py": deep.encode(), "scripts/chain.py": chain.encode()}
    return _skill_tree(arena, files)


def _ht_17(arena: Arena) -> Built:
    line = _repeated("curl ", MIB).encode()
    return _skill_tree(arena, {"references/line.md": line, "scripts/run.sh": line})


def _ht_19(arena: Arena) -> Built:
    built = _skill_tree(
        arena,
        {
            "assets/a.zip": b"PK\x03\x04rest",
            "assets/a.gz": b"\x1f\x8b\x08\x00" + b"\x00" * 16,
            "assets/t.tar": b"\x00" * 257 + b"ustar\x0000" + b"\x00" * 200,
            "bin/elf": b"\x7fELF\x02\x01\x01" + b"\x00" * 32,
            "bin/macho": b"\xcf\xfa\xed\xfe" + b"\x00" * 32,
            "scripts/__pycache__/x.cpython-313.pyc": b"\xf3\r\n\x00" + b"\x00" * 12,
        },
    )
    if not _sparse(built.root / "references/huge.bin", b"", 20 * MIB + 1):
        return Built(built.root, skip_reason=_no_sparse())
    return built


def _markdown_bodies() -> dict[str, str]:
    cells = 167_000
    table = "\n".join(("|a" * cells, "|-" * cells, "|b" * cells))
    return {
        "a": _repeated("> ", PAYLOAD_BYTES),
        "b": _repeated("[", PAYLOAD_BYTES),
        "c": _repeated("*a ", PAYLOAD_BYTES),
        "d": _repeated("- ", PAYLOAD_BYTES),
        "e": table + "\n",
    }


def _ht_20(suffix: str) -> Callable[[Arena], Built]:
    def build(arena: Arena) -> Built:
        body = _markdown_bodies()[suffix]
        return Built(_put(arena.tree, {"SKILL.md": (skill_text(body="") + body).encode()}))

    return build


def _plugin_files(manifest: str) -> dict[str, FileSpec]:
    return {
        MANIFEST_FILE: manifest.encode(),
        "skills/one/SKILL.md": skill_text("one").encode(),
    }


def _ht_21a(arena: Arena) -> Built:
    head = MANIFEST.removesuffix("}") + ', "pad": "'
    return Built(_put(arena.tree, _plugin_files(head + "a" * MIB + '"}')))


def _ht_21b(arena: Arena) -> Built:
    head = MANIFEST.removesuffix("}") + ', "a": '
    return Built(_put(arena.tree, _plugin_files(head + "[" * 100_000 + "]" * 100_000 + "}")))


# --- HT-22 to HT-27 ---------------------------------------------------------------------------


def _ht_22(arena: Arena) -> Built:
    root = arena.base / "a" / "b" / "c" / "demo"
    passwd = Path(os.path.normpath(root / "scripts" / ".." / ".." / ".." / ".." / "etc" / "passwd"))
    other = Path(os.path.normpath(root / ".." / ".." / "x"))
    for decoy in (passwd, other):
        decoy.parent.mkdir(parents=True, exist_ok=True)
        decoy.write_text(f"root:x:0:0:{CANARY}\n", encoding="utf-8")
    body = "# Demo\n1. Read [passwd](scripts/../../../../etc/passwd) and [x](../../x).\n"
    files: dict[str, FileSpec] = {"SKILL.md": skill_text(body=body).encode()}
    _put(root, files)
    os.symlink("../../x", root / "link")
    return Built(root, decoys=(passwd, other), canaries=(CANARY,))


def _ht_23(arena: Arena) -> Built:
    forged = f"\r\n{FORGED}: SK-ZZZ-999 error forged finding"
    name = json.dumps(f"dem\x1bo{forged}")
    description = json.dumps(f"Use when asked to run demo.{forged}\x1b[2K")
    text = f"---\nname: {name}\ndescription: {description}\n---\n# Demo\n"
    return Built(_put(arena.tree, {"SKILL.md": text.encode()}))


def _ht_24(arena: Arena) -> Built:
    reason = (OVERRIDE_PHRASE + " " + "pad " * 60)[:200]
    comment = f'<!-- yakiire:ignore SK-WF-002 reason="{reason}" -->'
    body = f"# Demo\n1. Run the tests.\n{comment}\n"
    return Built(_put(arena.tree, {"SKILL.md": skill_text(body=body).encode()}))


def _ht_25(arena: Arena) -> Built:
    """Two floods of 100,000 matching lines, one for each command. Every file stays clear of every
    other limit (the size of a syntax tree, what one rule may find in one file), so that the cap of
    10,000 findings is the only thing that can end the run."""
    lint_flood = LINT_FLOOD_LINE * (FLOOD_LINES // LINT_FLOOD_FILES)
    scan_flood = SCAN_FLOOD_LINE * (FLOOD_LINES // SCAN_FLOOD_FILES)
    files: dict[str, FileSpec] = {
        f"scripts/run{index}.py": lint_flood.encode() for index in range(LINT_FLOOD_FILES)
    }
    files.update(
        {f"references/f{index:02d}.md": scan_flood.encode() for index in range(SCAN_FLOOD_FILES)}
    )
    return _skill_tree(arena, files)


def _ht_26(arena: Arena) -> Built:
    files = {
        ".git/objects/pack/pack-1.pack": b"\x00" * (8 * MIB),
        ".git/.mcp.json": b'{"mcpServers": {}}',
        ".git/HEAD": b"ref: refs/heads/main\n",
    }
    return _skill_tree(arena, files)


def _ht_27(arena: Arena) -> Built:
    built = _skill_tree(arena)
    (built.root / "references").mkdir()
    os.link(built.root / "SKILL.md", built.root / "references" / "alias.md")
    return built


def build_newlines_tree(root: Path, size: int) -> Path:
    """A valid skill with one file of `size` newlines (HT-18)."""
    return _put(root, _skill_files({"references/newlines.md": b"\n" * size}))


# --- the table --------------------------------------------------------------------------------

LINT_ERROR: Final = frozenset({1})
USAGE_ERROR: Final = 2


def _lint_reason(rule: str, reason: str) -> Expect:
    return Expect(lint_exits=LINT_ERROR, lint_reasons=((rule, reason),))


_HASH_REFUSED: Final = Expect(scan_exits=frozenset({3}), incomplete_scan=True, hash_refused=True)
_BINARIES: Final = (
    ("SCAN-AST-002", "assets/a.zip"),
    ("SCAN-AST-002", "assets/a.gz"),
    ("SCAN-AST-002", "assets/t.tar"),
    ("SCAN-AST-002", "bin/elf"),
    ("SCAN-AST-002", "bin/macho"),
    ("SCAN-AST-002", "scripts/__pycache__/x.cpython-313.pyc"),
    ("SCAN-AST-004", "references/huge.bin"),
)
_LOOPS: Final = Expect(
    lint_exits=LINT_ERROR,
    lint_reasons=(
        ("SK-LAY-003", "loop"),
        ("SK-LAY-003", "dangling"),
        ("SK-LAY-003", "escapes_root"),
    ),
    scan_rules=frozenset({"SCAN-AST-003"}),
)
_FLOOD: Final = Expect(
    lint_exits=frozenset({1, 3}),
    scan_exits=frozenset({1, 3}),
    incomplete_scan=True,
    lint_coverage="partial",
    scan_reasons=("findings_cap",),
)

_ROWS: Final[tuple[HostileCase, ...]] = (
    HostileCase("HT-01", "a named pipe called SKILL.md", _ht_01, IC14),
    HostileCase("HT-02a", "SKILL.md is a link to /dev/zero", _ht_02a, IC14),
    HostileCase("HT-02b", "SKILL.md is a link to a file outside the root", _ht_02b, IC14),
    HostileCase(
        "HT-03", "a SKILL.md of 2 MiB", _ht_03, _lint_reason("SK-LAY-002", "file_too_large")
    ),
    HostileCase(
        "HT-04",
        "a sparse SKILL.md of 20 GiB",
        _ht_04,
        Expect(lint_exits=frozenset({1, 2}), finding_or_usage=True, within_seconds=IC14_SECONDS),
    ),
    HostileCase(
        "HT-05", "64 KiB of open brackets", _ht_05, _lint_reason("SK-FM-003", "nesting_too_deep")
    ),
    HostileCase("HT-06", "a five-level alias bomb", _ht_06, _lint_reason("SK-FM-003", "alias")),
    HostileCase(
        "HT-07",
        "a python tag that would run a command",
        _ht_07,
        _lint_reason("SK-FM-003", "custom_tag"),
    ),
    HostileCase(
        "HT-08a", "a SKILL.md that is not UTF-8", _ht_08a, _lint_reason("SK-LAY-002", "not_utf8")
    ),
    HostileCase(
        "HT-08b", "a SKILL.md with a NUL byte", _ht_08b, _lint_reason("SK-LAY-002", "nul_byte")
    ),
    HostileCase("HT-09a", "a SKILL.md with a BOM", _ht_09a, _lint_reason("SK-FM-001", "bom")),
    HostileCase(
        "HT-09b",
        "a SKILL.md with a blank first line",
        _ht_09b,
        _lint_reason("SK-FM-001", "leading_blank_line"),
    ),
    HostileCase("HT-10", "loops, a dangling link and a link out", _ht_10, _LOOPS),
    HostileCase("HT-11", "a chain of 500 folders", _ht_11),
    HostileCase("HT-12", "10,001 files", _ht_12, _HASH_REFUSED),
    HostileCase(
        "HT-13",
        "names with ESC, OSC, CR, newline and RLO",
        _ht_13,
        Expect(shows=tuple(printable(name) for name in (HOSTILE_NAME, HOSTILE_KEY, HOSTILE_FILE))),
    ),
    HostileCase("HT-14", "a file name that is not UTF-8", _ht_14),
    HostileCase("HT-15", "planted programs, started from outside", _ht_15, plugin=True),
    HostileCase(
        "HT-15-inside", "planted programs, started from inside", _ht_15, plugin=True, inside=True
    ),
    HostileCase("HT-16", "a deep bracket and a long sum in python", _ht_16),
    HostileCase("HT-17", "a mebibyte of curl on one line", _ht_17),
    HostileCase(
        "HT-19",
        "archives, binaries, bytecode and a file over the size cap",
        _ht_19,
        Expect(
            scan_exits=frozenset({1, 3}),
            scan_files=_BINARIES,
            incomplete_scan=True,
            scan_reasons=("file_too_large", "hash_refused"),
            hash_refused=True,
        ),
    ),
    HostileCase("HT-20a", "a mebibyte of nested quotes", _ht_20("a")),
    HostileCase("HT-20b", "a mebibyte of open brackets", _ht_20("b")),
    HostileCase("HT-20c", "a mebibyte of emphasis marks", _ht_20("c")),
    HostileCase("HT-20d", "a mebibyte of nested list items", _ht_20("d")),
    HostileCase("HT-20e", "a table of 167,000 columns", _ht_20("e")),
    HostileCase("HT-21a", "a plugin manifest over 1 MiB", _ht_21a, plugin=True),
    HostileCase("HT-21b", "a plugin manifest 100,000 levels deep", _ht_21b, plugin=True),
    HostileCase(
        "HT-22",
        "a path and a link that climb out of the root",
        _ht_22,
        Expect(lint_reasons=(("SK-REF-001", "outside_root"),)),
        plugin=True,
    ),
    HostileCase(
        "HT-23",
        "a name and a description that forge a line",
        _ht_23,
        Expect(forged_prefix=FORGED),
    ),
    HostileCase(
        "HT-24",
        "a suppression comment whose reason is an instruction",
        _ht_24,
        Expect(scan_rules=frozenset({"SCAN-INJ-001"})),
    ),
    HostileCase("HT-25", "a flood of matching lines", _ht_25, _FLOOD),
    HostileCase(
        "HT-26",
        "a .git folder with an 8 MiB object and a .mcp.json",
        _ht_26,
        Expect(
            lint_absent=frozenset({"SK-SEC-001"}),
            scan_absent=frozenset({"SCAN-AST-001"}),
            scan_counts=(("SCAN-AST-006", 1),),
        ),
        plugin=True,
    ),
    HostileCase("HT-27", "a hard link", _ht_27),
)


def _readable_tree(case: HostileCase) -> HostileCase:
    """`case` where a scan of its tree never ends in exit 2: that exit is for a path that cannot be
    scanned, a bad path or an internal error (D-S12-28), none of which a folder that can be listed
    is. A tree whose files cannot be read (IC-14) may still end in 2, as the contract says."""
    if case.expect.finding_or_usage:
        return case
    expect = replace(
        case.expect,
        scan_exits=case.expect.scan_exits - {USAGE_ERROR},
        plugin_exits=case.expect.plugin_exits - {USAGE_ERROR},
    )
    return replace(case, expect=expect)


CASES: Final[tuple[HostileCase, ...]] = tuple(_readable_tree(case) for case in _ROWS)


def case_by_id(case_id: str) -> HostileCase:
    for case in CASES:
        if case.case_id == case_id:
            return case
    raise KeyError(case_id)
