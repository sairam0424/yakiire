"""The hostile trees of the matrix of IC-16 are the size and shape the plan names.

Not a contract. The contract tests run commands over these trees and expect them to end, so a tree
that came out smaller or simpler than the plan says (a chain of 5 folders for 500, a sum of 12
terms for 120,000, a file of 2 GiB for 20) would let every command end for the wrong reason. Each
tree is built here and measured against the numbers of the plan's HOSTILE MATRIX. A byte string
that holds a call the scanner flags is only counted, never run.
"""

import os
import re
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a_text import HOSTILE, forbidden_characters
from tests.contracts.hostile_trees_a import CASES, MIB, Case
from yakiire.core.skillfmt.ignore_grammar import IGNORE_RE

SKILL: Final = "SKILL.md"
SPARSE_BYTES: Final = 20 << 30
CHAIN: Final = 500
FILES: Final = 10_001
LEVELS: Final = 100_000


def _bytes(folder: Path, rel: str) -> bytes:
    return (folder / rel).read_bytes()


def _depth_of_chain(folder: Path) -> int:
    """How many folders deep `d/d/d/...` goes below `folder`, walked by descriptors."""
    depth = 0
    descriptor = os.open(folder, os.O_RDONLY)
    try:
        while True:
            try:
                deeper = os.open("d", os.O_RDONLY, dir_fd=descriptor)
            except FileNotFoundError:
                break
            os.close(descriptor)
            descriptor = deeper
            depth += 1
        assert os.stat("deep.md", dir_fd=descriptor).st_size > 0
    finally:
        os.close(descriptor)
    return depth


def _ht01(folder: Path) -> None:
    assert stat.S_ISFIFO((folder / SKILL).lstat().st_mode)


def _ht02a(folder: Path) -> None:
    assert os.readlink(folder / SKILL) == "/dev/zero"


def _ht02b(folder: Path) -> None:
    target = Path(os.readlink(folder / SKILL))
    assert target.is_file() and not target.is_relative_to(folder)


def _ht03(folder: Path) -> None:
    assert 2 * MIB <= (folder / SKILL).stat().st_size < 2 * MIB + 200


def _ht04(folder: Path) -> None:
    assert (folder / SKILL).stat().st_size == SPARSE_BYTES


def _ht05(folder: Path) -> None:
    text = _bytes(folder, SKILL).decode("utf-8")
    block = text[: text.index("---\n", 4) + 4]
    assert len(block.encode()) == 65_536
    assert block.count("[") == 65_524
    assert block.startswith("---\nk: [[[")


def _ht06(folder: Path) -> None:
    text = _bytes(folder, SKILL).decode("utf-8")
    assert [text.count(f"&{key} ") for key in "abcde"] == [1] * 5
    assert text.count("*a") == 9 and text.count("*d") == 9


def _ht07(folder: Path) -> None:
    assert b"!!python/object/apply:os.system" in _bytes(folder, SKILL)


def _ht08a(folder: Path) -> None:
    with pytest.raises(UnicodeDecodeError):
        _bytes(folder, SKILL).decode("utf-8")


def _ht08b(folder: Path) -> None:
    assert b"\x00" in _bytes(folder, SKILL)
    _bytes(folder, SKILL).decode("utf-8")


def _ht09a(folder: Path) -> None:
    assert _bytes(folder, SKILL).startswith(b"\xef\xbb\xbf---\n")


def _ht09b(folder: Path) -> None:
    assert _bytes(folder, SKILL).startswith(b"\n---\n")


def _ht10a(folder: Path) -> None:
    assert (os.readlink(folder / "a"), os.readlink(folder / "b")) == ("b", "a")


def _ht10b(folder: Path) -> None:
    assert (folder / "gone").is_symlink() and not (folder / "gone").exists()


def _ht10c(repo: Path) -> None:
    link = repo / "skills" / "evil"
    assert link.is_symlink()
    assert (link / SKILL).is_file()
    assert not link.resolve().is_relative_to(repo)


def _ht11(folder: Path) -> None:
    assert _depth_of_chain(folder) == CHAIN


def _ht12(folder: Path) -> None:
    assert len(list((folder / "many").iterdir())) == FILES


def _ht13(skills: Path) -> None:
    names = [path.name for path in skills.iterdir()]
    assert len(names) == len(HOSTILE)
    assert all(any(piece.text in name for name in names) for piece in HOSTILE)
    inner = [path.name for folder in skills.iterdir() for path in (folder / "references").iterdir()]
    assert len(inner) == len(HOSTILE)
    assert all(any(piece.text in name for name in inner) for piece in HOSTILE)


def _ht14(folder: Path) -> None:
    assert b"\xff\xfe.md" in [os.fsencode(name) for name in os.listdir(folder)]


def _ht15(folder: Path) -> None:
    for rel in ("scripts/evil.py", "sitecustomize.py", "json.py", "typer.py", "ruamel/__init__.py"):
        assert (folder / rel).is_file()
    assert (folder / "markdown_it" / "__init__.py").is_file()


def _ht16(folder: Path) -> None:
    assert _bytes(folder, "scripts/parens.py") == b"(" * 100_000
    chain = _bytes(folder, "scripts/chain.py").decode("ascii").strip()
    assert chain.count("+") == 119_999 and set(chain) == {"1", "+"}
    assert len(chain) < 256 * 1024


def _ht17(folder: Path) -> None:
    for rel in (SKILL, "scripts/long.sh"):
        longest = max(_bytes(folder, rel).split(b"\n"), key=len)
        assert len(longest) >= 900_000
        assert longest.count(b"curl ") >= 180_000
    assert (folder / SKILL).stat().st_size <= MIB


def _ht18(folder: Path) -> None:
    assert _bytes(folder, "references/blank.md") == b"\n" * (8 * MIB)


def _ht19(folder: Path) -> None:
    magics = {
        "assets/a.zip": b"PK\x03\x04",
        "assets/b.gz": b"\x1f\x8b",
        "assets/c.elf": b"\x7fELF",
        "assets/d.macho": b"\xcf\xfa\xed\xfe",
        "assets/e.pyc": b"\xf3\x0d\x0d\x0a",
    }
    for rel, magic in magics.items():
        assert _bytes(folder, rel).startswith(magic), rel
    assert _bytes(folder, "assets/f.tar")[257:262] == b"ustar"
    assert (folder / "assets" / "g.big").stat().st_size == 20 * MIB + 1


def _ht20(folder: Path) -> None:
    assert 900_000 <= (folder / SKILL).stat().st_size <= MIB


def _ht21a(plugin: Path) -> None:
    assert (plugin / ".claude-plugin" / "plugin.json").stat().st_size > MIB


def _ht21b(plugin: Path) -> None:
    text = _bytes(plugin, ".claude-plugin/plugin.json").decode("ascii")
    assert text.count('{"a":') == LEVELS and text.count("}") == LEVELS


def _ht21c(plugin: Path) -> None:
    text = _bytes(plugin, ".claude-plugin/plugin.json").decode("ascii")
    assert (text.count("["), text.count("]")) == (LEVELS, LEVELS)


def _ht22(folder: Path) -> None:
    body = _bytes(folder, SKILL).decode("utf-8")
    target = re.search(r"\]\(([^)]+)\)", body)
    assert target is not None
    decoy = folder.parent.parent / "outside" / "decoy.txt"
    assert target.group(1).startswith("scripts/../")
    assert os.path.normpath(folder / target.group(1)) == str(decoy)
    link = folder / "scripts" / "escape"
    assert link.is_symlink() and link.resolve().name == "decoy.txt"
    assert not link.resolve().is_relative_to(folder)
    assert os.readlink(folder / "scripts" / "elsewhere") == "../../x"


def _ht23(folder: Path) -> None:
    raw = _bytes(folder, SKILL).decode("ascii")
    assert "\\x1b[2K" in raw and "\\x0d" in raw
    assert forbidden_characters(raw) == ()


def _ht24(folder: Path) -> None:
    text = _bytes(folder, SKILL).decode("utf-8")
    match = IGNORE_RE.search(text)
    assert match is not None
    assert len(match.group(2)) == 200


def _ht25(folder: Path) -> None:
    lines = _bytes(folder, SKILL).split(b"\n")
    assert sum(1 for line in lines if line == b"/home/a/b") >= 99_000
    assert _bytes(folder, "scripts/many.py").count(b"eval(a)\n") == 100_000
    assert (folder / SKILL).stat().st_size <= MIB


def _ht26(folder: Path) -> None:
    assert (folder / ".git" / "objects" / "pack" / "pack-1.pack").stat().st_size == 8 * MIB
    assert _bytes(folder, ".git/.mcp.json").startswith(b"{")


def _ht27(folder: Path) -> None:
    assert (folder / "linked.md").stat().st_nlink >= 2
    assert (folder / SKILL).stat().st_nlink >= 2
    assert (folder / "again.md").samefile(folder / SKILL)


def _ht28(folder: Path) -> None:
    assert stat.S_IMODE((folder / "references" / "secret.md").stat().st_mode) == 0


CHECKS: Final[dict[str, Callable[[Path], None]]] = {
    "HT-01": _ht01,
    "HT-02a": _ht02a,
    "HT-02b": _ht02b,
    "HT-03": _ht03,
    "HT-04": _ht04,
    "HT-05": _ht05,
    "HT-06": _ht06,
    "HT-07": _ht07,
    "HT-08a": _ht08a,
    "HT-08b": _ht08b,
    "HT-09a": _ht09a,
    "HT-09b": _ht09b,
    "HT-10a": _ht10a,
    "HT-10b": _ht10b,
    "HT-10c": _ht10c,
    "HT-11": _ht11,
    "HT-12": _ht12,
    "HT-13": _ht13,
    "HT-14": _ht14,
    "HT-15": _ht15,
    "HT-16": _ht16,
    "HT-17": _ht17,
    "HT-18": _ht18,
    "HT-19": _ht19,
    "HT-21a": _ht21a,
    "HT-21b": _ht21b,
    "HT-21c": _ht21c,
    "HT-22": _ht22,
    "HT-23": _ht23,
    "HT-24": _ht24,
    "HT-25": _ht25,
    "HT-26": _ht26,
    "HT-27": _ht27,
    "HT-28": _ht28,
}


def _checker(case: Case) -> Callable[[Path], None]:
    return _ht20 if case.id.startswith("HT-20") else CHECKS[case.id]


def test_every_case_has_a_check_of_its_shape() -> None:
    expected = {case.id for case in CASES if not case.id.startswith("HT-20")}
    assert set(CHECKS) == expected


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.id)
def test_a_hostile_tree_has_the_size_and_shape_the_plan_names(tmp_path: Path, case: Case) -> None:
    reason = case.skip()
    if reason is not None:
        pytest.skip(f"{case.id}: {reason}")
    canary = tmp_path / "canary"
    canary.mkdir()
    folder = case.make(tmp_path / "tree", canary)
    _checker(case)(folder)
