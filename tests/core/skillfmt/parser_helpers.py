"""What the parser test files share: sample files, fault injection on `core.safeio`, sizes.

The counters replace `os` inside `core.safeio` with a copy that records what the code under test
asks the operating system for, so a test can show that a file was never opened or that no more
than a prefix was read. Nothing is faked: every call is passed on to the real function.
"""

import os
from pathlib import Path
from typing import Final

import pytest

from tests.support.adversarial import fake_os
from tests.support.trees import write_tree
from yakiire.core import safeio
from yakiire.core.skillfmt.models import Diagnostic, ParsedSkill, Stage1

MAX_SKILL_MD_BYTES: Final = 1_048_576
MAX_FRONTMATTER_BYTES: Final = 65_536
STAGE1_READ_BYTES: Final = 65_600
SPARSE_BYTES: Final = 50 * 1024 * 1024
PLUG_DESCRIPTION: Final = (
    "Use when the user asks for the plug skill or says PLUG. "
    "Replies with a fixed marker so a test harness can recognise it."
)
PLUG_BODY: Final = (
    "\n# Plug skill\n\n"
    "1. Reply with exactly the text PLUG-SKILL-OK and nothing else. Do not call any other tool.\n"
)
SIMPLE: Final = "---\nname: pdf\ndescription: Reads PDFs.\n---\n\n# PDF\n"
IS_ROOT: Final = hasattr(os, "geteuid") and os.geteuid() == 0
ROOT_REASON: Final = "root can read a mode 000 file or folder"


def ids(parsed: ParsedSkill | Stage1) -> list[tuple[str, str]]:
    return [(d.rule_id, d.reason) for d in parsed.diagnostics]


def only(parsed: ParsedSkill | Stage1) -> Diagnostic:
    (diagnostic,) = parsed.diagnostics
    return diagnostic


def make_skill(
    root: Path, content: bytes | str, name: str = "SKILL.md", folder: str = "pdf"
) -> Path:
    data = content if isinstance(content, bytes) else content.encode("utf-8")
    return write_tree(root / folder, {name: data})


def block_of_size(size: int) -> str:
    """A valid frontmatter block of exactly `size` bytes: one key and one long comment line."""
    head = "name: a\n"
    return head + "#" + "x" * (size - len(head) - 2) + "\n"


def file_with_block(size: int) -> str:
    return "---\n" + block_of_size(size) + "---\nbody\n"


def count_reads(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Sizes of every `os.read` that `core.safeio` makes while the test runs."""
    sizes: list[int] = []
    real_read = os.read

    def counting(fd: int, n: int) -> bytes:
        data = real_read(fd, n)
        sizes.append(len(data))
        return data

    monkeypatch.setattr(safeio, "os", fake_os(read=counting))
    return sizes


def count_opens(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The path of every `os.open` that `core.safeio` makes while the test runs."""
    opened: list[str] = []
    real_open = os.open

    def counting(path: str | bytes | os.PathLike[str], flags: int, mode: int = 0o777) -> int:
        opened.append(os.fsdecode(path))
        return real_open(path, flags, mode)

    monkeypatch.setattr(safeio, "os", fake_os(open=counting))
    return opened


def sparse_file(path: Path, head: bytes, size: int) -> Path:
    """A file that starts with `head` and claims `size` bytes, most of it a hole."""
    try:
        with path.open("wb") as handle:
            handle.write(head)
            handle.truncate(size)
    except OSError as exc:
        pytest.skip(f"this filesystem cannot make a {size}-byte sparse file: {exc}")
    return path
