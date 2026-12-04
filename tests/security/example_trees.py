"""Builds the folder an example of a tree-level rule stands for (SCAN-AST-001 to SCAN-AST-006).

Those rules read a folder, not a line, so the catalogue writes their examples as one entry of a
folder each, in the notation of `catalog_examples`:

- `a/b.txt`: a regular file that holds one line of text;
- `a/b -> target`: a symbolic link, as `ls -l` shows it (the target need not exist);
- `a/b [what it holds]`: a regular file, `what it holds` being one of `CONTENT_PHRASES`.

Not a test module (pytest collects only `test_*.py`).
"""

import os
import re
from pathlib import Path
from typing import Final

from tests.security.layout_helpers import make_tree
from tests.support.trees import inside

TEXT: Final = b"x\n"
CONTENT_PHRASES: Final[dict[str, bytes]] = {
    "holds a NUL byte": b"a\x00b\n",
    "is not UTF-8": b"caf\xe9\n",
    "is a zip archive": b"PK\x03\x04" + b"\x00" * 8,
    "is an ELF binary": b"\x7fELF\x02\x01\x01\x00",
    "is a PNG image": b"\x89PNG\r\n\x1a\n" + b"\x00" * 8,
    "declares a hooks key": b'{"hooks": {}}\n',
}
_LINK: Final = re.compile(r"(?P<path>\S+) -> (?P<target>\S+)")
_HOLDING: Final = re.compile(r"(?P<path>\S+) \[(?P<what>[^\]]+)\]")


def build_example_tree(tmp_path: Path, example: str) -> Path:
    """A folder that holds a `SKILL.md` and the one entry `example` describes.

    Raises ValueError for a notation that is none of the three, for a phrase that `CONTENT_PHRASES`
    does not list and for a path that leaves the folder.
    """
    link = _LINK.fullmatch(example)
    if link is not None:
        root = make_tree(tmp_path, {})
        entry = inside(root, link["path"])
        entry.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(link["target"], entry)
        return root
    holding = _HOLDING.fullmatch(example)
    if holding is not None:
        phrase = holding["what"]
        if phrase not in CONTENT_PHRASES:
            raise ValueError(f"not a phrase of an example: {phrase!r}")
        return make_tree(tmp_path, {holding["path"]: CONTENT_PHRASES[phrase]})
    if " " in example:
        raise ValueError(f"not an entry of an example: {example!r}")
    return make_tree(tmp_path, {example: TEXT})
