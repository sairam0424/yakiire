"""The eight hostile `mcp.json` files of the Cursor merge and a no-follow snapshot of a tree.

`build_hostile_set` makes one scope root per hostile case below `scope_root`, each with its file
at the Cursor target, so a plan can be run on every case with the same call. The snapshot never
follows a link and never opens anything that is not a regular file, so it can compare a tree
before and after a refusal (bytes, mode, size, mtime, link target and folder listing) without
hanging on a pipe.
"""

import hashlib
import os
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from yakiire.install.adapters.jsonmerge import MAX_MCP_JSON_BYTES

HOSTILE_NAMES: Final = (
    "symlink_out",
    "huge",
    "bad_utf8",
    "dup_keys",
    "wrong_types",
    "jsonc",
    "directory",
    "depth_bomb",
)
OUTSIDE_BYTES: Final = b'{"mcpServers":{"other":{"url":"https://other.example.test/mcp"}}}\n'
OUTSIDE_NAME: Final = "outside.json"
FOLDER_NAME: Final = ".cursor"
FILE_NAME: Final = "mcp.json"
DEPTH_BOMB_LEVELS: Final = 100_000

type Entry = tuple[object, ...]


def _huge_bytes() -> bytes:
    """Valid JSON, one byte over the size cap."""
    head, tail = b'{"a":"', b'"}'
    return head + b"x" * (MAX_MCP_JSON_BYTES + 1 - len(head) - len(tail)) + tail


def _payload(name: str) -> bytes:
    payloads: Mapping[str, bytes] = {
        "huge": _huge_bytes(),
        "bad_utf8": b'{"a":"' + b"\xff" + b'"}',
        "dup_keys": b'{"mcpServers":{},"mcpServers":{}}',
        "wrong_types": b'{"mcpServers":[]}',
        "jsonc": b'// c\n{"mcpServers":{},}',
        "depth_bomb": b"[" * DEPTH_BOMB_LEVELS + b"]" * DEPTH_BOMB_LEVELS,
    }
    return payloads[name]


def build_hostile_set(scope_root: Path, outside: Path) -> Mapping[str, Path]:
    """The scope root of each hostile case, by name; `outside` holds the file H1 points at."""
    outside.mkdir(parents=True, exist_ok=True)
    victim = outside / OUTSIDE_NAME
    victim.write_bytes(OUTSIDE_BYTES)
    cases: dict[str, Path] = {}
    for name in HOSTILE_NAMES:
        case = scope_root / name
        folder = case / FOLDER_NAME
        folder.mkdir(parents=True)
        target = folder / FILE_NAME
        if name == "symlink_out":
            target.symlink_to(victim)
        elif name == "directory":
            target.mkdir()
        else:
            target.write_bytes(_payload(name))
        cases[name] = case
    return cases


def _entry(path: Path, info: os.stat_result) -> tuple[Entry, tuple[Path, ...]]:
    """The record of one path and the children to visit; links and pipes are not entered."""
    mode, size, mtime = stat.S_IMODE(info.st_mode), info.st_size, info.st_mtime_ns
    if stat.S_ISLNK(info.st_mode):
        return ("link", mode, size, mtime, os.readlink(path), ()), ()
    if stat.S_ISDIR(info.st_mode):
        names = tuple(sorted(os.listdir(path)))
        return ("dir", mode, size, mtime, "", names), tuple(path / name for name in names)
    if stat.S_ISREG(info.st_mode):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        return ("file", mode, size, mtime, digest, ()), ()
    return ("other", mode, size, mtime, "", ()), ()


def snapshot_tree(root: Path) -> Mapping[str, Entry]:
    """Relative path to (kind, mode, size, mtime_ns, sha256 or link target, listing)."""
    snapshot: dict[str, Entry] = {}
    pending = [root]
    while pending:
        current = pending.pop()
        record, children = _entry(current, os.lstat(current))
        relative = "." if current == root else current.relative_to(root).as_posix()
        snapshot[relative] = record
        pending.extend(children)
    return snapshot
