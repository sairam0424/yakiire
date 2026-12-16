"""Builders and snapshots shared by the skill store tests.

Every builder takes the `work` folder of one test and returns the skill folder it made, so a test
can snapshot `work` before and after to prove that nothing was written for a refusal.
"""

import ctypes
import os
import socket
import stat
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.install.support.skills import write_tree

MIB: Final = 1024 * 1024
MAX_FILE: Final = 20 * MIB
MAX_TOTAL: Final = 100 * MIB
FRONTMATTER_LIMIT: Final = 65_536
OUTSIDE_TEXT: Final = "OUTSIDE-FILE-BYTES\n"
SNAPSHOT_DATA_LIMIT: Final = MIB

Snapshot = dict[str, tuple[str, int, int, bytes | None]]


def skill_md(name: str, extra: str = "") -> str:
    return f"---\nname: {name}\ndescription: d\n{extra}---\nbody\n"


def build_good(work: Path, name: str = "good", files: Mapping[str, str] | None = None) -> Path:
    return write_tree(work / "src" / name, {"SKILL.md": skill_md(name), **(files or {})})


def build_optout(work: Path, name: str = "optout", files: Mapping[str, str] | None = None) -> Path:
    return write_tree(
        work / "src" / name,
        {"SKILL.md": skill_md(name, "disable-model-invocation: true\n"), **(files or {})},
    )


def sparse_file(path: Path, size: int) -> Path:
    """A file that claims `size` bytes and occupies almost no disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.truncate(size)
    return path


def frontmatter_skill(work: Path, block_bytes: int, name: str = "fm") -> Path:
    """A skill whose frontmatter block is exactly `block_bytes` bytes (comment lines pad it)."""
    head = f"name: {name}\ndescription: d\n"
    pad = block_bytes - len(head.encode())
    lines = []
    while pad > 0:
        width = min(pad, 1000)
        lines.append("#" * (width - 1) + "\n")
        pad -= width
    return write_tree(work / "src" / name, {"SKILL.md": f"---\n{head}{''.join(lines)}---\nb\n"})


def snapshot(root: Path) -> Snapshot:
    """Mode, size, mtime and (for small regular files) bytes of `root` and everything under it."""
    out: Snapshot = {}
    for path in [root, *sorted(root.rglob("*"))]:
        info = os.lstat(path)
        small = stat.S_ISREG(info.st_mode) and info.st_size <= SNAPSHOT_DATA_LIMIT
        out[str(path.relative_to(root))] = (
            oct(info.st_mode),
            info.st_size,
            info.st_mtime_ns,
            path.read_bytes() if small else None,
        )
    return out


def make_socket(directory: Path, name: str = "s") -> Path:
    """A unix socket file; bound from inside `directory` because the path limit is 104 bytes."""
    here = os.getcwd()
    os.chdir(directory)
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(name)
    finally:
        os.chdir(here)
    return directory / name


@dataclass(frozen=True, slots=True)
class Refusal:
    """One hostile skill: how to build it, and the typed refusal it must produce."""

    id: str
    build: Callable[[Path], Path]
    code: str
    reason: str


def _with_extra(work: Path, name: str, files: Mapping[str, str]) -> Path:
    return build_good(work, name, files)


def _link(work: Path, name: str, target: str, at: str = "link") -> Path:
    skill = build_good(work, name)
    path = skill / at
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)
    return skill


def _link_builder(name: str, target: str, at: str) -> Callable[[Path], Path]:
    def build(work: Path) -> Path:
        return _link(work, name, target, at)

    return build


def _outside(work: Path) -> Path:
    return write_tree(work / "outside", {"outside.txt": OUTSIDE_TEXT}) / "outside.txt"


def _link_skill_md(work: Path) -> Path:
    skill = write_tree(work / "src" / "linkmd", {"real.md": skill_md("linkmd")})
    (skill / "SKILL.md").symlink_to("real.md")
    return skill


def _root_link(work: Path) -> Path:
    real = build_good(work, "real")
    (work / "src" / "viaroot").symlink_to(real)
    return work / "src" / "viaroot"


def _fifo(work: Path) -> Path:
    skill = build_good(work, "fifo")
    os.mkfifo(skill / "pipe")
    return skill


def _socket(work: Path) -> Path:
    skill = build_good(work, "sock")
    make_socket(skill)
    return skill


def _many_files(work: Path) -> Path:
    skill = build_good(work, "many")
    for index in range(10_000):
        (skill / f"f{index}").write_bytes(b"")
    return skill


def _over_total(work: Path) -> Path:
    skill = build_good(work, "total")
    for index in range(5):
        sparse_file(skill / f"big{index}", MAX_FILE)
    return skill


def _hardlink(work: Path) -> Path:
    skill = build_good(work, "hard", {"data.txt": "x\n"})
    os.link(skill / "data.txt", work / "elsewhere.txt")
    return skill


def _conflict(work: Path) -> Path:
    return build_optout(work, "conflict", {"agents/openai.yaml": "mine: true\n"})


def _bad_skill_md(work: Path, name: str, text: str) -> Path:
    return write_tree(work / "src" / name, {"SKILL.md": text})


def _mcp_manifest(work: Path) -> Path:
    return build_good(work, "plugin", {".claude-plugin/plugin.json": '{"mcpServers": {"x": {}}}'})


def refusals() -> tuple[Refusal, ...]:
    """Every refusal family of AT-S03-14 (minus the BAN-10 clause), one builder each."""
    links: tuple[tuple[str, str, str], ...] = (
        ("symlink-file", "SKILL.md", "link"),
        ("symlink-nested", "../../SKILL.md", "a/b/link"),
        ("symlink-dangling", "nowhere", "dangling"),
        ("symlink-dir", "refs", "dirlink"),
    )
    built: list[Refusal] = [
        Refusal(
            link_id,
            _link_builder(link_id, target, at),
            "E_SYMLINK_IN_SKILL",
            "link_in_tree",
        )
        for link_id, target, at in links
    ]
    built += [
        Refusal(
            "symlink-outward",
            lambda w: _link(w, "outward", str(_outside(w))),
            "E_SYMLINK_IN_SKILL",
            "link_in_tree",
        ),
        Refusal("symlink-skill-md", _link_skill_md, "E_SYMLINK_IN_SKILL", "link_in_tree"),
        Refusal("symlink-root", _root_link, "E_SYMLINK_IN_SKILL", "root_is_symlink"),
        Refusal(
            "mcp-dot",
            lambda w: _with_extra(w, "dotmcp", {".mcp.json": "{}"}),
            "E_MCP_IN_PLUGIN",
            "",
        ),
        Refusal(
            "mcp-nodot",
            lambda w: _with_extra(w, "nodot", {"mcp.json": "{}"}),
            "E_MCP_IN_PLUGIN",
            "",
        ),
        Refusal(
            "mcp-nested",
            lambda w: _with_extra(w, "nested", {"deep/er/.mcp.json": "{}"}),
            "E_MCP_IN_PLUGIN",
            "",
        ),
        Refusal("mcp-manifest", _mcp_manifest, "E_MCP_IN_PLUGIN", ""),
        Refusal(
            "bad-name",
            lambda w: _bad_skill_md(w, "badname", "---\nname: Bad_Name\ndescription: d\n---\nb\n"),
            "E_SKILL_INVALID",
            "spec",
        ),
        Refusal(
            "name-mismatch",
            lambda w: _bad_skill_md(w, "mismatch", skill_md("other")),
            "E_SKILL_INVALID",
            "spec",
        ),
        Refusal(
            "no-description",
            lambda w: _bad_skill_md(w, "nodesc", "---\nname: nodesc\n---\nb\n"),
            "E_SKILL_INVALID",
            "spec",
        ),
        Refusal(
            "no-frontmatter",
            lambda w: _bad_skill_md(w, "nofm", "just text\n"),
            "E_SKILL_INVALID",
            "spec",
        ),
        Refusal(
            "optout-not-a-switch",
            lambda w: _bad_skill_md(
                w, "maybe", skill_md("maybe", "disable-model-invocation: maybe\n")
            ),
            "E_SKILL_INVALID",
            "spec",
        ),
        Refusal(
            "no-skill-md",
            lambda w: write_tree(work_src(w, "empty"), {"README.md": "x\n"}),
            "E_SKILL_INVALID",
            "spec",
        ),
        Refusal(
            "frontmatter-65537",
            lambda w: frontmatter_skill(w, FRONTMATTER_LIMIT + 1),
            "E_SKILL_INVALID",
            "frontmatter_too_large",
        ),
        Refusal("fifo", _fifo, "E_SKILL_INVALID", "special_file"),
        Refusal("socket", _socket, "E_SKILL_INVALID", "special_file"),
        Refusal(
            "sparse-20gib",
            lambda w: _sparse(w, "gib", 20 * 1024 * MIB),
            "E_SKILL_TOO_LARGE",
            "file_too_large",
        ),
        Refusal(
            "file-20mib-plus-1",
            lambda w: _sparse(w, "mib", MAX_FILE + 1),
            "E_SKILL_TOO_LARGE",
            "file_too_large",
        ),
        Refusal("files-10001", _many_files, "E_SKILL_TOO_LARGE", "too_many_files"),
        Refusal("total-over-100mib", _over_total, "E_SKILL_TOO_LARGE", "tree_too_large"),
        Refusal("hardlink", _hardlink, "E_SKILL_INVALID", "hardlink"),
        Refusal("overlay-conflict", _conflict, "E_SKILL_INVALID", "overlay_conflict"),
    ]
    return tuple(built)


def work_src(work: Path, name: str) -> Path:
    return work / "src" / name


def _sparse(work: Path, name: str, size: int) -> Path:
    skill = build_good(work, name)
    sparse_file(skill / "big.bin", size)
    return skill


def set_xattr(path: Path, name: str, value: bytes) -> bool:
    """Set an extended attribute; False when this platform or file system refuses."""
    if hasattr(os, "setxattr"):
        try:
            os.setxattr(path, name, value)
        except OSError:
            return False
        return True
    libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(libc, "setxattr"):
        return False
    return int(libc.setxattr(os.fsencode(path), name.encode(), value, len(value), 0, 0)) == 0


def get_xattr(path: Path, name: str) -> bytes | None:
    """The value of the extended attribute `name` on `path`, or None when it is not there."""
    if hasattr(os, "getxattr"):
        try:
            return bytes(os.getxattr(path, name))
        except OSError:
            return None
    libc = ctypes.CDLL(None, use_errno=True)
    libc.getxattr.restype = ctypes.c_ssize_t
    buffer = ctypes.create_string_buffer(256)
    size = libc.getxattr(os.fsencode(path), name.encode(), buffer, ctypes.c_size_t(256), 0, 0)
    return None if size < 0 else bytes(buffer.raw[:size])


def stage_parent(tmp_path: Path) -> Path:
    """An empty folder that holds the stage of one test, so a test can see nothing was left."""
    parent = tmp_path / "stage"
    parent.mkdir()
    return parent
