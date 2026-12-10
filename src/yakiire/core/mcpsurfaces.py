"""The one detector of files that install MCP servers from inside a skill or a plugin.

Lint, scan and (later) install and CI all ask this module; none keeps a second check, so they
cannot disagree about what is banned. Wave A knows three surfaces, all errors:

- BAN-1 `mcp-json`: a `.mcp.json` entry, at any depth;
- BAN-2 `mcp-json-nodot`: an `mcp.json` entry, at any depth (`.cursor/mcp.json` and the like);
- BAN-3 `manifest-mcpservers`: a top-level `mcpServers` key in `.claude-plugin/plugin.json` at any
  depth, or in a `plugin.json` directly at the root that was passed in.

The rest of the ban list arrives as more rows in `_DETECTORS`; the walker does not change.

Nothing is executed and no link is followed. The walk is iterative (a deep tree cannot exhaust the
stack), counts every entry against a ceiling, and skips a directory named exactly `.git` at any
depth (a `.GIT` directory is walked). Names are matched case-insensitively, because a
case-insensitive filesystem loads `.MCP.JSON` as `.mcp.json`. For BAN-1 and BAN-2 any entry that is
not a directory counts, including a symlink (even a dangling one) and a pipe: the name alone is the
problem and the file is never opened. A manifest is opened only if it is a regular file, through
`core.safeio`, and only to look at its top-level keys. Standard library only.
"""

import json
import os
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Final, Literal

from yakiire.core.errors import YakiireError
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.core.terminal import printable

type Severity = Literal["error", "warn"]

MAX_ENTRIES: Final = 200_000
MAX_MANIFEST_BYTES: Final = 1_048_576

_SKIPPED_DIRECTORY: Final = ".git"
_SERVERS_KEY: Final = "mcpServers"
_SERVERS_KEY_BYTES: Final = _SERVERS_KEY.encode("ascii")
_MANIFEST_FILE: Final = "plugin.json"
_MANIFEST_FOLDER: Final = ".claude-plugin"


@dataclass(frozen=True, slots=True)
class McpSurface:
    """One MCP-installing file: which ban (`id`), what shape (`kind`), where (`path`, relative to
    the scanned root with forward slashes, not escaped) and how serious."""

    id: str
    kind: str
    path: str
    severity: Severity

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "kind": self.kind, "path": self.path, "severity": self.severity}


class McpScanLimit(YakiireError):
    """The tree or a manifest is bigger than the scan allows; the answer would be incomplete."""

    exit_code: ClassVar[int] = 2


@dataclass(frozen=True, slots=True)
class _Entry:
    """A directory entry that is not a directory, as the detectors see it."""

    folded: str  # the name, case-folded
    path: str  # where it is on disk
    relative: str  # posix path relative to the root, as reported
    folder_folded: str  # case-folded name of the folder holding it ("" at the root)
    at_root: bool
    is_regular: bool  # a regular file (never a link)


@dataclass(frozen=True, slots=True)
class _Detector:
    id: str
    kind: str
    severity: Severity
    matches: Callable[[_Entry], bool]


def find_mcp_surfaces(root: Path | str) -> tuple[McpSurface, ...]:
    """Every MCP-installing surface under `root`, sorted by (path, id).

    Raises McpScanLimit when the tree has more than MAX_ENTRIES entries or a candidate manifest is
    larger than MAX_MANIFEST_BYTES, and the OSError that applies when `root` or something in it
    cannot be read (FileNotFoundError, NotADirectoryError, PermissionError). Never raises because
    of what a file contains.
    """
    surfaces = [
        McpSurface(detector.id, detector.kind, entry.relative, detector.severity)
        for entry in _walk(os.fspath(root))
        for detector in _DETECTORS
        if detector.matches(entry)
    ]
    return tuple(sorted(surfaces, key=lambda surface: (surface.path, surface.id)))


def error_surfaces(found: Iterable[McpSurface]) -> tuple[McpSurface, ...]:
    """The surfaces that fail lint, CI, install or scan: only the errors, in the order given.
    Warnings are for display and never block anything."""
    return tuple(surface for surface in found if surface.severity == "error")


def _walk(top: str) -> Iterator[_Entry]:
    """Every non-directory entry below `top`, never following a link, `.git` skipped."""
    pending = [(top, "", "")]  # (folder on disk, relative path of it, its case-folded name)
    seen = 0
    while pending:
        folder, relative_folder, folder_folded = pending.pop()
        with os.scandir(folder) as scanner:
            items = list(scanner)
        for item in items:
            seen += 1
            if seen > MAX_ENTRIES:
                raise McpScanLimit(
                    f"more than {MAX_ENTRIES} entries: the tree is too large to scan"
                )
            relative = f"{relative_folder}/{item.name}" if relative_folder else item.name
            if item.is_dir(follow_symlinks=False):
                if item.name != _SKIPPED_DIRECTORY:
                    pending.append((item.path, relative, item.name.casefold()))
                continue
            yield _Entry(
                folded=item.name.casefold(),
                path=item.path,
                relative=relative,
                folder_folded=folder_folded,
                at_root=not relative_folder,
                is_regular=item.is_file(follow_symlinks=False),
            )


def _is_dot_mcp_json(entry: _Entry) -> bool:
    return entry.folded == ".mcp.json"


def _is_mcp_json(entry: _Entry) -> bool:
    return entry.folded == "mcp.json"


def _is_manifest_declaring_servers(entry: _Entry) -> bool:
    """A plugin manifest (a regular file in `.claude-plugin/`, or `plugin.json` at the root)
    whose top-level keys include `mcpServers`. A symlink or a pipe is not read: the link rules of
    lint and scan report those."""
    if entry.folded != _MANIFEST_FILE or not entry.is_regular:
        return False
    if not (entry.at_root or entry.folder_folded == _MANIFEST_FOLDER):
        return False
    return _declares_servers(_read_manifest(entry))


def _read_manifest(entry: _Entry) -> bytes:
    try:
        return read_untrusted_bytes(entry.path, max_bytes=MAX_MANIFEST_BYTES)
    except UnsafeFile as exc:
        if exc.reason == "too_large":
            raise McpScanLimit(
                f"plugin manifest over {MAX_MANIFEST_BYTES} bytes: {printable(entry.relative)}"
            ) from exc
        if isinstance(exc.__cause__, OSError):
            raise exc.__cause__ from None
        raise OSError(str(exc)) from exc


def _declares_servers(raw: bytes) -> bool:
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        # Fail closed: a manifest that cannot be parsed but names the key is still a ban.
        return _SERVERS_KEY_BYTES in raw
    return isinstance(document, dict) and _SERVERS_KEY in document


_DETECTORS: Final = (
    _Detector("BAN-1", "mcp-json", "error", _is_dot_mcp_json),
    _Detector("BAN-2", "mcp-json-nodot", "error", _is_mcp_json),
    _Detector("BAN-3", "manifest-mcpservers", "error", _is_manifest_declaring_servers),
)
