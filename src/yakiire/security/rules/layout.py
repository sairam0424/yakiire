"""The tree-level rules of S12 5.3: SCAN-AST-001 to SCAN-AST-006.

They read what the scan knows of the folder as a whole (the listing, the class of each file, the
digests of the folder hash and the one detector of MCP files, `core.mcpsurfaces`), never the text
of a file; the one file read here is a plugin manifest, for its keys. Every finding is file-level:
line 1, column 1, and the sha256 of the file as the line digest (the sha256 of the path when there
is no file to hash: a folder, a link, a tree without a hash). The excerpt is a fixed word or a
token of the classifier, never text of the tree, so it needs no cleaning.

- AST-001 (critical): one finding per `error` surface of the detector, so lint, install and scan
  cannot disagree about what is banned. A surface of severity `warn` is not a finding.
- AST-002 (high): a file classed as a known-bad binary or archive; the note is the token (`zip`,
  `elf`, `pycache`, ...) and a script that is one keeps its `executable` flag.
- AST-003 (high): a link, a pipe, a socket or a device. The folder hash skips them, so a change
  behind one would not change the hash, and none is ever followed or opened.
- AST-004 (medium): what could not be scanned, so that the scan is incomplete, never clean: a file
  over the size limit, not UTF-8 or with a NUL (note: the class token), a folder that could not be
  listed (`unlistable`), a tree that stopped at a ceiling (`tree_over_caps`, on `.`), a detector
  that hit its own ceiling or could not read the tree (`mcp_scan_limit`, `mcp_scan_unreadable`, on
  `.`) and a plugin manifest that was too large, changed or became unreadable after the listing
  (`manifest_too_large`, `changed_during_scan`, `unreadable_member`). A file that cannot be read
  when its text is scanned is reported by the scan itself with the same notes.
- AST-005 (medium, plugins only): code a plugin runs on its own, at the root and matched in any
  letter case: `hooks/hooks.json`, `.lsp.json`, a `.js` file directly in `workflows/` (each a
  finding on the file), the folders `bin/` and `monitors/` (one finding each, on the folder) and
  the keys `hooks`, `lspServers` and `experimental.monitors` of `plugin.json` or
  `.claude-plugin/plugin.json` (a finding per key, note `plugin.json:<key>`). A manifest that is
  not a JSON object loads no component in Claude, so it gives none.
- AST-006 (low): `.DS_Store`, `Thumbs.db`, `*.swp` and `*~` files, and one finding per `.git`
  folder (its files are still scanned).

The deadline is asked before each of these passes and before each manifest is read. Standard
library only.
"""

import json
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import Final

from yakiire.core.mcpsurfaces import (
    MAX_MANIFEST_BYTES,
    McpScanLimit,
    error_surfaces,
    find_mcp_surfaces,
)
from yakiire.security.classify import FileClass
from yakiire.security.models import MAX_FINDINGS, RawFinding, Severity, Surface
from yakiire.security.rules.view import ScanContext, line_digest
from yakiire.security.tree import (
    REASON_TREE_OVER_CAPS,
    REASON_UNLISTABLE,
    Listing,
    Member,
    MemberUnreadable,
    read_member,
)

ROOT_FILE: Final = "."
NOTE_MCP_LIMIT: Final = "mcp_scan_limit"
NOTE_MCP_UNREADABLE: Final = "mcp_scan_unreadable"
NOTE_MANIFEST_TOO_LARGE: Final = "manifest_too_large"

_MANIFEST_NAME: Final = "plugin.json"
_MANIFEST_FOLDER: Final = ".claude-plugin"
_MANIFEST_KEYS: Final = ("hooks", "lspServers")
_EXPERIMENTAL_KEY: Final = "experimental"
_MONITORS_KEY: Final = "monitors"
_COMPONENT_FOLDERS: Final = frozenset({"bin", "monitors"})
_WORKFLOWS_FOLDER: Final = "workflows"
_WORKFLOW_EXTENSION: Final = ".js"
_GIT_FOLDER: Final = ".git"
_DEBRIS_NAMES: Final = {".ds_store": ".DS_Store", "thumbs.db": "Thumbs.db"}
_DEBRIS_SUFFIXES: Final = ((".swp", "*.swp"), ("~", "*~"))
_LINK_LABEL: Final = "symlink"
_SPECIAL_LABEL: Final = "special file"


@dataclass(frozen=True, slots=True)
class _Spec:
    rule_id: str
    severity: Severity
    confidence: float
    surface: Surface


_AST_001: Final = _Spec("SCAN-AST-001", Severity.CRITICAL, 1.0, "config")
_AST_002: Final = _Spec("SCAN-AST-002", Severity.HIGH, 1.0, "asset")
_AST_003: Final = _Spec("SCAN-AST-003", Severity.HIGH, 1.0, "asset")
_AST_004: Final = _Spec("SCAN-AST-004", Severity.MEDIUM, 1.0, "asset")
_AST_005: Final = _Spec("SCAN-AST-005", Severity.MEDIUM, 0.8, "config")
_AST_006: Final = _Spec("SCAN-AST-006", Severity.LOW, 1.0, "asset")
_BY_CLASS: Final = {"asset_bad": _AST_002, "unscannable": _AST_004}


@dataclass(frozen=True, slots=True, eq=False)
class _Tree:
    """What the passes share: the facts of the folder and the context of the scan."""

    listing: Listing
    classes: Mapping[str, FileClass]
    digests: Mapping[str, str]
    root: Path | str
    ctx: ScanContext

    @property
    def paths(self) -> tuple[str, ...]:
        """Every entry the listing names: files, links and special files."""
        listing = self.listing
        return (*(member.rel for member in listing.members), *listing.symlinks, *listing.special)

    def report(
        self, spec: _Spec, file: str, *, note: str = "", excerpt: str = "", executable: bool = False
    ) -> RawFinding:
        return RawFinding(
            rule_id=spec.rule_id,
            severity=spec.severity,
            confidence=spec.confidence,
            file=file,
            line=1,
            col=1,
            surface=spec.surface,
            executable=executable,
            line_digest=self.digests.get(file) or line_digest(file),
            note=note,
            excerpt=excerpt,
        )


type _Pass = Callable[[_Tree], Iterable[RawFinding]]


def layout_findings(
    listing: Listing,
    classes: Mapping[str, FileClass],
    digests: Mapping[str, str],
    root: Path | str,
    ctx: ScanContext,
) -> tuple[RawFinding, ...]:
    """The tree-level findings of the folder `root`, sorted by (file, rule id, note).

    `classes` and `digests` are keyed by path relative to `root`; `digests` may be empty (the
    folder hash was refused). Raises DeadlineExpired when the budget of `ctx` is spent.
    """
    tree = _Tree(listing, classes, digests, root, ctx)
    passes: tuple[_Pass, ...] = (_mcp_files, _classified, _links, _gaps, _debris)
    if ctx.kind == "plugin":
        passes = (*passes, _components)
    found: list[RawFinding] = []
    for run in passes:
        ctx.deadline.check()
        found.extend(islice(run(tree), MAX_FINDINGS))
    return tuple(sorted(found, key=lambda each: (each.file, each.rule_id, each.note)))


# --- AST-001 and the ceilings of its detector ---------------------------------------------------


def _mcp_files(tree: _Tree) -> Iterator[RawFinding]:
    try:
        surfaces = error_surfaces(find_mcp_surfaces(tree.root))
    except McpScanLimit:
        yield _gap(tree, NOTE_MCP_LIMIT)
        return
    except OSError:
        yield _gap(tree, NOTE_MCP_UNREADABLE)
        return
    for surface in surfaces:
        yield tree.report(_AST_001, surface.path, excerpt=f"{surface.id} {surface.kind}")


def _gap(tree: _Tree, note: str, file: str = ROOT_FILE) -> RawFinding:
    return tree.report(_AST_004, file, note=note, excerpt=note)


# --- AST-002 and AST-004: what the classifier decided -------------------------------------------


def _classified(tree: _Tree) -> Iterator[RawFinding]:
    for rel, verdict in tree.classes.items():
        spec = _BY_CLASS.get(verdict.kind)
        if spec is None:
            continue
        token = verdict.token or verdict.kind
        yield tree.report(spec, rel, note=token, excerpt=token, executable=verdict.executable)


# --- AST-003: links and special files -----------------------------------------------------------


def _links(tree: _Tree) -> Iterator[RawFinding]:
    for rel in tree.listing.symlinks:
        yield tree.report(_AST_003, rel, excerpt=_LINK_LABEL)
    for rel in tree.listing.special:
        yield tree.report(_AST_003, rel, excerpt=_SPECIAL_LABEL)


# --- AST-004: what the listing could not reach ---------------------------------------------------


def _gaps(tree: _Tree) -> Iterator[RawFinding]:
    for rel in tree.listing.unlistable:
        yield _gap(tree, REASON_UNLISTABLE, rel or ROOT_FILE)
    if REASON_TREE_OVER_CAPS in tree.listing.reasons:
        yield _gap(tree, REASON_TREE_OVER_CAPS)


# --- AST-006: debris -----------------------------------------------------------------------------


def _debris(tree: _Tree) -> Iterator[RawFinding]:
    for member in tree.listing.members:
        label = _debris_label(member.rel)
        if label is not None:
            yield tree.report(_AST_006, member.rel, excerpt=label)
    for folder in sorted(_git_folders(tree.paths)):
        yield tree.report(_AST_006, folder, excerpt=_GIT_FOLDER + "/")


def _debris_label(rel: str) -> str | None:
    name = rel.rsplit("/", 1)[-1].casefold()
    if name in _DEBRIS_NAMES:
        return _DEBRIS_NAMES[name]
    return next((label for suffix, label in _DEBRIS_SUFFIXES if name.endswith(suffix)), None)


def _git_folders(paths: Iterable[str]) -> set[str]:
    """The `.git` folders that `paths` lie in, each as the path of the folder with a slash."""
    folders: set[str] = set()
    for rel in paths:
        parts = rel.split("/")
        for index, part in enumerate(parts[:-1]):
            if part.casefold() == _GIT_FOLDER:
                folders.add("/".join(parts[: index + 1]) + "/")
    return folders


# --- AST-005: the code components of a plugin ---------------------------------------------------


def _components(tree: _Tree) -> Iterator[RawFinding]:
    for member in tree.listing.members:
        shown = _file_component(member.rel)
        if shown is not None:
            yield tree.report(_AST_005, member.rel, excerpt=shown)
    folders = {found for rel in tree.paths if (found := _folder_component(rel)) is not None}
    for folder, shown in sorted(folders):
        yield tree.report(_AST_005, folder, excerpt=shown)
    for member in tree.listing.members:
        if _is_manifest(member.rel) and _is_text(tree, member):
            tree.ctx.deadline.check()
            yield from _manifest_findings(tree, member)


def _file_component(rel: str) -> str | None:
    """What kind of component file `rel` is (as the spec spells it), or None."""
    folded = [part.casefold() for part in rel.split("/")]
    if folded == ["hooks", "hooks.json"]:
        return "hooks/hooks.json"
    if folded == [".lsp.json"]:
        return ".lsp.json"
    if (
        len(folded) == 2
        and folded[0] == _WORKFLOWS_FOLDER
        and folded[1].endswith(_WORKFLOW_EXTENSION)
    ):
        return f"{_WORKFLOWS_FOLDER}/*{_WORKFLOW_EXTENSION}"
    return None


def _folder_component(rel: str) -> tuple[str, str] | None:
    """The component folder that holds `rel` as (the folder as it is on disk, how it is shown)."""
    parts = rel.split("/")
    if len(parts) > 1 and parts[0].casefold() in _COMPONENT_FOLDERS:
        return f"{parts[0]}/", f"{parts[0].casefold()}/"
    return None


def _is_manifest(rel: str) -> bool:
    folded = [part.casefold() for part in rel.split("/")]
    return folded in ([_MANIFEST_NAME], [_MANIFEST_FOLDER, _MANIFEST_NAME])


def _is_text(tree: _Tree, member: Member) -> bool:
    verdict = tree.classes.get(member.rel)
    return verdict is not None and verdict.kind == "text"


def _manifest_findings(tree: _Tree, member: Member) -> Iterator[RawFinding]:
    try:
        raw = read_member(member, MAX_MANIFEST_BYTES)
    except MemberUnreadable as failure:
        note = NOTE_MANIFEST_TOO_LARGE if failure.cause == "too_large" else failure.reason
        yield _gap(tree, note, member.rel)
        return
    for key in _component_keys(raw):
        label = f"{_MANIFEST_NAME}:{key}"
        yield tree.report(_AST_005, member.rel, note=label, excerpt=f"{_MANIFEST_NAME}: {key}")


def _component_keys(raw: bytes) -> tuple[str, ...]:
    """The component keys a manifest declares, or none when it is not a JSON object.

    Bytes that are not UTF-8 (a `UnicodeDecodeError`) and text that is not JSON are both a
    `ValueError`; a document nested too deeply to parse is a `RecursionError`.
    """
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        return ()
    if not isinstance(document, dict):
        return ()
    keys = [key for key in _MANIFEST_KEYS if key in document]
    experimental = document.get(_EXPERIMENTAL_KEY)
    if isinstance(experimental, dict) and _MONITORS_KEY in experimental:
        keys.append(f"{_EXPERIMENTAL_KEY}.{_MONITORS_KEY}")
    return tuple(keys)
