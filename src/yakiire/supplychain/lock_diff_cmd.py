"""`lock diff` (wave 2, S12-C, unit U12): the files that differ between a lock entry and a tree.

Contract sections 1 to 4. `lock diff KEY --against PATH|HEX` compares the tree of one lock entry
with a folder or with a hash, and prints only file NAMES (never contents) and hashes. Nothing is
written: no store, no folder, no lock, no ledger row.

TWO FORMS. `--against` is a hash when it is 64 hexadecimal characters, with or without `sha256:`
(PROPOSAL: the prefix is accepted because `lock status` prints it); anything else is a folder.

- PATH form. The entry's tree is the one the resolver gives (`deps.resolver`, else a
  `SourceTreeResolver` over `--root`; neither is `ResolverUnavailable`); it must be a real folder,
  not a link. The other tree is PATH, held to the rules of `lock add` (`source_relative`: a real
  folder inside the current folder, no link, no `..`). Both are hashed with `tree_manifest`, so the
  lists are what is on disk now. When the entry's tree no longer hashes to the hash in the lock, a
  `note: tree on disk is not the locked tree` goes to standard error.
- HEX form. Both lists come from `sec_artifact_file`, the table `scan --record` fills, through ONE
  fixed SELECT with one `?` run by `dbguard.read_rows` on the READ-ONLY connection of
  `ledger_for(write=False)`: once for the locked hash and once for the hash given. A missing store,
  or a hash that was never recorded, is `DiffHexUnavailable` (exit 2, `diff_hex_unavailable`). The
  hash is checked to be 64 hex characters before any SQL; a value that is not is a folder name.

OUTPUT. `added` is a file that only the `--against` side holds, `removed` a file that only the
entry's tree holds, `changed` a file on both sides with another digest or another executable bit.
Names are sorted, printed through `render.safe`, and at most 200 of them are shown (added, then
removed, then changed), then a line with the counts. The trees are the same only when no name
differs and the two folder hashes are equal; two trees that differ in something this list cannot
show (a link) are `different` with no name, and a note says so. Exit 0 same, 1 different, 2 for an
unknown key, an unreadable tree or an unavailable side.

Standard library, `lock_errors`, `lock_read` and `render` at the top level; the engine and `typer`
are imported inside the functions (contract section 10).
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

from yakiire.supplychain.errors import SupplychainError
from yakiire.supplychain.lock_errors import (
    BadUsage,
    DiffHexUnavailable,
    ResolverUnavailable,
    UnknownKey,
)
from yakiire.supplychain.lock_read import EXIT_NEGATIVE, EXIT_OK, CommandResult
from yakiire.supplychain.render import compact_json, safe

if TYPE_CHECKING:
    import typer

    from yakiire.core.folderhash import TreeManifest
    from yakiire.supplychain.baseline_event import LedgerHandle
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.lockfile import LockEntry
    from yakiire.supplychain.resolver import LockResolver

__all__ = [
    "MAX_NAMES_SHOWN",
    "FileFact",
    "TreeDiff",
    "compare_files",
    "recorded_files",
    "register",
    "run_diff",
]

MAX_NAMES_SHOWN: Final = 200
HASH_SCHEME: Final = "sha256:"
FORM_HASH: Final = "hash"
FORM_FOLDER: Final = "folder"
NOTE_NOT_LOCKED: Final = "tree on disk is not the locked tree"
NOTE_UNLISTED: Final = "the trees differ in something this list cannot show, such as a link"
_HEX64: Final = re.compile(r"[0-9a-fA-F]{64}")
_WHERE_ARTIFACT: Final = "sec_artifact_file"
_HINT: Final = "record the folder with scan --record first"
# ONE fixed statement with one placeholder: the hash is never formatted into the text. The LEFT
# JOIN keeps a recorded tree with no files (one row with NULL columns) apart from an unrecorded
# hash (no row at all).
_FILES_SQL: Final = (
    "SELECT a.skill_sha256, f.rel, f.executable, f.file_sha256 "
    "FROM sec_artifact AS a LEFT JOIN sec_artifact_file AS f "
    "ON f.skill_sha256 = a.skill_sha256 WHERE a.skill_sha256 = ? ORDER BY f.rel"
)


@dataclass(frozen=True, slots=True)
class FileFact:
    """What the diff compares for one file: its name, its executable bit and its digest."""

    rel: str
    executable: bool
    sha256: str


@dataclass(frozen=True, slots=True)
class TreeDiff:
    """The names that differ between two lists, each group sorted."""

    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    changed: tuple[str, ...] = ()

    @property
    def empty(self) -> bool:
        return not (self.added or self.removed or self.changed)


@dataclass(frozen=True, slots=True)
class _Target:
    """The parsed `--against`: a `form` and its `value` (bare lowercase hex, or a relative path)."""

    form: str
    value: str


@dataclass(frozen=True, slots=True)
class _Outcome:
    """Both sides compared: the diff, whether the trees are the same, and the notes to show."""

    diff: TreeDiff
    same: bool
    notes: tuple[str, ...]


def compare_files(left: Sequence[FileFact], right: Sequence[FileFact]) -> TreeDiff:
    """`right` against `left`: names only in `right` are added, only in `left` removed."""
    before = {each.rel: each for each in left}
    after = {each.rel: each for each in right}
    return TreeDiff(
        added=tuple(sorted(after.keys() - before.keys())),
        removed=tuple(sorted(before.keys() - after.keys())),
        changed=tuple(
            sorted(name for name in before.keys() & after.keys() if before[name] != after[name])
        ),
    )


def recorded_files(handle: "LedgerHandle", folder_hash: str) -> tuple[FileFact, ...] | None:
    """The files `scan --record` stored for `folder_hash`, or None when it was never recorded.

    `folder_hash` is bound as the one parameter of a fixed statement; it is checked to be 64 hex
    characters by the caller and is never part of the SQL text.
    """
    from yakiire.supplychain.dbguard import read_rows

    rows = read_rows(handle.conn, _WHERE_ARTIFACT, _FILES_SQL, (folder_hash,))
    if not rows:
        return None
    return tuple(FileFact(str(row[1]), bool(row[2]), str(row[3])) for row in rows if row[1])


# --- the two sides ------------------------------------------------------------------------------


def _target(against: str | None, deps: "LockDeps") -> _Target:
    """Classify `--against` and, for a folder, hold it to the rules of `lock add`."""
    from yakiire.supplychain.lock_add_cmd import source_relative

    if against is None or not against:
        raise BadUsage("--against", "is required")
    bare = against.removeprefix(HASH_SCHEME)
    if _HEX64.fullmatch(bare) is not None:
        return _Target(FORM_HASH, bare.lower())
    return _Target(FORM_FOLDER, source_relative(Path(against), deps.cwd))


def _resolver(deps: "LockDeps", root: Path | None) -> "LockResolver":
    if deps.resolver is not None:
        return deps.resolver
    if root is None:
        raise ResolverUnavailable("--root", "is required when no installer resolver is given")
    from yakiire.supplychain.resolver import SourceTreeResolver

    return SourceTreeResolver(deps.cwd / root)


def _entry_folder(deps: "LockDeps", entry: "LockEntry", root: Path | None) -> Path:
    """The folder of the entry itself: a real folder, not a link."""
    try:
        rows = tuple(_resolver(deps, root).paths(entry))
    except ValueError:
        raise ResolverUnavailable(
            "entry folder", "has a source path the resolver refuses"
        ) from None
    row = next((each for each in rows if each.skill is None), None)
    if row is None:
        raise ResolverUnavailable("entry folder", "is not given by the resolver")
    if row.path.is_symlink() or not row.path.is_dir():
        raise ResolverUnavailable("entry folder", "is missing, is a link or is not a folder")
    return row.path


def _manifest(
    folder: Path, label: str, error: type[SupplychainError]
) -> "tuple[TreeManifest, tuple[FileFact, ...]]":
    """The manifest of `folder` and its file facts; a refusal is `error` (the reason is a slug)."""
    from yakiire.core.folderhash import HashRefused, tree_manifest

    try:
        manifest = tree_manifest(folder)
    except HashRefused as refused:
        raise error(label, f"cannot be hashed ({refused.reason.value})") from None
    return manifest, tuple(FileFact(e.rel, e.executable, e.sha256) for e in manifest.files)


def _against_folder(
    entry: "LockEntry", deps: "LockDeps", root: Path | None, relative: str
) -> _Outcome:
    entry_manifest, left = _manifest(
        _entry_folder(deps, entry, root), "entry folder", ResolverUnavailable
    )
    other_manifest, right = _manifest(deps.cwd / relative, "--against", BadUsage)
    notes = () if entry_manifest.folder_hash == entry.folder_hash else (NOTE_NOT_LOCKED,)
    return _outcome(left, right, entry_manifest.folder_hash, other_manifest.folder_hash, notes)


def _against_hash(
    entry: "LockEntry", deps: "LockDeps", checked: Path | None, wanted: str
) -> _Outcome:
    from yakiire.supplychain.lock_context import open_ledger

    handle = None if checked is None else open_ledger(checked, deps, write=False)
    if handle is None:
        raise DiffHexUnavailable("scan store", f"does not exist; {_HINT}")
    try:
        left = recorded_files(handle, entry.folder_hash)
        right = recorded_files(handle, wanted)
    finally:
        handle.close()
    if left is None:
        raise DiffHexUnavailable("locked hash", f"was never recorded; {_HINT}")
    if right is None:
        raise DiffHexUnavailable("--against", f"was never recorded; {_HINT}")
    return _outcome(left, right, entry.folder_hash, wanted, ())


def _outcome(
    left: Sequence[FileFact],
    right: Sequence[FileFact],
    left_hash: str,
    right_hash: str,
    notes: tuple[str, ...],
) -> _Outcome:
    diff = compare_files(left, right)
    same = diff.empty and left_hash == right_hash
    if diff.empty and not same:
        notes = (*notes, NOTE_UNLISTED)
    return _Outcome(diff, same, notes)


# --- the report ---------------------------------------------------------------------------------


def _shown(diff: TreeDiff) -> tuple[tuple[str, str], ...]:
    """The first `MAX_NAMES_SHOWN` names as (marker, printable name): added, removed, changed."""
    marked = (
        *(("+", each) for each in diff.added),
        *(("-", each) for each in diff.removed),
        *(("~", each) for each in diff.changed),
    )
    return tuple((marker, safe(name)) for marker, name in marked[:MAX_NAMES_SHOWN])


def _counts(diff: TreeDiff) -> dict[str, int]:
    return {"added": len(diff.added), "removed": len(diff.removed), "changed": len(diff.changed)}


def _against_label(target: _Target) -> str:
    return HASH_SCHEME + target.value if target.form == FORM_HASH else safe(target.value)


def _text(key: str, entry: "LockEntry", target: _Target, outcome: _Outcome) -> str:
    counts = _counts(outcome.diff)
    shown = _shown(outcome.diff)
    lines = [
        f"key: {safe(key)}",
        f"locked: {safe(HASH_SCHEME + entry.folder_hash)}",
        f"against: {target.form} {_against_label(target)}",
        f"result: {'same' if outcome.same else 'different'}",
        *(f"{marker} {name}" for marker, name in shown),
    ]
    hidden = sum(counts.values()) - len(shown)
    if hidden > 0:
        lines.append(f"... {hidden} more not shown")
    lines.append(
        f"added {counts['added']}, removed {counts['removed']}, changed {counts['changed']}"
    )
    return "\n".join(lines) + "\n"


def _json(key: str, entry: "LockEntry", target: _Target, outcome: _Outcome) -> str:
    shown = _shown(outcome.diff)
    counts = _counts(outcome.diff)
    names = {
        group: [name for marker, name in shown if marker == mark]
        for group, mark in (("added", "+"), ("removed", "-"), ("changed", "~"))
    }
    return compact_json(
        {
            "ok": outcome.same,
            "key": safe(key),
            "form": target.form,
            "locked": safe(HASH_SCHEME + entry.folder_hash),
            "against": _against_label(target),
            "same": outcome.same,
            **names,
            "counts": counts,
            "truncated": sum(counts.values()) > len(shown),
        }
    )


def run_diff(
    deps: "LockDeps",
    *,
    key: str,
    against: str | None,
    scope: str,
    root: Path | None,
    home_opt: Path | None,
    as_json: bool,
) -> CommandResult:
    """Compare the entry `key` of the lock of `scope` with `against`; reads only, writes nothing."""
    from yakiire.supplychain.lock_context import lock_path, read_home, resolve_home
    from yakiire.supplychain.lock_write_cmd import valid_key, valid_scope
    from yakiire.supplychain.lockfile import load_lock_or_empty

    wanted_key = valid_key(key)
    chosen_scope = valid_scope(scope)
    target = _target(against, deps)
    home = resolve_home(home_opt, deps)
    checked = read_home(home, deps)
    entry = load_lock_or_empty(lock_path(chosen_scope, home, deps.cwd)).entries.get(wanted_key)
    if entry is None:
        raise UnknownKey("key")
    if target.form == FORM_HASH:
        outcome = _against_hash(entry, deps, checked, target.value)
    else:
        outcome = _against_folder(entry, deps, root, target.value)
    out = (_json if as_json else _text)(wanted_key, entry, target, outcome)
    notes = tuple(f"note: {each}" for each in outcome.notes)
    return CommandResult(EXIT_OK if outcome.same else EXIT_NEGATIVE, out, notes)


def register(app: "typer.Typer", deps: "LockDeps | None") -> None:
    """Add `diff` to the `lock` app."""
    import typer

    from yakiire.supplychain import lock_help, lock_read
    from yakiire.supplychain.cli_lock import emit, resolve_deps

    @app.command("diff", help=lock_help.DIFF_HELP, short_help=lock_help.DIFF_SUMMARY)
    def diff_command(
        key: Annotated[str, typer.Argument(help=lock_help.ARG_KEY)],
        against: Annotated[
            str | None, typer.Option("--against", help=lock_help.OPT_AGAINST)
        ] = None,
        scope: Annotated[str, typer.Option("--scope", help=lock_help.OPT_SCOPE)] = "user",
        root: Annotated[Path | None, typer.Option("--root", help=lock_help.OPT_DIFF_ROOT)] = None,
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: run_diff(
                    resolve_deps(deps),
                    key=key,
                    against=against,
                    scope=scope,
                    root=root,
                    home_opt=home,
                    as_json=as_json,
                ),
                as_json=as_json,
            )
        )
