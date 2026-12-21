"""Retirement of one plugin: delete its folder and append a tombstone to `retired.yaml` (D-S02-19).

A retirement is one commit object on `base_commit`, built in the object database like graduate and
demote (blocker B2: `core.proc` has no row for `git rm`, `add`, `commit` or `branch`). The tree is
the `ls_tree` of the base without the plugin folder and without the old `retired.yaml`, plus the
new `retired.yaml` as the one extra file of `TreeEditor.rebuild`; every other path keeps its mode
and object id. No ref is written, nothing is pushed, no working tree is touched, and no evidence
file is written (a retirement is not a tier move). The caller publishes the commit by id and opens
the pull request from `RetireCommit.branch`.

- `render_retired` writes the file: the schema line, then `retired: []` or one block per entry in
  the order given. Every text is a double-quoted scalar in the JSON style (a quote, a backslash
  and any character that is not printable are escaped), the day is written bare as YYYY-MM-DD.
- `retire_plugin` reads the old file with `git.show` (at most `cfg.limits.max_config_bytes`) and
  `area.parse_retired`, appends `RetiredEntry(name, retired_at, reason, replaced_by)`, renders the
  file again and parses the result before it is used: what was written must read back as exactly
  the old entries plus the new one.

Refusals are `MoveError` (exit code 2) with a text that names a rule and never a value: a name that
is already in `retired.yaml` (names are never reused), a reason that is empty, over 280 characters
or not printable, a `replaced_by` that is not a kebab-case name or is the plugin itself, a plugin
record that does not match its folder, and a plugin folder with no file at the base. A
`retired.yaml` the strict reader refuses stays a `ConfigError`, and one that is too large stays a
`GitError`; both are exit code 2 too.

PROPOSALS (the spec is silent, recorded for the PR body):
- `retired_at` is the UTC calendar date of `now`, so one instant gives one date on every machine;
  a naive `now` is a `ValueError` before any git call, as in graduate.
- A tree without a `retired.yaml` is read as an empty list and the new file is created; a
  `retired.yaml` that is a link or not a regular file is a `MoveError`.
- `replaced_by` is checked for its shape only; whether the replacement exists is not asked here.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Final

from yakiire.market.area import (
    MAX_REASON_CHARS,
    RETIRED_FILE,
    RETIRED_SCHEMA,
    RetiredEntry,
    parse_retired,
)
from yakiire.market.config_model import MarketConfig
from yakiire.market.errors import ConfigError
from yakiire.market.git_port import GitRunner, Identity, TreeEntry
from yakiire.market.gittree import MoveError, TreeEditor, move_branch_name
from yakiire.market.layout import AREA_NAME_MAX, MK_KEBAB, PLUGIN_NAME_MAX, PLUGINS_DIR
from yakiire.market.models import PluginRecord, Tier

__all__ = ["RetireCommit", "render_retired", "retire_plugin"]

REGULAR_FILE_MODES: Final = frozenset(("100644", "100755"))
MAX_BMP_CODE: Final = 0xFFFF


@dataclass(frozen=True, slots=True)
class RetireCommit:
    """The commit object of a retirement; nothing is published and no ref is written."""

    plugin: str
    base_commit: str
    commit: str
    tree: str
    branch: str
    message: str


# --- retired.yaml -----------------------------------------------------------------------------


def _escape(char: str) -> str:
    if char == '"':
        return '\\"'
    if char == "\\":
        return "\\\\"
    if char.isprintable():
        return char
    code = ord(char)
    return f"\\u{code:04x}" if code <= MAX_BMP_CODE else f"\\U{code:08x}"


def _quote(text: str) -> str:
    return '"' + "".join(_escape(char) for char in text) + '"'


def _render_entry(entry: RetiredEntry) -> str:
    lines = [
        f"  - name: {_quote(entry.name)}",
        f"    retired_at: {entry.retired_at.isoformat()}",
        f"    reason: {_quote(entry.reason)}",
    ]
    if entry.replaced_by is not None:
        lines.append(f"    replaced_by: {_quote(entry.replaced_by)}")
    return "\n".join(lines) + "\n"


def render_retired(entries: Sequence[RetiredEntry]) -> str:
    """The text of a `retired.yaml` holding `entries` in the order given."""
    head = f"schema: {RETIRED_SCHEMA}\n"
    if not entries:
        return head + "retired: []\n"
    return head + "retired:\n" + "".join(_render_entry(entry) for entry in entries)


def _read_back(text: str, expected: tuple[RetiredEntry, ...]) -> None:
    try:
        entries = parse_retired(text)
    except ConfigError as exc:
        raise MoveError(f"the new retired.yaml does not read back: {exc}") from exc
    if entries != expected:
        raise MoveError("the new retired.yaml does not read back as written")


def _old_entries(
    git: GitRunner, base: str, entries: Sequence[TreeEntry], max_bytes: int
) -> tuple[RetiredEntry, ...]:
    """The entries of `retired.yaml` at the base; a tree without the file has none."""
    found = [entry for entry in entries if entry.path == RETIRED_FILE]
    if not found:
        return ()
    if found[0].kind != "blob" or found[0].mode not in REGULAR_FILE_MODES:
        raise MoveError(f"{RETIRED_FILE} is not a regular file at the base commit")
    raw = git.show(base, RETIRED_FILE, max_bytes=max_bytes)
    try:
        return parse_retired(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise MoveError(f"{RETIRED_FILE} is not valid UTF-8") from None


# --- the inputs -------------------------------------------------------------------------------


def _is_kebab(text: str, limit: int) -> bool:
    return len(text) <= limit and MK_KEBAB.fullmatch(text) is not None


def _source_folder(record: PluginRecord) -> tuple[str, str]:
    """The plugin name and the folder of its tier; the record must say what the tree says."""
    name = record.name
    if name is None or name != record.dir_name or not _is_kebab(name, PLUGIN_NAME_MAX):
        raise MoveError("a retirement needs a plugin whose manifest name is its folder name")
    if record.tier is Tier.DOMAIN:
        if record.area is None or not _is_kebab(record.area, AREA_NAME_MAX):
            raise MoveError("a domain plugin needs a kebab-case area")
        folder = f"{PLUGINS_DIR}/{record.tier.value}/{record.area}/{name}"
    else:
        folder = f"{PLUGINS_DIR}/{record.tier.value}/{name}"
    if record.path != folder:
        raise MoveError("plugin path does not match its tier")
    return name, folder


def _checked_reason(reason: str) -> str:
    if not reason.strip() or len(reason) > MAX_REASON_CHARS or not reason.isprintable():
        raise MoveError(f"reason must be printable text of 1 to {MAX_REASON_CHARS} characters")
    return reason


def _checked_replacement(replaced_by: str | None, plugin: str) -> str | None:
    if replaced_by is None:
        return None
    if not _is_kebab(replaced_by, PLUGIN_NAME_MAX):
        raise MoveError("replaced_by must be a kebab-case plugin name")
    if replaced_by == plugin:
        raise MoveError("a plugin cannot be replaced by itself")
    return replaced_by


def _retired_day(now: datetime) -> date:
    if now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    return now.astimezone(UTC).date()


def retire_plugin(
    *,
    git: GitRunner,
    editor: TreeEditor,
    base_commit: str,
    record: PluginRecord,
    reason: str,
    replaced_by: str | None,
    cfg: MarketConfig,
    now: datetime,
    identity: Identity,
) -> RetireCommit:
    """One commit on `base_commit` that deletes the plugin folder and appends its tombstone.

    The parent is the commit `base_commit` resolves to. Everything that needs no process is
    checked first; then the tree of the base is read, the name is checked against the old
    `retired.yaml`, and the commit is built. No ref is written and nothing is pushed.
    """
    day = _retired_day(now)
    plugin, folder = _source_folder(record)
    chosen = _checked_reason(reason)
    replacement = _checked_replacement(replaced_by, plugin)
    branch = move_branch_name("retire", plugin)
    base = git.rev_parse(base_commit)
    entries = git.ls_tree(base)
    old = _old_entries(git, base, entries, cfg.limits.max_config_bytes)
    if any(entry.name == plugin for entry in old):
        raise MoveError(f"plugin is already in {RETIRED_FILE}; a retired name is never reused")
    prefix = folder + "/"
    if not any(entry.path.startswith(prefix) for entry in entries):
        raise MoveError("plugin folder is empty at the base commit")
    expected = (*old, RetiredEntry(plugin, day, chosen, replacement))
    text = render_retired(expected)
    _read_back(text, expected)
    kept = tuple(
        entry
        for entry in entries
        if not entry.path.startswith(prefix) and entry.path != RETIRED_FILE
    )
    tree = editor.rebuild(kept, {RETIRED_FILE: text.encode("utf-8")})
    message = f"retire: remove {plugin}"
    commit = git.commit_tree(tree, [base], message, identity=identity, when=now)
    return RetireCommit(
        plugin=plugin, base_commit=base, commit=commit, tree=tree, branch=branch, message=message
    )
