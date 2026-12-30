"""The file-only checks of the module `install` for `yakiire doctor` (S03 plan step 17, OD-W2-10 A).

Six checks, with the short ids of `CHECK_IDS` (`core.doctor` stamps the module name in front):

    agents-detected    the distinct agents that have a recorded install (PROPOSAL: the state files
                       hold no detection snapshot, so "detected" means "has a recorded row")
    marketplace-fresh  warn when a marketplace last synced more than 2 x its interval ago, by the
                       injected clock; skip when nothing was ever synced
    drift              each recorded target against its recorded hash (a read-only folder hash of
                       the first 64 rows, links refused); a link or special file is a fail. A
                       native row counts only when its folder is under `<home>/native/claude`, which
                       Claude loads in place; the agent keeps its own copies of the others. A link
                       row is judged against the layout, never against the link: it
                       must be the managed relative link of its scope root, and the shared folder
                       behind it is hashed. Neither `.claude` nor `.claude/skills` may be a link
                       (one exception: `.claude/skills` as the link to the shared folder root of
                       the same scope), and the link and the shared folder must both resolve to
                       `<real scope root>/.agents/skills/<name>`. A row past the cap is never a
                       pass: the check warns and counts the rows it did not verify. A problem with
                       a copy or a link is listed by the skill name and the agent, redacted, and
                       one with a native row by its published folder
    lock-consistent    PROPOSAL: every key of `installed-skills.json` has a row in
                       `install-state.json` and the other way round
    duplicates         the disagreement notes `install_state_document` wrote, with the scope roots
                       counted by their real path
    listing-budget     always a skip: the state files hold no skill name or description to cost

They read only the three state files under `<home>/state` (names from `state_file.StateFiles`)
through `core.safeio.read_untrusted_text` (links, pipes and oversize files are refused) and the
recorded targets through `lstat` and the folder hasher. Nothing is opened for writing, no cache file
is made, and no exception text is shown: a missing file is a skip, a damaged one a warn, both with
the hint to run `yakiire install`. Every name that came from a file is shown through
`core.terminal.printable` and cut to a fixed length first.

The state folder is `ctx.home`, else the constant variable `YAKIIRE_HOME` of `ctx.environ` when it
is absolute; with neither, every check is a skip. This module never reads the real process: the
ambient readers belong to the `cli*` modules, which pass the folder in `ctx.home`.
"""

import json
import os
import posixpath
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, Protocol

from yakiire.core.clock import Clock, SystemClock, parse_utc
from yakiire.core.doctor import DoctorContext, Outcome, Status
from yakiire.core.folderhash import FolderHasher, HashRefused, TreeManifest
from yakiire.core.redact import redact_text
from yakiire.core.safeio import UnsafeFile, read_untrusted_text
from yakiire.core.terminal import printable
from yakiire.install.state_file import SCHEMA, StateFiles

CHECK_IDS: Final = (
    "agents-detected",
    "marketplace-fresh",
    "drift",
    "lock-consistent",
    "duplicates",
    "listing-budget",
)
AGENTS_CHECK, FRESH_CHECK, DRIFT_CHECK, LOCK_CHECK, DUPLICATES_CHECK, BUDGET_CHECK = CHECK_IDS

HOME_VARIABLE: Final = "YAKIIRE_HOME"
MAX_STATE_BYTES: Final = 4 << 20
MAX_DRIFT_ROWS: Final = 64
MAX_SHOWN: Final = 3
SHOWN_CHARS: Final = 80
NOTE_CHARS: Final = 160
FRESH_FACTOR: Final = 2
MS_PER_MINUTE: Final = 60_000
# the layout of `adapters.base`, copied because this module imports no engine module
CLAUDE_LINK_DIR: Final = ".claude/skills"
STORE_DIR: Final = ".agents/skills"
# under the home: the folder `native_source` publishes and Claude loads plugins from, same reason
PUBLISHED_DIR: Final = ("native", "claude")
READS_OTHER_NOTE: Final = (
    "; the copy Claude reads differs from the recorded one: another project or scope may have "
    "installed another version"
)

RUN_INSTALL_HINT: Final = "run yakiire install"
RUN_SYNC_HINT: Final = "run yakiire sync"
RESTORE_HINT: Final = "run yakiire install to restore them"
LOOK_FIRST_HINT: Final = "look at them before running yakiire install"
NO_HOME_MESSAGE: Final = "no state folder to look in"
NO_HOME_HINT: Final = "give an absolute path in --home or $YAKIIRE_HOME"
NO_INSTALL_MESSAGE: Final = "no install is recorded"
BUDGET_MESSAGE: Final = "not computable from the state files"

type _Seen = Literal["intact", "drifted", "missing", "unreadable", "hostile"]
_PROBLEMS: Final[tuple[_Seen, ...]] = ("hostile", "drifted", "missing", "unreadable")
# the problems that show the folder no longer holds what was recorded
_CHANGED: Final[frozenset[_Seen]] = frozenset({"hostile", "drifted", "missing"})


@dataclass(frozen=True, slots=True)
class _ClaudeDir:
    """How `<scope>/.claude/skills` stands: a problem to report, else a real folder or the alias."""

    problem: _Seen | None
    aliased: bool = False


class _Manifester(Protocol):
    """`core.folderhash.FolderHasher` and the test spies."""

    def manifest(self, path: Path | str) -> TreeManifest: ...


@dataclass(frozen=True, slots=True)
class _Doc:
    name: str
    state: Literal["ok", "absent", "corrupt"]
    body: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class _Files:
    install_state: _Doc
    sync_status: _Doc
    installed_skills: _Doc


def run_checks(
    ctx: DoctorContext, *, clock: Clock | None = None, hasher: _Manifester | None = None
) -> tuple[Outcome, ...]:
    """The six outcomes, in the order of `CHECK_IDS`; `core.doctor` calls this with `ctx` only."""
    home = _state_home(ctx)
    if home is None:
        return tuple(
            Outcome(item, Status.SKIP, NO_HOME_MESSAGE, NO_HOME_HINT) for item in CHECK_IDS
        )
    states = StateFiles(home)
    files = _Files(
        _load(states.install_state_path, "rows", list),
        _load(states.sync_status_path, "marketplaces", dict),
        _load(states.installed_skills_path, "skills", dict),
    )
    now_ms = (clock or SystemClock()).now_ms()
    return (
        _check_agents(files),
        _check_fresh(files, now_ms),
        _check_drift(files, hasher or FolderHasher(), home),
        _check_lock(files),
        _check_duplicates(files),
        Outcome(BUDGET_CHECK, Status.SKIP, BUDGET_MESSAGE),
    )


def _state_home(ctx: DoctorContext) -> Path | None:
    if ctx.home is not None:
        return ctx.home if ctx.home.is_absolute() else None
    raw = (ctx.environ or {}).get(HOME_VARIABLE)
    return Path(raw) if raw and os.path.isabs(raw) else None


def _load(path: Path, key: str, kind: type) -> _Doc:
    """One state file as a document: absent, corrupt (any refusal), or its checked top level."""
    name = path.name
    if os.path.islink(path.parent):
        return _Doc(name, "corrupt", {})
    try:
        text = read_untrusted_text(path, max_bytes=MAX_STATE_BYTES)
    except UnsafeFile as refused:
        gone = isinstance(refused.__cause__, FileNotFoundError | NotADirectoryError)
        return _Doc(name, "absent" if gone else "corrupt", {})
    try:
        body = json.loads(text)
    except (ValueError, RecursionError):
        return _Doc(name, "corrupt", {})
    if not isinstance(body, dict) or body.get("schema") != SCHEMA:
        return _Doc(name, "corrupt", {})
    if not isinstance(body.get(key), kind):
        return _Doc(name, "corrupt", {})
    return _Doc(name, "ok", body)


def _unavailable(check: str, *docs: _Doc) -> Outcome | None:
    """The skip or warn for the first file that cannot be used; None when all can."""
    for doc in docs:
        if doc.state == "absent":
            return Outcome(check, Status.SKIP, f"{doc.name} is not there yet", RUN_INSTALL_HINT)
        if doc.state == "corrupt":
            message = f"{doc.name} is not a plain, readable, valid state file"
            return Outcome(check, Status.WARN, message, RUN_INSTALL_HINT)
    return None


def _section(doc: _Doc, key: str) -> Mapping[object, object]:
    value = doc.body.get(key)
    return value if isinstance(value, dict) else {}


def _records(doc: _Doc) -> tuple[Mapping[str, object], ...]:
    rows = doc.body.get("rows")
    return tuple(item for item in rows if isinstance(item, dict)) if isinstance(rows, list) else ()


def _strings(records: Sequence[Mapping[str, object]], key: str) -> list[str]:
    return [value for item in records if isinstance(value := item.get(key), str)]


def _shown(text: str, limit: int = SHOWN_CHARS) -> str:
    cut = printable(text[:limit])
    return f"{cut}..." if len(text) > limit else cut


def _listed(items: Sequence[str], limit: int = SHOWN_CHARS, separator: str = ", ") -> str:
    head = separator.join(_shown(item, limit) for item in items[:MAX_SHOWN])
    extra = len(items) - MAX_SHOWN
    return head if extra <= 0 else f"{head} and {extra} more"


def _check_agents(files: _Files) -> Outcome:
    if (gone := _unavailable(AGENTS_CHECK, files.install_state)) is not None:
        return gone
    agents = sorted({name for name in _strings(_records(files.install_state), "agent") if name})
    if not agents:
        return Outcome(AGENTS_CHECK, Status.SKIP, NO_INSTALL_MESSAGE, RUN_INSTALL_HINT)
    message = f"{len(agents)} agent(s) with a recorded install: {_listed(agents)}"
    return Outcome(AGENTS_CHECK, Status.PASS, message)


def _staleness(entry: object, now_ms: int) -> Literal["fresh", "stale", "never", "unknown"]:
    if not isinstance(entry, dict):
        return "unknown"
    stamp = entry.get("last_ok_at")
    interval = entry.get("interval")
    if stamp is None:
        return "never"
    if not isinstance(stamp, str) or isinstance(interval, bool) or not isinstance(interval, int):
        return "unknown"
    try:
        last_ms = parse_utc(stamp)
    except ValueError:
        return "unknown"
    if interval <= 0:
        return "unknown"
    return "stale" if now_ms - last_ms > FRESH_FACTOR * interval * MS_PER_MINUTE else "fresh"


def _check_fresh(files: _Files, now_ms: int) -> Outcome:
    if (gone := _unavailable(FRESH_CHECK, files.sync_status)) is not None:
        return gone
    marketplaces = _section(files.sync_status, "marketplaces")
    verdicts = {str(name): _staleness(entry, now_ms) for name, entry in marketplaces.items()}
    stale = sorted(name for name, verdict in verdicts.items() if verdict == "stale")
    fresh = sum(1 for verdict in verdicts.values() if verdict == "fresh")
    if stale:
        message = f"{len(stale)} marketplace(s) not synced within {FRESH_FACTOR} x their interval"
        return Outcome(FRESH_CHECK, Status.WARN, f"{message}: {_listed(stale)}", RUN_SYNC_HINT)
    if fresh:
        message = f"{fresh} marketplace(s) synced within {FRESH_FACTOR} x their interval"
        return Outcome(FRESH_CHECK, Status.PASS, message)
    message = "never synced, or no sync interval is recorded"
    return Outcome(FRESH_CHECK, Status.SKIP, message, RUN_SYNC_HINT)


def _plain_name(name: str) -> bool:
    return name not in {"", ".", ".."} and os.path.basename(name) == name


def _link_text(name: str) -> str:
    """The relative text of the managed Claude link (the rule of `skillstore.links.link_text`)."""
    return posixpath.relpath(f"{STORE_DIR}/{name}", start=CLAUDE_LINK_DIR)


def _observe_folder(folder: str, recorded: object, hasher: _Manifester) -> _Seen:
    """One real folder against its recorded hash; a link, a special file or a file is hostile."""
    try:
        info = os.lstat(folder)
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError):
        return "unreadable"
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return "hostile"
    if not isinstance(recorded, str):
        return "unreadable"
    try:
        manifest = hasher.manifest(folder)
    except (HashRefused, OSError):
        return "unreadable"
    if manifest.symlinks or manifest.special:
        return "hostile"
    return "intact" if manifest.folder_hash == recorded else "drifted"


def _lstat_kind(path: str) -> os.stat_result | _Seen:
    """`lstat` of one path, or the verdict when it cannot be had (never follows the last part)."""
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError):
        return "unreadable"


def _is_store_alias(scope_root: str, skills: str) -> bool:
    """True for the one link the engine makes there: it names the shared folder root of this scope
    (the rule of `fsjail.root_alias`) and really resolves to it, links on the way included."""
    try:
        text = os.readlink(skills)
    except (OSError, ValueError):
        return False
    named = os.path.normpath(os.path.join(os.path.dirname(skills), text))
    store = os.path.join(scope_root, STORE_DIR)
    return named == os.path.normpath(store) and _real(skills) == os.path.join(
        _real(scope_root), STORE_DIR
    )


def _claude_dir(scope_root: str) -> _ClaudeDir:
    """`.claude` must be a real folder; `.claude/skills` a real folder or the alias of the store.

    Each part is looked at with `lstat`, so a linked parent is seen as a link and never followed:
    a per-skill link that is worded right inside a folder reached through a link is not ours.
    """
    parent = os.path.join(scope_root, os.path.dirname(CLAUDE_LINK_DIR))
    skills = os.path.join(scope_root, CLAUDE_LINK_DIR)
    for path in (parent, skills):
        info = _lstat_kind(path)
        if isinstance(info, str):
            return _ClaudeDir(info)
        if stat.S_ISDIR(info.st_mode):
            continue
        if path == skills and stat.S_ISLNK(info.st_mode) and _is_store_alias(scope_root, path):
            return _ClaudeDir(None, aliased=True)
        return _ClaudeDir("hostile")
    return _ClaudeDir(None)


def _link_problem(link: str, name: str) -> _Seen | None:
    """What is wrong with the per-skill link inside a real `.claude/skills`, else None."""
    info = _lstat_kind(link)
    if isinstance(info, str):
        return info
    if not stat.S_ISLNK(info.st_mode):
        return "hostile"
    try:
        destination = os.readlink(link)
    except (OSError, ValueError):
        return "unreadable"
    return None if destination == _link_text(name) else "hostile"


def _observe_link(record: Mapping[str, object], link: str, hasher: _Manifester) -> _Seen:
    """A `symlink` row: the recorded link must be the managed link of the layout, then the shared
    folder it stands for must match the recorded hash.

    The expected link path, its text and the shared folder are derived from the scope root and the
    skill name only; the link on disk is compared with them and never used to find them. The two
    parents of the link are vetted first, and the link and the shared folder must resolve to the
    same real folder inside the scope, so no linked parent can make a foreign folder look intact.
    """
    scope_root = record.get("scope_root")
    key = record.get("skill_key")
    if not (isinstance(scope_root, str) and os.path.isabs(scope_root) and isinstance(key, str)):
        return "unreadable"
    name = key.rpartition(":")[2]
    if not _plain_name(name) or link != os.path.join(scope_root, CLAUDE_LINK_DIR, name):
        return "hostile"
    parents = _claude_dir(scope_root)
    if parents.problem is not None:
        return parents.problem
    # behind the alias there is no per-skill link: the name already is the shared folder
    if not parents.aliased and (problem := _link_problem(link, name)) is not None:
        return problem
    shared = os.path.join(scope_root, STORE_DIR, name)
    canonical = os.path.join(_real(scope_root), STORE_DIR, name)
    if _real(link) != canonical or _real(shared) != canonical:
        return "hostile"
    return _observe_folder(shared, record.get("installed_sha256"), hasher)


def _observe(record: Mapping[str, object], hasher: _Manifester) -> _Seen:
    """What one recorded install looks like now; nothing but `lstat`, `readlink` and the hash."""
    target = record.get("target_path")
    if not (isinstance(target, str) and os.path.isabs(target)):
        return "unreadable"
    if record.get("mode") == "symlink":
        return _observe_link(record, target, hasher)
    return _observe_folder(target, record.get("installed_sha256"), hasher)


def _is_published(record: Mapping[str, object], root: str) -> bool:
    """True when the recorded folder is under `root`, the published folder of the state home.

    The target is compared as written and again with its parent resolved: a home spelled through
    a link still matches, and a linked folder inside `root` cannot take a row out of the check.
    The folder itself is never resolved, so a link in its place is still seen as a link.
    """
    target = record.get("target_path")
    if not (isinstance(target, str) and os.path.isabs(target)):
        return False
    path = os.path.normpath(target)
    resolved = os.path.join(_real(os.path.dirname(path)), os.path.basename(path))
    return path.startswith(os.path.join(os.path.normpath(root), "")) or resolved.startswith(
        os.path.join(_real(root), "")
    )


def _install_label(record: Mapping[str, object]) -> str:
    """How a problem row is listed: `<name> (<agent>)`, or a native row by its folder.

    The name is the skill key (`<plugin>:<skill>` for a plugin member); a row without one is named
    by the last part of its folder. Name and agent come from a state file, so they are redacted.
    """
    target = record.get("target_path")
    folder = target if isinstance(target, str) else ""
    if record.get("mode") == "native":
        return folder if len(folder) <= SHOWN_CHARS else f"{folder[:SHOWN_CHARS]}..."
    name = record.get("skill_key")
    if not (isinstance(name, str) and name):
        name = os.path.basename(folder) or "(no name)"
    agent = record.get("agent")
    if not (isinstance(agent, str) and agent):
        agent = "unknown agent"
    return f"{redact_text(name)} ({redact_text(agent)})"


def _check_drift(files: _Files, hasher: _Manifester, home: Path) -> Outcome:
    if (gone := _unavailable(DRIFT_CHECK, files.install_state)) is not None:
        return gone
    records = _records(files.install_state)
    if not records:
        return Outcome(DRIFT_CHECK, Status.SKIP, NO_INSTALL_MESSAGE, RUN_INSTALL_HINT)
    # other native rows are filtered out BEFORE the cap, so they never use up the checked rows
    root = os.path.join(home, *PUBLISHED_DIR)
    checkable = [
        item for item in records if item.get("mode") != "native" or _is_published(item, root)
    ]
    if not checkable:
        message = "only native installs are recorded; the agent verifies those"
        return Outcome(DRIFT_CHECK, Status.SKIP, message)
    reached = checkable[:MAX_DRIFT_ROWS]
    unverified = len(checkable) - len(reached)
    seen: dict[_Seen, list[str]] = {}
    note = ""
    for record in reached:
        state = _observe(record, hasher)
        seen.setdefault(state, []).append(_install_label(record))
        if record.get("mode") == "native" and state in _CHANGED:
            note = READS_OTHER_NOTE
    more = (
        f"; {unverified} more not verified (only the first {MAX_DRIFT_ROWS} are checked)"
        if unverified
        else ""
    )
    detail = ", ".join(f"{len(seen[state])} {state}" for state in _PROBLEMS if seen.get(state))
    if not detail:
        message = f"{len(reached)} recorded install(s) match{more}"
        return Outcome(DRIFT_CHECK, Status.WARN if unverified else Status.PASS, message)
    labels = [label for state in _PROBLEMS for label in seen.get(state, [])]
    listing = _listed(labels, NOTE_CHARS)
    message = f"{detail} of {len(reached)} recorded install(s): {listing}{note}{more}"
    if seen.get("hostile"):
        return Outcome(DRIFT_CHECK, Status.FAIL, message, LOOK_FIRST_HINT)
    return Outcome(DRIFT_CHECK, Status.WARN, message, RESTORE_HINT)


def _check_lock(files: _Files) -> Outcome:
    gone = _unavailable(LOCK_CHECK, files.install_state, files.installed_skills)
    if gone is not None:
        return gone
    records = _records(files.install_state)
    recorded = set(_strings(records, "skill_key"))
    listed = {str(key) for key in _section(files.installed_skills, "skills")}
    if not records and not listed:
        return Outcome(LOCK_CHECK, Status.SKIP, NO_INSTALL_MESSAGE, RUN_INSTALL_HINT)
    # a native plugin row carries no plugin name, so its `plugin:skill` keys cannot be matched
    has_native = any(item.get("mode") == "native" for item in records)
    unrecorded = sorted(key for key in listed - recorded if not (has_native and ":" in key))
    unlisted = sorted(recorded - listed)
    if not unrecorded and not unlisted:
        return Outcome(
            LOCK_CHECK, Status.PASS, f"{len(listed)} skill(s) match the recorded installs"
        )
    parts = []
    if unrecorded:
        parts.append(
            f"{len(unrecorded)} registry key(s) without a recorded install: {_listed(unrecorded)}"
        )
    if unlisted:
        parts.append(
            f"{len(unlisted)} recorded skill(s) missing from the registry: {_listed(unlisted)}"
        )
    return Outcome(LOCK_CHECK, Status.WARN, "; ".join(parts), RUN_INSTALL_HINT)


def _real(text: str) -> str:
    try:
        return os.path.realpath(text)
    except (OSError, ValueError):
        return text


def _check_duplicates(files: _Files) -> Outcome:
    if (gone := _unavailable(DUPLICATES_CHECK, files.install_state)) is not None:
        return gone
    records = _records(files.install_state)
    if not records:
        return Outcome(DUPLICATES_CHECK, Status.SKIP, NO_INSTALL_MESSAGE, RUN_INSTALL_HINT)
    notes = files.install_state.body.get("notes")
    shown = [note for note in notes if isinstance(note, str)] if isinstance(notes, list) else []
    if shown:
        message = f"{len(shown)} disagreement(s) between agents or scopes: "
        listing = _listed(shown, NOTE_CHARS, "; ")
        return Outcome(DUPLICATES_CHECK, Status.WARN, message + listing, RUN_INSTALL_HINT)
    scopes = {_real(root) for root in _strings(records, "scope_root")}
    message = f"no skill differs between agents or scopes ({len(scopes)} scope root(s))"
    return Outcome(DUPLICATES_CHECK, Status.PASS, message)
