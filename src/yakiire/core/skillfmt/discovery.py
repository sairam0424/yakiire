"""Which folders under a path are skills, and which are plugin roots (S01 5.2 step 1).

A path is one skill when it holds a child named `SKILL.md` in any capitalisation: the names the
folder lists are compared casefolded (never an existence check, which on a case-insensitive disk
would say yes for `skill.md`), so `SKILL.md`, `skill.md`, `Skill.md` and `SKILL.MD` all make a
skill. Otherwise the walk goes down the tree, skipping `.git`, `node_modules`, `.venv` and
`__pycache__`, never going into a skill it found, and never following a folder link it meets on
the way. Every folder named `skills` (the path itself if it is named so) gives its children whose
names do not start with a dot and that hold a skill file, sorted by name, the first `entry_cap` of
them (500): more is partial coverage with a note. A plugin root is a folder that holds
`.claude-plugin/plugin.json`, at the path itself or anywhere in the walk.

The casefolded match is deliberately wider than the module line of the plan ("exactly SKILL.md or
skill.md"): the plan's own engine note (names are compared casefolded) and the case-folding test
IC-26 overrule that line. A skill whose file is spelled wrong is still found and linted, and the
layout rule SK-LAY-001 then reports every spelling other than `SKILL.md`.

Links are followed in exactly two places: a child of a `skills` folder, and a `skills` folder that
is itself a link (`.claude/skills -> ../.agents/skills`). A folder a link led into is walked no
further than its skill children, and those can be links again (to a skill, or to another `skills`
folder), so a chain of links is followed one link at a time. A link is followed only when its real
path lies inside the repository, which is the nearest folder at or above the path that holds a
`.git` (folder or file), and the path itself when there is none. A link that leaves it is not
entered, is reported in the notes as SK-LAY-003 `escapes_root` and makes the coverage partial; a
link that does not resolve (dangling or a loop) is skipped with a note, and a link with a target
outside the repository as written is judged without asking the file system about the target (see
`tree.resolve_link`).

A graph of links can lead round in a circle that the operating system does not call a loop (a link
named `skills` in a `skills` folder that leads back to that folder), so the walk also keeps the way
it came down: the real path it began with and every folder a link led it into. A link that leads
back into one of them is skipped with one note (`link_cycle`) and the coverage stays complete,
because that folder is being walked. A way down that has crossed `MAX_LINK_HOPS` links takes no
more: the next link is skipped with one note (`link_depth`) and the coverage is partial. A link is
noted once, however many paths lead to the folder that holds it.

Two paths that lead to the same real folder are one skill. The canonical path is the first, sorted
by path text, that was reached without crossing a link, else the first sorted; the others are its
aliases, sorted. Skills come back sorted by their canonical path. A skill keeps at most `entry_cap`
paths that crossed a link (500), the first in walk order, however many folders hold such a link:
the rest are not listed, with one note, and the coverage is partial. The path that crossed no link
is always kept. A folder that a link leads to and that is not a `skills` folder is listed once:
what the first listing found (a skill file or none) answers every later link, at no cost.

The walk is iterative and bounded: it lists at most `WALK_ENTRY_CAP` directory entries (the ceiling
of `core.mcpsurfaces`), then stops with partial coverage. A path that is not there or not a folder
is a UsageError; a folder the system will not list is a SkillIOError. Paths are shown through
`core.displaypath.display_path`. Standard library plus the base modules.
"""

import os
import stat
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import Final

from yakiire.core.displaypath import display_path
from yakiire.core.mcpsurfaces import MAX_ENTRIES
from yakiire.core.skillfmt.constants import DISCOVERY_ENTRY_CAP
from yakiire.core.skillfmt.errors import UsageError
from yakiire.core.skillfmt.models import Discovery, PluginRef, SkillRef
from yakiire.core.skillfmt.tree import io_failure, resolve_link
from yakiire.core.terminal import printable

WALK_ENTRY_CAP: Final = MAX_ENTRIES
MAX_LINK_HOPS: Final = 64  # links on one way down; a real repository uses two or three

_SKILLS_FOLDER: Final = "skills"
_SKILL_FILE_FOLDED: Final = "skill.md"
_REPOSITORY_MARK: Final = ".git"
_PLUGIN_FOLDER: Final = ".claude-plugin"
_PLUGIN_MANIFEST: Final = "plugin.json"
_SKIPPED_EXACT: Final = frozenset({".git", "node_modules", ".venv"})
_SKIPPED_FOLDED: Final = frozenset({"__pycache__"})
_ESCAPES: Final = "escapes_root"
_CYCLE: Final = "link_cycle"
_TOO_DEEP: Final = "link_depth"


@dataclass(frozen=True, slots=True)
class _Folder:
    """A folder on the walk: the path it was reached by, its real path, and what that allows."""

    path: Path
    real: str
    chain: tuple[str, ...]  # the real path of the start, then of each folder a link led into
    is_skills: bool  # it is named `skills`
    is_candidate: bool  # a child of a skills folder, not hidden: it may be a skill
    is_root: bool = False

    @property
    def via_link(self) -> bool:
        """Whether a link was crossed on the way here."""
        return len(self.chain) > 1

    @property
    def is_linked_leaf(self) -> bool:
        """Whether a link led here and the folder is no `skills` folder: only whether it holds a
        skill file matters, because the walk goes no further into it."""
        return self.via_link and not self.is_skills


@dataclass(frozen=True, slots=True)
class _Reached:
    """A folder found to be a skill or a plugin root, with the path it was reached by."""

    path: Path
    real: str
    via_link: bool


def discover_skills(root: Path, *, entry_cap: int = DISCOVERY_ENTRY_CAP) -> Discovery:
    """The skills and plugin roots under `root` (see the module docstring).

    Raises UsageError when `root` is not a folder and SkillIOError when a folder cannot be listed.
    """
    _require_folder(root)
    real_root = os.path.realpath(root)
    walk = _Walk(_repository_root(real_root), entry_cap)
    walk.run(_start(root, real_root))
    return walk.result()


def _start(root: Path, real_root: str) -> _Folder:
    named = os.path.basename(os.path.abspath(root)) == _SKILLS_FOLDER
    return _Folder(root, real_root, (real_root,), is_skills=named, is_candidate=False, is_root=True)


def _require_folder(root: Path) -> None:
    try:
        mode = os.stat(root).st_mode
    except (FileNotFoundError, NotADirectoryError) as error:
        raise UsageError(f"no such folder: {printable(os.fspath(root))}") from error
    except OSError as error:
        raise io_failure(root, error) from error
    if not stat.S_ISDIR(mode):
        raise UsageError(f"not a folder: {printable(os.fspath(root))}")


def _repository_root(real_root: str) -> str:
    """The nearest folder at or above `real_root` that holds a `.git`, else `real_root`."""
    here = Path(real_root)
    for folder in (here, *here.parents):
        if _has_repository_mark(folder):
            return str(folder)
    return real_root


def _has_repository_mark(folder: Path) -> bool:
    try:
        os.lstat(folder / _REPOSITORY_MARK)
    except OSError:
        return False  # not there, or not allowed to look: no mark, which can only narrow the links
    return True


def _skipped(name: str) -> bool:
    return name in _SKIPPED_EXACT or name.casefold() in _SKIPPED_FOLDED


def _has_skill_file(entries: list[os.DirEntry[str]]) -> bool:
    return any(entry.name.casefold() == _SKILL_FILE_FOLDED for entry in entries)


def _is_real_folder(entry: os.DirEntry[str]) -> bool:
    try:
        return entry.is_dir(follow_symlinks=False)
    except OSError as error:
        raise io_failure(entry.path, error) from error


# --- the walk ----------------------------------------------------------------------------------


class _Walk:
    """The state of one discovery: what was found, what was said, how much was listed."""

    def __init__(self, boundary: str, entry_cap: int) -> None:
        self._boundary = boundary
        self._entry_cap = entry_cap
        self._cwd = _working_folder()
        self._home = _home_folder()
        self._seen = 0
        self._stopped = False
        self._partial = False
        self._skills: list[_Reached] = []
        self._plugins: list[_Reached] = []
        self._notes: list[str] = []
        self._taken: dict[str, int] = {}
        self._capped: set[str] = set()
        self._holds_skill_file: dict[str, bool] = {}  # real path of each folder listed so far
        self._linked: dict[str, int] = {}  # real skill: paths that crossed a link, kept so far
        self._alias_capped: set[str] = set()
        self._cut_links: set[str] = set()  # the real links that were skipped and said so

    def run(self, start: _Folder) -> None:
        pending = [start]
        while pending and not self._stopped:
            pending.extend(reversed(self._visit(pending.pop())))

    def result(self) -> Discovery:
        return Discovery(
            skills=self._skill_refs(),
            plugins=tuple(self._plugin_refs()),
            partial=self._partial,
            notes=tuple(self._notes),
        )

    # -- one folder --

    def _visit(self, folder: _Folder) -> list[_Folder]:
        if folder.is_linked_leaf and folder.real in self._holds_skill_file:
            return self._visit_listed(folder)
        entries = self._list(folder)
        if entries is None:
            return []
        has_skill_file = _has_skill_file(entries)
        self._holds_skill_file[folder.real] = has_skill_file
        is_skill = has_skill_file and (folder.is_root or folder.is_candidate)
        if is_skill:
            self._add_skill(folder)
        if folder.is_root or (not is_skill and not folder.via_link):
            self._look_for_plugin(folder, entries)
        if is_skill:
            return []
        return self._children(folder, entries)

    def _visit_listed(self, folder: _Folder) -> list[_Folder]:
        """A link to a folder that was listed before: the first listing answers, nothing is read."""
        if self._holds_skill_file[folder.real]:
            self._add_skill(folder)
        return []

    def _list(self, folder: _Folder) -> list[os.DirEntry[str]] | None:
        """The entries of the folder in name order; None when the walk's ceiling is reached."""
        room = WALK_ENTRY_CAP - self._seen
        try:
            with os.scandir(folder.real) as scanner:
                listed = list(islice(scanner, room + 1))
        except OSError as error:
            raise io_failure(folder.path, error) from error
        if len(listed) > room:
            self._stop()
            return None
        self._seen += len(listed)
        return sorted(listed, key=lambda entry: entry.name)

    def _stop(self) -> None:
        self._stopped = True
        self._partial = True
        self._notes.append(
            f"the walk stopped after {WALK_ENTRY_CAP:,} entries; coverage is partial"
        )

    # -- the children of a folder --

    def _children(self, folder: _Folder, entries: list[os.DirEntry[str]]) -> list[_Folder]:
        children = [self._child(folder, entry) for entry in entries]
        return [child for child in children if child is not None]

    def _child(self, folder: _Folder, entry: os.DirEntry[str]) -> _Folder | None:
        name = entry.name
        candidate = folder.is_skills and not name.startswith(".")
        if _skipped(name) or (folder.via_link and not candidate):
            return None
        if entry.is_symlink():
            if not candidate and name != _SKILLS_FOLDER:
                return None
            return self._follow(folder, entry, candidate)
        if not _is_real_folder(entry):
            return None
        return _Folder(
            folder.path / name,
            os.path.join(folder.real, name),
            folder.chain,
            name == _SKILLS_FOLDER,
            candidate,
        )

    def _follow(self, folder: _Folder, entry: os.DirEntry[str], candidate: bool) -> _Folder | None:
        """The folder a link leads to, if it may be entered; otherwise say why not."""
        path = folder.path / entry.name
        link = os.path.join(folder.real, entry.name)
        real = self._resolve(path, entry.path, link)
        if real is None or not os.path.isdir(real) or self._is_cut(folder, path, link, real):
            return None
        return _Folder(path, real, (*folder.chain, real), entry.name == _SKILLS_FOLDER, candidate)

    def _resolve(self, path: Path, entry_path: str, link: str) -> str | None:
        """The real path a link ends at, or None after saying why it is not entered."""
        try:
            target = os.readlink(entry_path)
        except OSError as error:
            raise io_failure(entry_path, error) from error
        resolution = resolve_link(link, target, self._boundary)
        if resolution.status == _ESCAPES:
            self._partial = True
            self._notes.append(
                f"SK-LAY-003 {_ESCAPES}: {self._note_text(path)} leads outside the repository "
                "and was not entered"
            )
            return None
        if resolution.real is None:
            self._notes.append(
                f"{self._note_text(path)}: link does not resolve ({resolution.status}); skipped"
            )
            return None
        return resolution.real

    def _is_cut(self, folder: _Folder, path: Path, link: str, real: str) -> bool:
        """Whether a link must not be entered: it leads back into a folder on the way down, or the
        way down has crossed all the links it may. A cut link is noted once."""
        if real in folder.chain:
            self._note_cut(link, path, f"link leads back into a folder on the way down ({_CYCLE})")
            return True
        if len(folder.chain) > MAX_LINK_HOPS:
            self._partial = True
            self._note_cut(
                link, path, f"more than {MAX_LINK_HOPS} links on the way down ({_TOO_DEEP})"
            )
            return True
        return False

    def _note_cut(self, link: str, path: Path, why: str) -> None:
        if link in self._cut_links:
            return
        self._cut_links.add(link)
        self._notes.append(f"{self._note_text(path)}: {why}; skipped")

    # -- what was found --

    def _add_skill(self, folder: _Folder) -> None:
        reached = _Reached(folder.path, folder.real, folder.via_link)
        if folder.is_root:
            self._skills.append(reached)
            return
        parent = folder.path.parent
        key = parent.as_posix()
        taken = self._taken.get(key, 0)
        if taken >= self._entry_cap:
            self._note_cap(key, parent)
            return
        if folder.via_link and not self._has_room_for_link(folder):
            return
        self._taken[key] = taken + 1
        self._skills.append(reached)

    def _has_room_for_link(self, folder: _Folder) -> bool:
        """Whether the skill may keep one more path that crossed a link; else say so, once."""
        kept = self._linked.get(folder.real, 0)
        if kept < self._entry_cap:
            self._linked[folder.real] = kept + 1
            return True
        self._partial = True
        if folder.real not in self._alias_capped:
            self._alias_capped.add(folder.real)
            self._notes.append(
                f"{self._note_text(folder.path)}: more than {self._entry_cap} links lead to one "
                "skill; the others were not listed"
            )
        return False

    def _note_cap(self, key: str, parent: Path) -> None:
        self._partial = True
        if key in self._capped:
            return
        self._capped.add(key)
        self._notes.append(
            f"{self._note_text(parent)}: more than {self._entry_cap} skills; "
            f"only the first {self._entry_cap} were read"
        )

    def _look_for_plugin(self, folder: _Folder, entries: list[os.DirEntry[str]]) -> None:
        for entry in entries:
            if entry.name == _PLUGIN_FOLDER and _is_real_folder(entry):
                manifest = os.path.join(folder.real, _PLUGIN_FOLDER, _PLUGIN_MANIFEST)
                if _is_not_a_folder(manifest):
                    self._plugins.append(_Reached(folder.path, folder.real, folder.via_link))
                return

    def _skill_refs(self) -> tuple[SkillRef, ...]:
        by_real: dict[str, list[_Reached]] = {}
        for reached in self._skills:
            by_real.setdefault(reached.real, []).append(reached)
        refs = [self._skill_ref(real, group) for real, group in by_real.items()]
        return tuple(sorted(refs, key=lambda ref: ref.path.as_posix()))

    def _skill_ref(self, real: str, group: list[_Reached]) -> SkillRef:
        ordered = sorted(group, key=lambda reached: reached.path.as_posix())
        direct = [reached for reached in ordered if not reached.via_link]
        canonical = direct[0] if direct else ordered[0]
        aliases = sorted(self._shown(r.path) for r in ordered if r is not canonical)
        return SkillRef(canonical.path, self._shown(canonical.path), Path(real), tuple(aliases))

    def _plugin_refs(self) -> list[PluginRef]:
        ordered = sorted(self._plugins, key=lambda reached: reached.path.as_posix())
        return [PluginRef(reached.path, self._shown(reached.path)) for reached in ordered]

    def _shown(self, path: Path) -> str:
        return display_path(path, cwd=self._cwd, home=self._home)

    def _note_text(self, path: Path) -> str:
        return printable(self._shown(path))


def _is_not_a_folder(path: str) -> bool:
    """Whether something other than a folder is at `path` (a link counts, and is not followed)."""
    try:
        mode = os.lstat(path).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as error:
        raise io_failure(path, error) from error
    return not stat.S_ISDIR(mode)


def _working_folder() -> Path:
    try:
        return Path.cwd()
    except OSError as error:
        raise io_failure(".", error) from error


def _home_folder() -> Path | None:
    """The home folder, or None when it cannot be told or is not absolute (no `~` spelling)."""
    try:
        home = Path.home()
    except RuntimeError:
        return None
    return home if home.is_absolute() else None
