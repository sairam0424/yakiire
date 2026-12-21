"""The static dashboard writer (S05 M3, unit U6): `dash build --out DIR` without a server.

Layout of an output folder, frozen by the plan:

* `.yakiire-dash.json`, the marker `{"schema": 1, "tool": "yakiire dash", "files": [...]}`;
* `index.html` and `health.html`;
* `skills/<page_name>.html` for each skill that is on at least one of the five ranked lists.

The pages are pure functions of the stored measures: equal database and equal `now` give
byte-identical files (`generated_at` is `now[:10]`, never the system clock).

The folder is written as an adversary might have prepared it, so the writer follows these rules:

1. The output leaf is checked with `lstat` first: a symbolic link, a file or a missing parent is
   refused before anything is written. Only the leaf is created (mode 0o755 under the umask).
2. The folder is then opened with `O_NOFOLLOW | O_DIRECTORY` and every later call is relative to
   that descriptor (`dir_fd`), so a swap of the path after the check cannot redirect a write. The
   marker check runs on that descriptor too.
3. A non-empty folder is ours only when it holds a regular file named like the marker with valid
   JSON, schema 1 and a `files` list. Anything else (a README, a marker of another schema, invalid
   JSON, a folder named like the marker) is foreign: `ConfigError`, nothing written or changed.
4. The `files` of the old marker are untrusted text. An entry counts only when it fully matches
   `names.PAGE_NAME_PATTERN`; every other entry is ignored and never unlinked. Only validated names
   are ever removed, one by one and relative to the descriptor: never recursively, never by glob.
5. Every file is written to a fresh `.tmp-<hex>` name opened with `O_EXCL | O_NOFOLLOW` (a planted
   link at that name is never followed, another name is tried), flushed to disk and renamed onto
   its final name inside the same folder. A failure removes the temporary file.
6. The marker is written FIRST and lists the old and the new names together, so a build that stops
   half way stays ours and leaves no page that a later build cannot remove. After the pages are
   written and the stale ones are removed, the marker is rewritten with the new names only.

Imports are limited to the standard library modules named in this docstring's rules (`os`, `json`,
`secrets`, `stat`, `errno`) and the dashboard modules: no network, no process, no HTML engine.
"""

from __future__ import annotations

import errno
import json
import os
import secrets
import sqlite3
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.errors import ConfigError
from yakiire.core.terminal import printable
from yakiire.dash.api import (
    MAX_LIMIT,
    daily_series,
    health_payload,
    skill_measures_payload,
    skills_payload,
)
from yakiire.dash.names import (
    HEALTH_FILE,
    INDEX_FILE,
    MARKER_NAME,
    PAGE_NAME_PATTERN,
    SKILLS_DIR,
    page_name,
)
from yakiire.dash.page_skill import render_skill
from yakiire.dash.pages import render_health, render_index
from yakiire.dash.read import LEADER_KEYS, read_windows

#: The schema number of the marker file this module writes and accepts.
MARKER_SCHEMA: Final[int] = 1
#: Rows of each ranking whose skills get a page; a skill outside every list has no page.
LIST_LIMIT: Final[int] = MAX_LIMIT

_TOOL_NAME: Final[str] = "yakiire dash"
_MARKER_READ_LIMIT: Final[int] = 1 << 20
_READ_CHUNK: Final[int] = 1 << 16
_DIR_MODE: Final[int] = 0o755
_FILE_MODE: Final[int] = 0o644
_TEMP_PREFIX: Final[str] = ".tmp-"
_TEMP_ATTEMPTS: Final[int] = 5
_SKILLS_PREFIX: Final[str] = f"{SKILLS_DIR}/"
_NOT_A_FOLDER_ERRNOS: Final[frozenset[int]] = frozenset({errno.ELOOP, errno.ENOTDIR})


def _flag(name: str) -> int:
    return int(getattr(os, name, 0))


_DIR_FLAGS: Final[int] = (
    os.O_RDONLY | _flag("O_DIRECTORY") | _flag("O_NOFOLLOW") | _flag("O_CLOEXEC")
)
_READ_FLAGS: Final[int] = (
    os.O_RDONLY | _flag("O_NOFOLLOW") | _flag("O_CLOEXEC") | _flag("O_NONBLOCK")
)
_CREATE_FLAGS: Final[int] = (
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _flag("O_NOFOLLOW") | _flag("O_CLOEXEC")
)
_SAFE_CALLS_READY: Final[bool] = (
    all(call in os.supports_dir_fd for call in (os.open, os.rename, os.unlink, os.stat, os.mkdir))
    and _flag("O_NOFOLLOW") != 0
    and _flag("O_DIRECTORY") != 0
)


@dataclass(frozen=True)
class BuildSummary:
    """What a build did: pages written (`2 + skills`), skill pages, skipped skills, removals."""

    out: str
    pages: int
    skills: int
    skipped: int
    removed: int


@dataclass(frozen=True)
class _Site:
    """Every page of a build, by relative name in write order, and the skills left without one."""

    files: Mapping[str, str]
    skills: int
    skipped: int


def _temp_suffix() -> str:
    """Eight random hex characters for a temporary file name (patched by the safety tests)."""
    return secrets.token_hex(4)


# --- the pages (pure reads) ---


def _listed_keys(payloads: Mapping[str, Mapping[str, object]]) -> list[str]:
    """The skill keys of the five rankings, each once, in order of first appearance."""
    seen: dict[str, None] = {}
    for key in LEADER_KEYS:
        entries = payloads[key].get("skills")
        if not isinstance(entries, list):
            continue
        for entry in entries:
            skill = entry.get("skill_key") if isinstance(entry, Mapping) else None
            if isinstance(skill, str):
                seen.setdefault(skill, None)
    return list(seen)


def _page_name_or_none(skill_key: str) -> str | None:
    try:
        return page_name(skill_key)
    except ValueError:
        return None


def _skill_pages(
    conn: sqlite3.Connection, keys: list[str], *, days: int, stamp: str
) -> dict[str, str]:
    """The page of each key that `page_name` accepts and that has a stored window, by page name."""
    pages: dict[str, str] = {}
    for key in keys:
        name = _page_name_or_none(key)
        if name is None:
            continue
        measures = skill_measures_payload(conn, key, days=days)
        window_end = None if measures is None else measures.get("window_end")
        if measures is None or not isinstance(window_end, str):
            continue
        daily = daily_series(conn, key, window_end=window_end, days=days)
        pages[name] = render_skill(measures, daily, generated_at=stamp)
    return pages


def _render_site(conn: sqlite3.Connection, *, now: str, days: int) -> _Site:
    """Every page of the site as text. Reads the database and touches no file."""
    stamp = now[:10]
    payloads = {
        key: skills_payload(conn, by=key, days=days, limit=LIST_LIMIT) for key in LEADER_KEYS
    }
    skill_pages = _skill_pages(conn, _listed_keys(payloads), days=days, stamp=stamp)
    stored = read_windows(conn, window_days=days)
    skipped = sum(1 for m in stored if _page_name_or_none(m.skill_key) not in skill_pages)
    health = render_health(health_payload(conn, now=now), generated_at=stamp, skipped=skipped)
    index = render_index(payloads, generated_at=stamp, skipped=skipped)
    files = {name: skill_pages[name] for name in sorted(skill_pages)}
    files[HEALTH_FILE] = health
    files[INDEX_FILE] = index
    return _Site(files=files, skills=len(skill_pages), skipped=skipped)


# --- the output folder ---


def _refuse(out: str, reason: str) -> ConfigError:
    return ConfigError(f"refusing --out {printable(out)}: {reason}")


def _require_safe_calls() -> None:
    if not _SAFE_CALLS_READY:
        raise ConfigError("dash build needs folder-relative file calls, which this system lacks")


def _prepare_out(out: Path) -> None:
    """Refuse a link, a non-folder or a missing parent; create the leaf when it is missing."""
    try:
        info = os.lstat(out)
    except (FileNotFoundError, NotADirectoryError):
        if not out.parent.is_dir():
            raise _refuse(str(out), "its parent folder does not exist") from None
        try:
            os.mkdir(out, _DIR_MODE)
        except FileExistsError:
            return  # made by someone else meanwhile: the descriptor open below refuses a link
        return
    if stat.S_ISLNK(info.st_mode):
        raise _refuse(str(out), "it is a symbolic link")
    if not stat.S_ISDIR(info.st_mode):
        raise _refuse(str(out), "it exists and is not a folder")


def _open_folder(name: str, *, dir_fd: int | None, label: str) -> int:
    """A descriptor of the folder `name`; a link or a non-folder there is a ConfigError."""
    try:
        return os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in _NOT_A_FOLDER_ERRNOS:
            raise _refuse(label, "it is not a plain folder (a link was found)") from exc
        raise


def _read_bounded(fd: int) -> bytes | None:
    """Up to the marker limit of bytes of `fd`, or None when the file is longer."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, _READ_CHUNK)
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > _MARKER_READ_LIMIT:
            return None
        chunks.append(chunk)


def _marker_files(dir_fd: int) -> list[object] | None:
    """The `files` list of a valid marker in the folder, or None when there is none."""
    try:
        fd = os.open(MARKER_NAME, _READ_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in _NOT_A_FOLDER_ERRNOS:
            return None  # a link where the marker should be
        raise
    try:
        data = _read_bounded(fd) if stat.S_ISREG(os.fstat(fd).st_mode) else None
    finally:
        os.close(fd)
    if data is None:
        return None
    try:
        document = json.loads(data)
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    schema, files = document.get("schema"), document.get("files")
    if isinstance(schema, bool) or schema != MARKER_SCHEMA or not isinstance(files, list):
        return None
    return files


def _old_names(dir_fd: int, out: str) -> list[str]:
    """The validated page names of the old marker; [] for an empty folder; ConfigError if foreign.

    Entries that do not fully match `PAGE_NAME_PATTERN` are untrusted and dropped here, so no
    later step can ever see them.
    """
    if not os.listdir(dir_fd):
        return []
    files = _marker_files(dir_fd)
    if files is None:
        raise _refuse(out, f"the folder is not empty and holds no valid {MARKER_NAME}")
    return sorted(
        {n for n in files if isinstance(n, str) and PAGE_NAME_PATTERN.fullmatch(n) is not None}
    )


def _skills_folder_exists(dir_fd: int, out: str) -> bool:
    """True when `skills` is a real folder, False when absent; a link or a file is refused."""
    try:
        info = os.stat(SKILLS_DIR, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode):
        raise _refuse(out, f"{SKILLS_DIR} is not a plain folder")
    return True


# --- writing ---


def _create_temp(dir_fd: int) -> tuple[str, int]:
    """A fresh `.tmp-<hex>` file in the folder; a name that is taken (even by a link) is skipped."""
    for _attempt in range(_TEMP_ATTEMPTS):
        temp = f"{_TEMP_PREFIX}{_temp_suffix()}"
        try:
            return temp, os.open(temp, _CREATE_FLAGS, _FILE_MODE, dir_fd=dir_fd)
        except FileExistsError:
            continue
    raise FileExistsError(errno.EEXIST, "no free temporary file name after several tries")


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def _discard(dir_fd: int, temp: str) -> None:
    """Remove a temporary file after a failure. The caller re-raises the error that matters."""
    try:
        os.unlink(temp, dir_fd=dir_fd)
    except OSError:
        return


def _write_file(dir_fd: int, name: str, data: bytes) -> None:
    """Write `data` as `name` through an exclusive temporary file and a rename in the folder."""
    temp, fd = _create_temp(dir_fd)
    try:
        try:
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(temp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        _discard(dir_fd, temp)
        raise


def _marker_bytes(names: list[str]) -> bytes:
    document = {"schema": MARKER_SCHEMA, "tool": _TOOL_NAME, "files": sorted(names)}
    return (json.dumps(document, indent=2) + "\n").encode("utf-8")


def _skills_fd(root_fd: int, *, exists: bool, create: bool, out: str) -> int | None:
    """A descriptor of `skills`, made when `create` is set; None when there is nothing to open."""
    if not exists and not create:
        return None
    if not exists:
        os.mkdir(SKILLS_DIR, _DIR_MODE, dir_fd=root_fd)
    return _open_folder(SKILLS_DIR, dir_fd=root_fd, label=out)


def _remove_stale(root_fd: int, skills_fd: int | None, name: str) -> bool:
    """Unlink one validated old name; True when a file or link was removed.

    A name that is absent, or that now names a folder or anything but a file or link, is left
    alone: it is not ours to remove.
    """
    in_skills = name.startswith(_SKILLS_PREFIX)
    folder_fd = skills_fd if in_skills else root_fd
    if folder_fd is None:
        return False
    base = name.removeprefix(_SKILLS_PREFIX) if in_skills else name
    try:
        info = os.stat(base, dir_fd=folder_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
        return False
    os.unlink(base, dir_fd=folder_fd)
    return True


def _publish(root_fd: int, site: _Site, old: list[str], out: str) -> int:
    """Write the marker, the pages and the final marker; the number of stale files removed."""
    names = sorted(site.files)
    exists = _skills_folder_exists(root_fd, out)
    _write_file(root_fd, MARKER_NAME, _marker_bytes(sorted({*old, *names})))
    skills_fd = _skills_fd(root_fd, exists=exists, create=site.skills > 0, out=out)
    removed = 0
    try:
        if skills_fd is not None:
            for name in names:
                if name.startswith(_SKILLS_PREFIX):
                    page = site.files[name].encode("utf-8")
                    _write_file(skills_fd, name.removeprefix(_SKILLS_PREFIX), page)
        for name in (HEALTH_FILE, INDEX_FILE):
            _write_file(root_fd, name, site.files[name].encode("utf-8"))
        kept = set(names)
        for name in old:
            if name not in kept and _remove_stale(root_fd, skills_fd, name):
                removed += 1
    finally:
        if skills_fd is not None:
            os.close(skills_fd)
    _write_file(root_fd, MARKER_NAME, _marker_bytes(names))
    return removed


def build_site(conn: sqlite3.Connection, out: Path, *, now: str, days: int = 28) -> BuildSummary:
    """Build the static dashboard of the stored measures into the folder `out`.

    `now` is an ISO instant; its first ten characters are the generation date on every page, and
    it is the clock of the health page. `days` is the stored window length the pages show (28 or
    7). Pages come from the five ranked lists of `LIST_LIMIT` rows; `skipped` counts the skills of
    the newest stored window of that length that got no page. A foreign non-empty folder, a link
    or a file at `out` or at `out/skills`, and a missing parent folder are a `ConfigError`.
    """
    site = _render_site(conn, now=now, days=days)
    _require_safe_calls()
    shown = str(out)
    _prepare_out(out)
    root_fd = _open_folder(os.fspath(out), dir_fd=None, label=shown)
    try:
        old = _old_names(root_fd, shown)
        removed = _publish(root_fd, site, old, shown)
    finally:
        os.close(root_fd)
    return BuildSummary(
        out=shown,
        pages=len(site.files),
        skills=site.skills,
        skipped=site.skipped,
        removed=removed,
    )
