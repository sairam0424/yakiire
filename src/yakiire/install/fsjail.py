"""FsJail: every write, folder, link, replace and delete of the installer goes through here.

The jail is built on directory file descriptors, not on path strings. It opens the (resolved)
scope root, then walks every component below it with `O_NOFOLLOW | O_DIRECTORY`, so a component
swapped for a link after a check cannot redirect the next step: the descriptor already points at
the real folder. Every folder it uses must be owned by the effective user and not writable by
others, nor by a group other than the user's private group, unless sticky. A private group is the
one of Debian, Ubuntu and Fedora, where gid == uid (and umask 002 makes `git clone` and `mkdir`
folders 0775); on macOS the primary group is the shared `staff`, so a group-writable folder stays
refused there. Nothing is chmodded except a folder the jail creates itself.

The boundary is an allow-list of exact folders, not a containment root (review LENS-3): a write
is accepted only when the PARENT folder equals one of the skills roots, `.yakiire`, or lies in
`.yakiire/tmp` (the stage area). The home is never added to a project jail. Only a skills root
may be a symlink, and it is followed only when it points at ANOTHER skills root of the same
scope (the dotfiles shape `.claude/skills -> ../.agents/skills`); `.yakiire`, `.yakiire/tmp`, the
lock and the stage are never followed (LENS-4). Verbs: mkdirs, write_file, symlink, replace,
unlink, rmtree, chmod and utime; each reports the attempted write to the injected sink first.
There is no write-failure code in the spec, so a failed write is `E_PATH_ESCAPE` with a `reason`.
"""

import contextlib
import errno
import os
import shutil
import stat
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Final, Protocol

from yakiire.install.errors import InstallError, install_error
from yakiire.install.roots import real

DIR_FLAGS: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
LEAF_FLAGS: Final = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
CREATE_FLAGS: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
PRIVATE_FLAGS: Final = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
YAKIIRE_DIR: Final = ".yakiire"
STAGE_AREA: Final = (".yakiire", "tmp")
OWNER_DIR_MODE: Final = 0o700
SHARED_DIR_MODE: Final = 0o755
PRIVATE_FILE_MODE: Final = 0o600
_NOT_A_FOLDER: Final = frozenset({errno.ELOOP, errno.ENOTDIR})
_DENIED: Final = frozenset({errno.EACCES, errno.EPERM, errno.EROFS})
_NO_ROOM: Final = frozenset({errno.ENOSPC, errno.EDQUOT})

Parts = tuple[str, ...]


class AuditSink(Protocol):
    """Receives the path of every attempted write (the harness fails a write outside tmp)."""

    def record(self, path: str | os.PathLike[str]) -> None: ...


class FsJail:
    """The write boundary of one scope root; see the module docstring."""

    def __init__(
        self,
        scope_root: Path,
        skills_roots: Sequence[str],
        *,
        audit: AuditSink | None = None,
        euid: int | None = None,
        device_probe: Callable[[int], int] | None = None,
    ) -> None:
        self._root = real(scope_root)
        self._skills = tuple("/".join(self._parts(root)) for root in skills_roots)
        self._audit = audit
        self._euid = os.geteuid() if euid is None else euid
        self._probe = device_probe

    @property
    def scope_root(self) -> Path:
        return self._root

    @property
    def skills_roots(self) -> tuple[str, ...]:
        return self._skills

    def path(self, rel: str) -> Path:
        """The absolute path of `rel` below the scope root (checked for `..` and the like)."""
        return self._root.joinpath(*self._parts(rel))

    def device_of(self, fd: int) -> int:
        return self._probe(fd) if self._probe is not None else os.fstat(fd).st_dev

    # --- reads -----------------------------------------------------------------------------

    @contextmanager
    def directory(self, rel: str, *, create: bool = False) -> Iterator[int]:
        """Yield a descriptor of the folder `rel` (FileNotFoundError when it is missing)."""
        fd = self._walk(self._parts(rel, allow_empty=True), create=create, allow_follow=True)
        try:
            yield fd
        finally:
            os.close(fd)

    def lstat(self, rel: str) -> os.stat_result | None:
        """lstat of `rel`, or None when it or a parent folder is missing. Reads only."""
        parts = self._parts(rel)
        try:
            fd = self._walk(parts[:-1], create=False, allow_follow=True)
        except FileNotFoundError:
            return None
        try:
            return os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        finally:
            os.close(fd)

    def exists(self, rel: str) -> bool:
        return self.lstat(rel) is not None

    def readlink(self, rel: str) -> str:
        parts = self._parts(rel)
        fd = self._walk(parts[:-1], create=False, allow_follow=True)
        try:
            return os.readlink(parts[-1], dir_fd=fd)
        finally:
            os.close(fd)

    def root_alias(self, rel: str) -> str | None:
        """The skills root that the skills root `rel` is a followed link to, else None."""
        parts = self._parts(rel)
        try:
            fd = self._walk(parts[:-1], create=False, allow_follow=True)
        except FileNotFoundError:
            return None
        try:
            info = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISLNK(info.st_mode):
                return None
            return "/".join(self._link_target(parts, os.readlink(parts[-1], dir_fd=fd)))
        except FileNotFoundError:
            return None
        finally:
            os.close(fd)

    # --- writes ----------------------------------------------------------------------------

    def mkdirs(self, rel: str) -> None:
        with self.directory(rel, create=True):
            pass

    def write_file(self, rel: str, data: bytes, mode: int = 0o644) -> None:
        parts = self._parts(rel)
        fd = self._parent(parts, create=True)
        try:
            self._report(parts)
            try:
                leaf = os.open(parts[-1], CREATE_FLAGS, mode, dir_fd=fd)
            except OSError as exc:
                raise self._leaf_error(exc, fd, parts) from exc
            try:
                write_all(leaf, data)
                os.fchmod(leaf, mode)
                os.fsync(leaf)
            except OSError as exc:
                if exc.errno not in _NO_ROOM:
                    raise
                self._discard(fd, parts[-1])
                raise self._os_error(exc, "/".join(parts)) from exc
            finally:
                os.close(leaf)
        finally:
            os.close(fd)

    @staticmethod
    def _discard(parent_fd: int, name: str) -> None:
        """Remove the half-written file this call created (O_EXCL made it ours)."""
        with contextlib.suppress(OSError):
            os.unlink(name, dir_fd=parent_fd)

    def open_private_file(self, rel: str) -> int:
        """Open (create at 0600) a plain file of ours; a link, FIFO or foreign file is refused."""
        parts = self._parts(rel)
        fd = self._parent(parts, create=True)
        try:
            self._report(parts)
            try:
                leaf = os.open(parts[-1], PRIVATE_FLAGS, PRIVATE_FILE_MODE, dir_fd=fd)
            except OSError as exc:
                raise self._leaf_error(exc, fd, parts) from exc
        finally:
            os.close(fd)
        info = os.fstat(leaf)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != self._euid:
            os.close(leaf)
            raise self._unsafe("not_regular_file", "/".join(parts), "is not a plain file of ours")
        return leaf

    def symlink(self, rel: str, target: str) -> None:
        parts = self._parts(rel)
        fd = self._parent(parts, create=True)
        try:
            self._report(parts)
            try:
                os.symlink(target, parts[-1], dir_fd=fd)
            except FileExistsError:
                raise
            except OSError as exc:
                raise self._os_error(exc, "/".join(parts)) from exc
        finally:
            os.close(fd)

    def replace(self, src: str, dst: str) -> None:
        src_parts, dst_parts = self._parts(src), self._parts(dst)
        src_fd = self._parent(src_parts, create=False)
        try:
            dst_fd = self._parent(dst_parts, create=False)
            try:
                self.replace_at(src_fd, src_parts[-1], dst_fd, dst_parts[-1], shown=dst)
            finally:
                os.close(dst_fd)
        finally:
            os.close(src_fd)

    def replace_at(
        self, src_fd: int, src_name: str, dst_fd: int, dst_name: str, *, shown: str
    ) -> None:
        """One `os.replace` between two open folders; EXDEV is E_CROSS_DEVICE, the rest typed."""
        self._report(self._parts(shown))
        try:
            os.replace(src_name, dst_name, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
        except OSError as exc:
            raise self._os_error(exc, shown) from exc

    def unlink(self, rel: str) -> None:
        parts = self._parts(rel)
        fd = self._parent(parts, create=False)
        try:
            self._report(parts)
            try:
                os.unlink(parts[-1], dir_fd=fd)
            except OSError as exc:
                raise self._os_error(exc, rel) from exc
        finally:
            os.close(fd)

    def rmtree(self, rel: str) -> None:
        parts = self._parts(rel)
        fd = self._parent(parts, create=False)
        try:
            self.rmtree_at(fd, parts[-1], shown=rel)
        finally:
            os.close(fd)

    def rmtree_at(self, parent_fd: int, name: str, *, shown: str) -> None:
        """Delete `name` inside the open folder `parent_fd` without following any link."""
        self._report(self._parts(shown))
        try:
            info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                shutil.rmtree(name, dir_fd=parent_fd)
            else:
                os.unlink(name, dir_fd=parent_fd)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise self._os_error(exc, shown) from exc

    def chmod(self, rel: str, mode: int) -> None:
        self._on_leaf(rel, lambda leaf: os.fchmod(leaf, mode))

    def utime(self, rel: str, times: tuple[float, float]) -> None:
        self._on_leaf(rel, lambda leaf: os.utime(leaf, times))

    # --- the walk --------------------------------------------------------------------------

    def _on_leaf(self, rel: str, action: Callable[[int], None]) -> None:
        parts = self._parts(rel)
        fd = self._parent(parts, create=False)
        try:
            self._report(parts)
            try:
                leaf = os.open(parts[-1], LEAF_FLAGS, dir_fd=fd)
            except OSError as exc:
                raise self._leaf_error(exc, fd, parts) from exc
            try:
                self._require_plain(leaf, parts)
                action(leaf)
            finally:
                os.close(leaf)
        finally:
            os.close(fd)

    def _require_plain(self, leaf: int, parts: Parts) -> None:
        """chmod and utime act on a file or a folder only; a FIFO, socket or device is refused."""
        mode = os.fstat(leaf).st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            raise self._unsafe("not_regular_file", "/".join(parts), "is not a plain file or folder")

    def _parent(self, parts: Parts, *, create: bool) -> int:
        """Open the parent folder of a write, after the allow-list says it may be written."""
        parent = parts[:-1]
        joined = "/".join(parent)
        if joined not in self._skills and joined != YAKIIRE_DIR and parent[:2] != STAGE_AREA:
            raise self._unsafe("not_allowed_dir", "/".join(parts), "is not in a folder we write")
        return self._walk(parent, create=create, allow_follow=True)

    def _walk(self, parts: Parts, *, create: bool, allow_follow: bool) -> int:
        fd = self._open_root()
        done: list[str] = []
        try:
            for name in parts:
                done.append(name)
                child = self._open_child(fd, name, tuple(done), create, allow_follow)
                os.close(fd)
                fd = child
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _open_root(self) -> int:
        try:
            fd = os.open(self._root, DIR_FLAGS)
        except OSError as exc:
            raise self._os_error(exc, str(self._root)) from exc
        self._vet_or_close(fd, str(self._root))
        return fd

    def _open_child(self, fd: int, name: str, done: Parts, create: bool, allow_follow: bool) -> int:
        shown = "/".join(done)
        try:
            child = os.open(name, DIR_FLAGS, dir_fd=fd)
        except FileNotFoundError:
            if not create:
                raise FileNotFoundError(errno.ENOENT, "no such folder", shown) from None
            child = self._create_child(fd, name, done)
        except OSError as exc:
            if exc.errno in _NOT_A_FOLDER:
                return self._refuse_entry(fd, name, done, create, allow_follow)
            raise self._os_error(exc, shown) from exc
        self._vet_or_close(child, shown)
        return child

    def _create_child(self, fd: int, name: str, done: Parts) -> int:
        joined = "/".join(done)
        in_area = done[:1] == (YAKIIRE_DIR,) and (len(done) == 1 or done[:2] == STAGE_AREA)
        on_path = any(root == joined or root.startswith(joined + "/") for root in self._skills)
        if not (in_area or on_path):
            raise self._unsafe("not_allowed_dir", joined, "may not be created")
        mode = OWNER_DIR_MODE if done[0] == YAKIIRE_DIR else SHARED_DIR_MODE
        self._report(done)
        try:
            os.mkdir(name, mode, dir_fd=fd)
        except FileExistsError:
            pass
        except OSError as exc:
            raise self._os_error(exc, joined) from exc
        child = os.open(name, DIR_FLAGS, dir_fd=fd)
        os.fchmod(child, mode)
        return child

    def _refuse_entry(
        self, fd: int, name: str, done: Parts, create: bool, allow_follow: bool
    ) -> int:
        shown = "/".join(done)
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISLNK(info.st_mode):
            raise self._unsafe("not_a_directory", shown, "is not a folder")
        if allow_follow and shown in self._skills:
            target = self._link_target(done, os.readlink(name, dir_fd=fd))
            return self._walk(target, create=create, allow_follow=False)
        raise self._unsafe("symlink", shown, "is a symlink and is never followed here")

    def _link_target(self, done: Parts, text: str) -> Parts:
        """Where the skills root link `done` points: another skills root of this scope."""
        shown = "/".join(done)
        parent = self._root.joinpath(*done[:-1])
        target = Path(os.path.normpath(os.path.join(parent, text)))
        try:
            joined = target.relative_to(self._root).as_posix()
        except ValueError:
            raise self._unsafe(
                "skills_root_link", shown, f"is a symlink to {text}, which leaves the scope root"
            ) from None
        if joined == shown or joined not in self._skills:
            raise self._unsafe(
                "skills_root_link",
                shown,
                f"is a symlink to {text}, which is not another skills folder of this scope",
            )
        return tuple(joined.split("/"))

    def _vet_or_close(self, fd: int, shown: str) -> None:
        info = os.fstat(fd)
        reason = ""
        if info.st_uid != self._euid:
            reason = "not_owned"
        elif self._writable_by_others(info):
            reason = "writable_by_others"
        if reason:
            os.close(fd)
            raise self._unsafe(reason, shown, f"is a folder we do not trust ({reason})")

    def _writable_by_others(self, info: os.stat_result) -> bool:
        """World-writable, or group-writable for a group other than our private one (not sticky)."""
        mode = info.st_mode
        if mode & stat.S_ISVTX:
            return False
        if mode & stat.S_IWOTH:
            return True
        return bool(mode & stat.S_IWGRP) and not self._is_private_group(info.st_gid)

    def _is_private_group(self, gid: int) -> bool:
        """The user-private group of Linux: its id is our user id and it is our effective group."""
        return gid == os.getegid() == self._euid

    # --- errors and bookkeeping ------------------------------------------------------------

    @staticmethod
    def _parts(rel: str, *, allow_empty: bool = False) -> Parts:
        if not isinstance(rel, str) or "\0" in rel:
            raise _bad_path(str(rel))
        if rel == "" and allow_empty:
            return ()
        parts = tuple(rel.split("/"))
        if any(part in ("", ".", "..") for part in parts):
            raise _bad_path(rel)
        return parts

    def _report(self, parts: Parts) -> None:
        if self._audit is not None:
            self._audit.record(self._root.joinpath(*parts))

    def _leaf_error(self, exc: OSError, fd: int, parts: Parts) -> InstallError:
        shown = "/".join(parts)
        linked = exc.errno in _NOT_A_FOLDER
        if exc.errno == errno.EEXIST or linked:
            try:
                if stat.S_ISLNK(os.stat(parts[-1], dir_fd=fd, follow_symlinks=False).st_mode):
                    return self._unsafe("final_symlink", shown, "is a symlink and is not followed")
            except OSError:
                pass
        if exc.errno == errno.EEXIST:
            raise FileExistsError(exc.errno, "already exists", shown) from exc
        return self._os_error(exc, shown)

    @staticmethod
    def _unsafe(reason: str, shown: str, text: str) -> InstallError:
        return install_error("E_PATH_ESCAPE", f"{shown} {text}", {"reason": reason, "path": shown})

    @staticmethod
    def _os_error(exc: OSError, shown: str) -> InstallError:
        if exc.errno == errno.EXDEV:
            return install_error(
                "E_CROSS_DEVICE",
                f"{shown} is on another device than the stage area",
                {"path": shown},
            )
        reason = "not_writable" if exc.errno in _DENIED else "write_failed"
        return install_error(
            "E_PATH_ESCAPE",
            f"cannot write {shown}: {exc.strerror or exc}",
            {"reason": reason, "path": shown, "errno": exc.errno},
        )


def write_all(fd: int, data: bytes) -> None:
    """Write every byte of `data` to `fd`; `os.write` may take fewer bytes than it is given.

    A write that takes nothing would loop for ever, so it is an `OSError` (EIO) instead.
    """
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(errno.EIO, "a write took no bytes")
        view = view[written:]


def _bad_path(rel: str) -> InstallError:
    shown = rel.replace("\0", "?")
    return install_error(
        "E_PATH_ESCAPE", f"{shown!r} is not a path below the scope root", {"reason": "bad_path"}
    )
