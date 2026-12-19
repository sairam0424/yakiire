"""Spec 5.5 steps 1 to 2: validate a skill, copy it into a stage, check the copy, prune, overlay.

`copy_skill` is the copy engine. It walks the source on directory file descriptors and opens
every file with O_NOFOLLOW, then `fstat`s the descriptor, so a path that is swapped for a link
after it was listed is refused, never followed. Everything it writes is its own: modes are forced
to 0755 (any execute bit on the source) or 0644 for files and 0755 for folders with `fchmod`, so
the umask does not change the result; no owner, extended attribute, quarantine flag or timestamp
is copied (the bytes are written to a fresh file, never `copystat`ed). On any failure everything
it created is removed. The walk recurses two frames per folder level, so a folder
nested deeper than `MAX_FOLDER_DEPTH` is refused (E_SKILL_TOO_LARGE, reason `too_deep`) before it is
opened, instead of ending in a bare `RecursionError` on a hostile skill.

`stage_skill` is the whole step: validate (nothing is opened for a refusal), the `after_gate`
callback (the seam where a test, and in production nothing, changes the source between the gate
and the copy), copy, then the scan-to-copy guard. The guard hashes the WHOLE stage and compares it
to the hash the gate scanned BEFORE anything is pruned; `yakiire-evals/` is dropped and the
overlay written only after that equality holds, so the compared bytes are the scanned bytes.
The final layout is then verified (regular files and folders only, modes exactly 0755 or 0644).
"""

import errno
import os
import shutil
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.folderhash import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES
from yakiire.install.errors import InstallError, install_error
from yakiire.install.skillstore.hashroles import HashRoles, strict_folder_hash
from yakiire.install.skillstore.overlay import apply_overlay
from yakiire.install.skillstore.validate import SkillNote, validate_skill

EVALS_DIR: Final = "yakiire-evals"
MAX_FOLDER_DEPTH: Final = 64
DIR_MODE: Final = 0o755
EXEC_MODE: Final = 0o755
FILE_MODE: Final = 0o644
_OWNER_FOLDER_MODE: Final = 0o700
_CHUNK: Final = 1 << 20
_DIR_FLAGS: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS: Final = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_CREATE_FLAGS: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_SWAP_ERRNOS: Final = frozenset({errno.ELOOP, errno.ENOTDIR, errno.EMLINK})

BeforeOpen = Callable[[str], None]


@dataclass(frozen=True, slots=True)
class StagedSkill:
    """A skill copied into `stage_dir`, with the two hashes the install binds."""

    stage_dir: Path
    roots: HashRoles
    name: str
    notes: tuple[SkillNote, ...] = ()

    @property
    def source_sha256(self) -> str:
        return self.roots.source_sha256

    @property
    def installed_sha256(self) -> str:
        return self.roots.installed_sha256


@dataclass(frozen=True, slots=True)
class _Tally:
    files: int = 0
    total: int = 0

    def with_file(self, rel: str, size: int) -> "_Tally":
        if size > MAX_FILE_BYTES:
            raise install_error(
                "E_SKILL_TOO_LARGE",
                f"{rel} is {size} bytes; the limit is {MAX_FILE_BYTES}",
                {"reason": "file_too_large", "path": rel},
            )
        files = self.files + 1
        total = self.total + size
        if files > MAX_FILES:
            raise install_error(
                "E_SKILL_TOO_LARGE",
                f"more than {MAX_FILES} files",
                {"reason": "too_many_files"},
            )
        if total > MAX_TOTAL_BYTES:
            raise install_error(
                "E_SKILL_TOO_LARGE",
                f"more than {MAX_TOTAL_BYTES} bytes",
                {"reason": "tree_too_large"},
            )
        return _Tally(files, total)


def stage_skill(
    src: Path,
    stage_dir: Path,
    *,
    scanned_sha256: str | None = None,
    after_gate: Callable[[], None] | None = None,
    before_open: BeforeOpen | None = None,
    allow_hardlinks: bool = False,
) -> StagedSkill:
    """Validate `src`, copy it into the new folder `stage_dir`, and return the staged skill.

    `scanned_sha256` is the hash the security gate scanned; it defaults to the hash validation
    computed. A stage that does not hash to it raises E_SECURITY_GATE (details.reason
    `scan_to_copy_race`, with `scanned` and `observed`) and is deleted. Any other failure after
    the copy started also leaves no `stage_dir`.
    """
    validated = validate_skill(src, allow_hardlinks=allow_hardlinks)
    expected = scanned_sha256 if scanned_sha256 is not None else validated.source_sha256
    if validated.source_sha256 != expected:
        raise _gate_error("validate_to_scan_mismatch", expected, validated.source_sha256)
    if after_gate is not None:
        after_gate()
    copy_skill(src, stage_dir, before_open=before_open, allow_hardlinks=allow_hardlinks)
    try:
        observed = strict_folder_hash(stage_dir)
        if observed != expected:
            raise _gate_error("scan_to_copy_race", expected, observed)
        _drop_evals(stage_dir)
        apply_overlay(stage_dir, disable_model_invocation=validated.disable_model_invocation)
        verify_stage_layout(stage_dir)
        installed = strict_folder_hash(stage_dir)
    except BaseException:
        discard_stage(stage_dir)
        raise
    return StagedSkill(
        stage_dir=stage_dir,
        roots=HashRoles(source_sha256=validated.source_sha256, installed_sha256=installed),
        name=validated.name,
        notes=validated.notes,
    )


def _gate_error(reason: str, scanned: str, observed: str) -> InstallError:
    return install_error(
        "E_SECURITY_GATE",
        f"the skill changed between the scan and the copy ({reason})",
        {"reason": reason, "scanned": scanned, "observed": observed},
    )


def _drop_evals(stage_dir: Path) -> None:
    """Remove the top-level `yakiire-evals` entry (exact name) from the stage."""
    target = stage_dir / EVALS_DIR
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(info.st_mode):
        shutil.rmtree(target)
    else:
        os.unlink(target)


def discard_stage(stage_dir: Path) -> None:
    """Delete the stage folder if it exists; never follows a link.

    A folder that lost its search or read bit cannot be emptied, and a refusal because of such a
    folder must still leave no stage. So when the delete is refused by permission, every real
    folder of the stage is first made owner-accessible (top-down, links are never entered) and the
    delete is run once more. The caller owns `stage_dir` and passes a path inside a folder it owns.
    """
    try:
        info = os.lstat(stage_dir)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode):
        os.unlink(stage_dir)
        return
    try:
        shutil.rmtree(stage_dir)
    except PermissionError:
        _make_folders_removable(stage_dir)
        shutil.rmtree(stage_dir)


def _make_folders_removable(stage_dir: Path) -> None:
    """chmod every real folder under `stage_dir` (itself included) to 0700, parents first."""
    pending = [stage_dir]
    while pending:
        folder = pending.pop()
        if not stat.S_ISDIR(os.lstat(folder).st_mode):
            continue
        os.chmod(folder, _OWNER_FOLDER_MODE)
        with os.scandir(folder) as scanner:
            pending.extend(
                Path(entry.path) for entry in scanner if entry.is_dir(follow_symlinks=False)
            )


def verify_stage_layout(stage_dir: Path) -> None:
    """Require the stage to hold only regular files and folders, modes exactly 0755 or 0644."""
    _check_entry(stage_dir, "", directory=True)
    pending = [(stage_dir, "")]
    while pending:
        directory, prefix = pending.pop()
        with os.scandir(directory) as scanner:
            entries = sorted(scanner, key=lambda entry: os.fsencode(entry.name))
        for entry in entries:
            rel = f"{prefix}{entry.name}"
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                _check_entry(Path(entry.path), rel, directory=True)
                pending.append((Path(entry.path), f"{rel}/"))
            elif stat.S_ISREG(info.st_mode):
                _check_entry(Path(entry.path), rel, directory=False)
            else:
                raise _layout_error(rel, "not_regular_or_directory", info.st_mode)


def _check_entry(path: Path, rel: str, *, directory: bool) -> None:
    mode = os.lstat(path).st_mode
    allowed = (DIR_MODE,) if directory else (EXEC_MODE, FILE_MODE)
    kind_ok = stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)
    if not kind_ok:
        raise _layout_error(rel, "not_regular_or_directory", mode)
    if stat.S_IMODE(mode) not in allowed:
        raise _layout_error(rel, "bad_mode", mode)


def _layout_error(rel: str, reason: str, mode: int) -> InstallError:
    return install_error(
        "E_SKILL_INVALID",
        f"the stage entry {rel or '.'} is not a plain 0755/0644 file or folder",
        {"reason": reason, "path": rel, "mode": oct(mode)},
    )


def copy_skill(
    src: Path,
    dest: Path,
    *,
    before_open: BeforeOpen | None = None,
    allow_hardlinks: bool = False,
) -> None:
    """Copy the skill folder `src` into the NEW folder `dest`, or leave nothing behind.

    `before_open(rel)` is called with the relative path of each file just before it is opened;
    it is the seam where a test swaps the file for a link.
    """
    src_fd = _open_root(src)
    try:
        _make_dest(dest)
        try:
            dest_fd = os.open(dest, _DIR_FLAGS)
            try:
                os.fchmod(dest_fd, DIR_MODE)
                _copy_dir(src_fd, dest_fd, "", _Tally(), before_open, allow_hardlinks)
            finally:
                os.close(dest_fd)
        except BaseException:
            discard_stage(dest)
            raise
    finally:
        os.close(src_fd)


def _open_root(src: Path) -> int:
    try:
        return os.open(src, _DIR_FLAGS)
    except OSError as exc:
        if exc.errno in _SWAP_ERRNOS and os.path.islink(src):
            raise install_error(
                "E_SYMLINK_IN_SKILL", f"{src} is a symlink", {"reason": "root_is_symlink"}
            ) from exc
        raise install_error(
            "E_SKILL_INVALID",
            f"{src} cannot be opened as a folder: {exc.strerror or exc}",
            {"reason": "unreadable_root"},
        ) from exc


def _make_dest(dest: Path) -> None:
    try:
        os.mkdir(dest, DIR_MODE)
    except FileExistsError as exc:
        raise install_error(
            "E_SKILL_INVALID", f"{dest} already exists", {"reason": "stage_exists"}
        ) from exc
    except OSError as exc:
        raise install_error(
            "E_SKILL_INVALID",
            f"{dest} cannot be created: {exc.strerror or exc}",
            {"reason": "stage_unwritable"},
        ) from exc


def _copy_dir(
    src_fd: int,
    dst_fd: int,
    prefix: str,
    tally: _Tally,
    before_open: BeforeOpen | None,
    allow_hardlinks: bool,
) -> _Tally:
    with os.scandir(src_fd) as scanner:
        names = sorted((entry.name for entry in scanner), key=os.fsencode)
    for name in names:
        rel = f"{prefix}{name}"
        try:
            info = os.stat(name, dir_fd=src_fd, follow_symlinks=False)
        except OSError as exc:
            raise _unreadable(rel, exc) from exc
        if stat.S_ISLNK(info.st_mode):
            raise _link_error(rel, "link_in_tree")
        if stat.S_ISDIR(info.st_mode):
            tally = _copy_child_dir(src_fd, dst_fd, name, rel, tally, before_open, allow_hardlinks)
        elif stat.S_ISREG(info.st_mode):
            tally = _copy_file(src_fd, dst_fd, name, rel, tally, before_open, allow_hardlinks)
        else:
            raise _special_error(rel)
    return tally


def _copy_child_dir(
    src_fd: int,
    dst_fd: int,
    name: str,
    rel: str,
    tally: _Tally,
    before_open: BeforeOpen | None,
    allow_hardlinks: bool,
) -> _Tally:
    depth = rel.count("/") + 1
    if depth > MAX_FOLDER_DEPTH:
        raise install_error(
            "E_SKILL_TOO_LARGE",
            f"{rel} is nested {depth} folders deep; the limit is {MAX_FOLDER_DEPTH}",
            {"reason": "too_deep", "path": rel, "limit": MAX_FOLDER_DEPTH},
        )
    child_src = _open_member(name, _DIR_FLAGS, src_fd, rel)
    try:
        os.mkdir(name, DIR_MODE, dir_fd=dst_fd)
        child_dst = os.open(name, _DIR_FLAGS, dir_fd=dst_fd)
        try:
            os.fchmod(child_dst, DIR_MODE)
            return _copy_dir(child_src, child_dst, f"{rel}/", tally, before_open, allow_hardlinks)
        finally:
            os.close(child_dst)
    finally:
        os.close(child_src)


def _copy_file(
    src_fd: int,
    dst_fd: int,
    name: str,
    rel: str,
    tally: _Tally,
    before_open: BeforeOpen | None,
    allow_hardlinks: bool,
) -> _Tally:
    if before_open is not None:
        before_open(rel)
    fd = _open_member(name, _READ_FLAGS, src_fd, rel)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _special_error(rel)
        if info.st_nlink > 1 and not allow_hardlinks:
            raise install_error(
                "E_SKILL_INVALID",
                f"{rel} has more than one hard link",
                {"reason": "hardlink", "paths": [rel]},
            )
        next_tally = tally.with_file(rel, info.st_size)
        _write_copy(dst_fd, name, fd, info, rel)
        return next_tally
    finally:
        os.close(fd)


def _write_copy(dst_fd: int, name: str, fd: int, info: os.stat_result, rel: str) -> None:
    out = os.open(name, _CREATE_FLAGS, 0o600, dir_fd=dst_fd)
    try:
        copied = 0
        while chunk := os.read(fd, _CHUNK):
            copied += len(chunk)
            if copied > info.st_size:
                raise _changed_error(rel)
            view = memoryview(chunk)
            while view:
                view = view[os.write(out, view) :]
        if copied != info.st_size:
            raise _changed_error(rel)
        os.fchmod(out, EXEC_MODE if info.st_mode & 0o111 else FILE_MODE)
    finally:
        os.close(out)


def _open_member(name: str, flags: int, dir_fd: int, rel: str) -> int:
    try:
        return os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in _SWAP_ERRNOS:
            try:
                swapped = stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
            except OSError:
                swapped = False
            if swapped:
                raise _link_error(rel, "swapped_for_link") from exc
            raise _changed_error(rel) from exc
        raise _unreadable(rel, exc) from exc


def _link_error(rel: str, reason: str) -> InstallError:
    return install_error(
        "E_SYMLINK_IN_SKILL",
        f"{rel} is a symlink; a skill may not contain links",
        {"reason": reason, "paths": [rel]},
    )


def _special_error(rel: str) -> InstallError:
    return install_error(
        "E_SKILL_INVALID",
        f"{rel} is not a regular file or folder",
        {"reason": "special_file", "paths": [rel]},
    )


def _changed_error(rel: str) -> InstallError:
    return install_error(
        "E_SKILL_INVALID",
        f"{rel} changed while it was being copied",
        {"reason": "changed_during_copy", "paths": [rel]},
    )


def _unreadable(rel: str, exc: OSError) -> InstallError:
    return install_error(
        "E_SKILL_INVALID",
        f"{rel} cannot be read: {exc.strerror or exc}",
        {"reason": "unreadable_member", "paths": [rel]},
    )
