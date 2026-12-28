"""HMAC pseudonyms for raw user ids and the 0600 key file behind them (S05 pipeline M1).

A raw user id exists only in memory. The store keeps `pseudonymize(raw, key)`: `u_` plus the first
24 hex digits of HMAC-SHA256(key, raw). The key is 32 random bytes in `pseudonym.key` directly
under the telemetry directory. It is created on first use (the shipped `telemetry init` is not
touched), is readable by its owner only, and is never rewritten, logged, printed or put into an
error message: every message of this module names the file and nothing else.

Standard library and `yakiire.core.errors` only. No network, no process start.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import os
import secrets
import stat
import time
from pathlib import Path
from typing import Final

from yakiire.core.errors import ConfigError

KEY_FILE_NAME: Final[str] = "pseudonym.key"
KEY_BYTES: Final[int] = 32

_MIN_KEY_BYTES: Final[int] = 16
_PREFIX: Final[str] = "u_"
_HEX_DIGITS: Final[int] = 24
_FILE_MODE: Final[int] = 0o600
_DIR_MODE: Final[int] = 0o700
_FORBIDDEN_MODE_BITS: Final[int] = 0o077
#: A process that lost the create race may see the winner's file before its 32 bytes are in.
_RACE_RETRIES: Final[int] = 30
_RACE_PAUSE_SECONDS: Final[float] = 0.01

_CREATE_FLAGS: Final[int] = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
# O_NONBLOCK so that a named pipe in place of the key cannot stall the open; it is refused after.
_READ_FLAGS: Final[int] = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


class _KeyNotWrittenYet(ConfigError):
    """The key file exists but holds no bytes: another process may still be writing it."""


def pseudonymize(raw: str, key: bytes) -> str:
    """`u_` + the first 24 hex digits of HMAC-SHA256(key, raw), the stored form of a user id.

    An empty `raw` or a key under 16 bytes is a programmer error and raises ValueError; the
    message never holds either value.
    """
    if not raw:
        raise ValueError("the raw id must not be empty")
    if len(key) < _MIN_KEY_BYTES:
        raise ValueError(f"the key must hold at least {_MIN_KEY_BYTES} bytes")
    message = raw.encode("utf-8", "surrogatepass")
    return _PREFIX + hmac.new(key, message, hashlib.sha256).hexdigest()[:_HEX_DIGITS]


def key_path(telemetry_dir: Path) -> Path:
    """Where the key lives: `pseudonym.key` directly under the telemetry directory."""
    return telemetry_dir / KEY_FILE_NAME


def load_or_create_key(telemetry_dir: Path) -> bytes:
    """The key, created on first use.

    A missing directory is made with mode 0700 (an existing one keeps its mode). The file is
    created exclusively, so an existing key is never overwritten, and set to 0600 whatever the
    umask. A lost create race falls through to reading the winner's key. An existing file must be
    a regular file (not a link) of exactly 32 bytes with no group or other permission bit, or
    ConfigError is raised.
    """
    _ensure_directory(telemetry_dir)
    path = key_path(telemetry_dir)
    try:
        fd = os.open(path, _CREATE_FLAGS, _FILE_MODE)
    except FileExistsError:
        return _read_key_waiting_for_writer(path)
    except OSError:
        raise ConfigError(f"{KEY_FILE_NAME}: cannot be created") from None
    return _write_new_key(fd, path)


def load_key(telemetry_dir: Path) -> bytes:
    """The existing key, read-only: nothing is created, and a missing file is a ConfigError."""
    return _read_key(key_path(telemetry_dir))


def _ensure_directory(telemetry_dir: Path) -> None:
    try:
        os.makedirs(telemetry_dir.parent, mode=_DIR_MODE, exist_ok=True)
        os.mkdir(telemetry_dir, _DIR_MODE)
    except FileExistsError:
        return
    except OSError:
        raise ConfigError(f"{KEY_FILE_NAME}: the telemetry directory cannot be created") from None
    try:
        os.chmod(telemetry_dir, _DIR_MODE)  # the umask may have taken bits away
    except OSError:
        raise ConfigError(f"{KEY_FILE_NAME}: the telemetry directory cannot be secured") from None


def _write_new_key(fd: int, path: Path) -> bytes:
    key = secrets.token_bytes(KEY_BYTES)
    try:
        try:
            os.fchmod(fd, _FILE_MODE)  # exactly 0600 even under umask 000
            view = memoryview(key)
            while view:
                view = view[os.write(fd, view) :]
        finally:
            os.close(fd)
    except OSError:
        _discard_half_written(path)
        raise ConfigError(f"{KEY_FILE_NAME}: cannot be written") from None
    return key


def _discard_half_written(path: Path) -> None:
    """Remove the file this call created so that the next call can start clean."""
    try:
        os.unlink(path)
    except OSError:
        return  # the error being raised to the caller is the one that matters


def _read_key_waiting_for_writer(path: Path) -> bytes:
    for _ in range(_RACE_RETRIES):
        try:
            return _read_key(path)
        except _KeyNotWrittenYet:
            time.sleep(_RACE_PAUSE_SECONDS)
    return _read_key(path)


def _read_key(path: Path) -> bytes:
    try:
        fd = os.open(path, _READ_FLAGS)
    except FileNotFoundError:
        raise ConfigError(f"{KEY_FILE_NAME}: is missing") from None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ConfigError(f"{KEY_FILE_NAME}: must be a regular file, not a link") from None
        raise ConfigError(f"{KEY_FILE_NAME}: cannot be read") from None
    try:
        return _read_checked(fd)
    finally:
        os.close(fd)


def _read_checked(fd: int) -> bytes:
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ConfigError(f"{KEY_FILE_NAME}: must be a regular file")
        if info.st_mode & _FORBIDDEN_MODE_BITS:
            raise ConfigError(f"{KEY_FILE_NAME}: must not give any access to group or others")
        if info.st_size == 0:
            raise _KeyNotWrittenYet(f"{KEY_FILE_NAME}: must hold exactly {KEY_BYTES} bytes")
        if info.st_size != KEY_BYTES:
            raise ConfigError(f"{KEY_FILE_NAME}: must hold exactly {KEY_BYTES} bytes")
        data = os.read(fd, KEY_BYTES + 1)
    except OSError:
        raise ConfigError(f"{KEY_FILE_NAME}: cannot be read") from None
    if len(data) != KEY_BYTES:
        raise ConfigError(f"{KEY_FILE_NAME}: must hold exactly {KEY_BYTES} bytes")
    return data
