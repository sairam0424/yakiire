"""`skills.lock`: the model, the canonical dump, the strict parse and the locked atomic write.

The lock records what a person approved: the entry of a key `<kind>:<name>@<origin>` exists means
"approved at `approved_at_tier` for exactly `folder_hash`" (S12 4.2); who and when live in the
ledger. The dump is `json.dumps(sort_keys=True, indent=2, ensure_ascii=False) + "\\n"`, so the
same lock always has the same bytes and a diff shows only what changed. The parse is strict: an
unknown key, a duplicate key, a key that does not match the grammar, an entry that disagrees with
its key, a hash that is not `sha256:` and 64 lowercase hex characters, a `..` or a NUL in a path,
and a file over `MAX_LOCK_BYTES` are refused with `LockCorrupt`; another `lockVersion` is
`LockVersionUnsupported`. No error echoes the text that caused it: a lock is a file in a
repository, so every byte is untrusted. In memory every hash is bare hex (as the ledger and the
resolver hold them); the `sha256:` prefix exists in the file only.

The write is `flock` on `skills.lock.lck` (waiting `LOCK_WAIT_SECONDS`, then `LockBusy`; flock has
no staleness, so the spec's "stale after 5 s" is the wait limit, defect S-16), then the atomic
writer of `atomicfile`. `update_lock` holds the flock across the read, the change and the write, so
two processes that each add an entry both land. The text is parsed again before it is written, so
a lock this module cannot read back is never put on disk. Standard library only.
"""

import contextlib
import errno
import fcntl
import json
import os
import re
import time
import unicodedata
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, ClassVar, Final, Literal

from yakiire.core.folderhash import HASH_ALGORITHM_ID
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.supplychain.atomicfile import write_shared_file
from yakiire.supplychain.errors import (
    LockCorrupt,
    LockVersionUnsupported,
    SupplychainError,
)
from yakiire.supplychain.policy import TIERS, Tier

__all__ = [
    "HASH_ALGORITHM",
    "LOCK_VERSION",
    "LOCK_WAIT_SECONDS",
    "MAX_LOCK_BYTES",
    "LockBusy",
    "LockEntry",
    "LockProvenance",
    "LockScan",
    "LockSource",
    "Lockfile",
    "dump_lock",
    "load_lock",
    "load_lock_or_empty",
    "lock_key",
    "parse_lock",
    "update_lock",
    "with_entry",
    "without_entry",
    "write_lock",
]

HASH_ALGORITHM: Final = HASH_ALGORITHM_ID
LOCK_VERSION: Final = 1
MAX_LOCK_BYTES: Final = 4 * 1024 * 1024  # a proposal: the spec names no cap (S12 5.7)
LOCK_WAIT_SECONDS: Final = 5.0
_POLL_SECONDS: Final = 0.01
_LOCK_SUFFIX: Final = ".lck"
_PREFIX: Final = "sha256:"
_TEXT_LIMIT: Final = 1_024
_MAX_COUNT: Final = 1 << 53
_MAX_URLS: Final = 1_000
_UNSAFE: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_RISK_CLASSES: Final = ("R0", "R1", "R2", "R3")
_NAME: Final = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
_GIT_ORIGIN: Final = (
    r"git:[A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._-]{1,100}){1,8}"
)
_KEY: Final = re.compile(rf"(plugin|skill):({_NAME})@({_NAME}|{_GIT_ORIGIN})", re.ASCII)
_HASH: Final = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_COMMIT: Final = re.compile(r"[0-9a-f]{40}", re.ASCII)

type Kind = Literal["plugin", "skill"]
type Recommendation = Literal["SAFE", "CAUTION", "DO_NOT_INSTALL"]
type Backend = Literal["cosign", "gh"]

_KINDS: Final[tuple[Kind, ...]] = ("plugin", "skill")
_RECOMMENDATIONS: Final[tuple[Recommendation, ...]] = ("SAFE", "CAUTION", "DO_NOT_INSTALL")
_BACKENDS: Final[tuple[Backend, ...]] = ("cosign", "gh")


class LockBusy(SupplychainError):
    """Another process held the lock-file of `skills.lock` for the whole wait (S12 5.7)."""

    reason: ClassVar[str] = "lock_busy"
    summary: ClassVar[str] = "another process is writing skills.lock"


def lock_key(kind: str, name: str, origin: str) -> str:
    """The key of an entry: `<kind>:<name>@<origin>`."""
    return f"{kind}:{name}@{origin}"


@dataclass(frozen=True, slots=True)
class LockSource:
    """Where the tree came from. Only `type` is always known (S12 4.2)."""

    type: str
    path: str | None = None
    url: str | None = None
    ref: str | None = None
    commit: str | None = None


@dataclass(frozen=True, slots=True)
class LockScan:
    """The scan the approval rested on. `report_sha256` is bare hex."""

    tool: str
    version: str
    ruleset_version: str
    mode: str
    recommendation: Recommendation
    complete: bool
    report_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class LockProvenance:
    """The evidence level 0 to 3 recorded at approval. A third-party entry without attestation
    has `basis="tofu"` and level 0; a signed one names the backend, signer and subject. Hashes
    are bare hex."""

    level: int
    basis: str | None = None
    backend: Backend | None = None
    bundle_sha256: str | None = None
    identity: str | None = None
    issuer: str | None = None
    subject: str | None = None
    subject_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class LockEntry:
    """One approval. `folder_hash` and every value of `skills` are `source_sha256` values, the
    tree as published; the hash of an installed copy is never written here (S03 5.5)."""

    kind: Kind
    name: str
    origin: str
    tier: Tier
    approved_at_tier: Tier
    folder_hash: str
    file_count: int
    total_bytes: int
    has_scripts: bool
    external_urls: tuple[str, ...]
    risk_class: str
    scan: LockScan
    provenance: LockProvenance
    source: LockSource
    version: str | None = None
    skills: Mapping[str, str] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "external_urls", tuple(self.external_urls))
        skills = None if not self.skills else MappingProxyType(dict(sorted(self.skills.items())))
        object.__setattr__(self, "skills", skills)

    @property
    def key(self) -> str:
        return lock_key(self.kind, self.name, self.origin)


@dataclass(frozen=True, slots=True)
class Lockfile:
    """The whole lock. `entries` is read-only and ordered by key."""

    entries: Mapping[str, LockEntry] = field(default_factory=dict)
    lock_version: int = LOCK_VERSION
    hash_algorithm: str = HASH_ALGORITHM

    def __post_init__(self) -> None:
        ordered = sorted(self.entries.items(), key=lambda item: item[0])
        object.__setattr__(self, "entries", MappingProxyType(dict(ordered)))


def with_entry(lock: Lockfile, key: str, entry: LockEntry) -> Lockfile:
    """A new lock with `entry` added or replaced. `key` must be the key of the entry."""
    if key != entry.key:
        raise ValueError("the key is not the key of the entry (kind:name@origin)")
    return Lockfile({**lock.entries, key: entry}, lock.lock_version, lock.hash_algorithm)


def without_entry(lock: Lockfile, key: str) -> Lockfile:
    """A new lock without `key`; a key that is not there leaves the lock as it was."""
    kept = {k: v for k, v in lock.entries.items() if k != key}
    return Lockfile(kept, lock.lock_version, lock.hash_algorithm)


# --- dump ---------------------------------------------------------------------------------------


def _prefixed(digest: str) -> str:
    return f"{_PREFIX}{digest}"


def _clean[V](pairs: Mapping[str, V | None]) -> dict[str, V]:
    return {k: v for k, v in pairs.items() if v is not None}


def _entry_object(entry: LockEntry) -> dict[str, Any]:
    scan, provenance, source = entry.scan, entry.provenance, entry.source
    body: dict[str, Any] = {
        "kind": entry.kind,
        "name": entry.name,
        "origin": entry.origin,
        "tier": entry.tier,
        "approved_at_tier": entry.approved_at_tier,
        "folder_hash": _prefixed(entry.folder_hash),
        "file_count": entry.file_count,
        "total_bytes": entry.total_bytes,
        "has_scripts": entry.has_scripts,
        "external_urls": list(entry.external_urls),
        "risk_class": entry.risk_class,
        "scan": _clean(
            {
                "tool": scan.tool,
                "version": scan.version,
                "ruleset_version": scan.ruleset_version,
                "mode": scan.mode,
                "recommendation": scan.recommendation,
                "complete": scan.complete,
                "report_sha256": None
                if scan.report_sha256 is None
                else _prefixed(scan.report_sha256),
            }
        ),
        "provenance": _clean(
            {
                "level": provenance.level,
                "basis": provenance.basis,
                "backend": provenance.backend,
                "bundle_sha256": None
                if provenance.bundle_sha256 is None
                else _prefixed(provenance.bundle_sha256),
                "identity": provenance.identity,
                "issuer": provenance.issuer,
                "subject": provenance.subject,
                "subject_sha256": None
                if provenance.subject_sha256 is None
                else _prefixed(provenance.subject_sha256),
            }
        ),
        "source": _clean(
            {
                "type": source.type,
                "path": source.path,
                "url": source.url,
                "ref": source.ref,
                "commit": source.commit,
            }
        ),
    }
    if entry.version is not None:
        body["version"] = entry.version
    if entry.skills:
        body["skills"] = {name: _prefixed(digest) for name, digest in entry.skills.items()}
    return body


def dump_lock(lock: Lockfile) -> str:
    """The canonical text of `lock`: sorted keys, two-space indent, UTF-8, one final LF."""
    document = {
        "lockVersion": lock.lock_version,
        "hashAlgorithm": lock.hash_algorithm,
        "entries": {key: _entry_object(entry) for key, entry in lock.entries.items()},
    }
    return json.dumps(document, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


# --- parse --------------------------------------------------------------------------------------


class _Reader:
    """Reads one lock text. Every refusal names the place by field path and entry position (never
    by the text of a key) and the kind of problem, and keeps only the length of a bad value."""

    def __init__(self, source: str) -> None:
        self.source = source

    def fail(self, path: str, problem: str, offending: str | None = None) -> LockCorrupt:
        where = f"{self.source} {path}" if path else self.source
        return LockCorrupt(where, problem, offending=offending)

    def fields(
        self, value: object, path: str, required: tuple[str, ...], optional: tuple[str, ...] = ()
    ) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise self.fail(path, "is not a JSON object")
        for key in value:
            if key not in required and key not in optional:
                raise self.fail(path, "has a key that is not part of the lock format", key)
        for key in required:
            if key not in value:
                raise self.fail(path, f"is missing the key {key!r}")
        return dict(value)

    def text(self, value: object, path: str, limit: int = _TEXT_LIMIT) -> str:
        if not isinstance(value, str) or not value:
            raise self.fail(path, "is not a non-empty text")
        if len(value) > limit:
            raise self.fail(path, "is longer than the limit", value)
        if any(unicodedata.category(ch) in _UNSAFE for ch in value):
            raise self.fail(path, "holds a control or formatting character", value)
        return value

    def optional_text(self, fields: dict[str, Any], name: str, path: str) -> str | None:
        if name not in fields:
            return None
        return self.text(fields[name], f"{path}.{name}")

    def digest(self, value: object, path: str) -> str:
        if not isinstance(value, str) or _HASH.fullmatch(value) is None:
            raise self.fail(path, "is not sha256: and 64 lowercase hex characters")
        return value[len(_PREFIX) :]

    def optional_digest(self, fields: dict[str, Any], name: str, path: str) -> str | None:
        return self.digest(fields[name], f"{path}.{name}") if name in fields else None

    def count(self, value: object, path: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_COUNT:
            raise self.fail(path, "is not a whole number in range")
        return value

    def flag(self, value: object, path: str) -> bool:
        if not isinstance(value, bool):
            raise self.fail(path, "is not true or false")
        return value

    def choice[T: str](self, value: object, path: str, allowed: tuple[T, ...]) -> T:
        for item in allowed:
            if isinstance(value, str) and value == item:
                return item
        raise self.fail(path, "is not one of the allowed values")

    def relative_path(self, value: object, path: str) -> str:
        text = self.text(value, path)
        parts = PurePosixPath(text).parts
        if text.startswith("/") or text.endswith("/") or "//" in text:
            raise self.fail(path, "is not a clean relative path", text)
        if ".." in parts or "." in parts:
            raise self.fail(path, "has a . or .. segment", text)
        return text

    def source_of(self, value: object, path: str) -> LockSource:
        fields = self.fields(value, path, ("type",), ("path", "url", "ref", "commit"))
        commit = fields.get("commit")
        if commit is not None and (
            not isinstance(commit, str) or _COMMIT.fullmatch(commit) is None
        ):
            raise self.fail(f"{path}.commit", "is not 40 lowercase hex characters")
        return LockSource(
            type=self.text(fields["type"], f"{path}.type"),
            path=self.relative_path(fields["path"], f"{path}.path") if "path" in fields else None,
            url=self.optional_text(fields, "url", path),
            ref=self.optional_text(fields, "ref", path),
            commit=commit,
        )

    def scan_of(self, value: object, path: str) -> LockScan:
        required = ("tool", "version", "ruleset_version", "mode", "recommendation", "complete")
        fields = self.fields(value, path, required, ("report_sha256",))
        return LockScan(
            tool=self.text(fields["tool"], f"{path}.tool"),
            version=self.text(fields["version"], f"{path}.version"),
            ruleset_version=self.text(fields["ruleset_version"], f"{path}.ruleset_version"),
            mode=self.text(fields["mode"], f"{path}.mode"),
            recommendation=self.choice(
                fields["recommendation"], f"{path}.recommendation", _RECOMMENDATIONS
            ),
            complete=self.flag(fields["complete"], f"{path}.complete"),
            report_sha256=self.optional_digest(fields, "report_sha256", path),
        )

    def provenance_of(self, value: object, path: str) -> LockProvenance:
        optional = (
            "basis", "backend", "bundle_sha256", "identity", "issuer", "subject", "subject_sha256",
        )  # fmt: skip
        fields = self.fields(value, path, ("level",), optional)
        level = self.count(fields["level"], f"{path}.level")
        if level > 3:
            raise self.fail(f"{path}.level", "is above 3")
        backend = (
            self.choice(fields["backend"], f"{path}.backend", _BACKENDS)
            if ("backend" in fields)
            else None
        )
        return LockProvenance(
            level=level,
            basis=self.optional_text(fields, "basis", path),
            backend=backend,
            bundle_sha256=self.optional_digest(fields, "bundle_sha256", path),
            identity=self.optional_text(fields, "identity", path),
            issuer=self.optional_text(fields, "issuer", path),
            subject=self.optional_text(fields, "subject", path),
            subject_sha256=self.optional_digest(fields, "subject_sha256", path),
        )

    def skills_of(self, fields: dict[str, Any], path: str) -> dict[str, str] | None:
        if "skills" not in fields:
            return None
        raw = fields["skills"]
        if not isinstance(raw, dict):
            raise self.fail(f"{path}.skills", "is not a JSON object")
        skills: dict[str, str] = {}
        for index, (name, digest) in enumerate(raw.items()):
            if re.fullmatch(_NAME, name, re.ASCII) is None or ".." in name:
                raise self.fail(f"{path}.skills[{index}]", "is not a skill name", name)
            skills[name] = self.digest(digest, f"{path}.skills[{index}]")
        return skills

    def urls_of(self, value: object, path: str) -> tuple[str, ...]:
        if not isinstance(value, list) or len(value) > _MAX_URLS:
            raise self.fail(path, "is not a list of reasonable length")
        return tuple(self.text(item, f"{path}[{n}]", limit=253) for n, item in enumerate(value))

    def entry_of(self, key: str, value: object, path: str) -> LockEntry:
        match = _KEY.fullmatch(key) if ".." not in key else None
        if match is None:
            raise self.fail(path, "has a key that is not <kind>:<name>@<origin>", key)
        required = (
            "kind", "name", "origin", "tier", "approved_at_tier", "folder_hash", "file_count",
            "total_bytes", "has_scripts", "external_urls", "risk_class", "scan", "provenance",
            "source",
        )  # fmt: skip
        fields = self.fields(value, path, required, ("version", "skills"))
        kind = self.choice(fields["kind"], f"{path}.kind", _KINDS)
        name = self.text(fields["name"], f"{path}.name")
        origin = self.text(fields["origin"], f"{path}.origin")
        if (kind, name, origin) != match.groups():
            raise self.fail(path, "has a kind, name or origin that disagrees with its key")
        return LockEntry(
            kind=kind,
            name=name,
            origin=origin,
            tier=self.choice(fields["tier"], f"{path}.tier", TIERS),
            approved_at_tier=self.choice(
                fields["approved_at_tier"], f"{path}.approved_at_tier", TIERS
            ),
            folder_hash=self.digest(fields["folder_hash"], f"{path}.folder_hash"),
            file_count=self.count(fields["file_count"], f"{path}.file_count"),
            total_bytes=self.count(fields["total_bytes"], f"{path}.total_bytes"),
            has_scripts=self.flag(fields["has_scripts"], f"{path}.has_scripts"),
            external_urls=self.urls_of(fields["external_urls"], f"{path}.external_urls"),
            risk_class=self.choice(fields["risk_class"], f"{path}.risk_class", _RISK_CLASSES),
            scan=self.scan_of(fields["scan"], f"{path}.scan"),
            provenance=self.provenance_of(fields["provenance"], f"{path}.provenance"),
            source=self.source_of(fields["source"], f"{path}.source"),
            version=self.optional_text(fields, "version", path),
            skills=self.skills_of(fields, path),
        )

    def decode(self, text: str) -> object:
        def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
            result: dict[str, object] = {}
            for key, value in items:
                if key in result:
                    raise self.fail("", "has a key that appears twice", key)
                result[key] = value
            return result

        def constant(_name: str) -> object:
            raise self.fail("", "has a number that JSON does not allow")

        decoder = json.JSONDecoder(object_pairs_hook=pairs, parse_constant=constant)
        try:
            return decoder.decode(text)
        except SupplychainError:
            raise
        except (ValueError, RecursionError):
            raise self.fail("", "is not valid JSON") from None


def parse_lock(text: str, *, source: str) -> Lockfile:
    """The lock in `text`. `source` is the label the errors carry (the file name).

    Raises `LockVersionUnsupported` for another `lockVersion` and `LockCorrupt` for anything else
    that is not exactly the format of S12 4.2."""
    reader = _Reader(source)
    if len(text.encode("utf-8", errors="surrogatepass")) > MAX_LOCK_BYTES:
        raise reader.fail("", "is larger than the size limit")
    top = reader.fields(reader.decode(text), "", ("entries", "hashAlgorithm", "lockVersion"), ())
    version = top["lockVersion"]
    if isinstance(version, bool) or not isinstance(version, int):
        raise reader.fail("lockVersion", "is not a whole number")
    if version != LOCK_VERSION:
        raise LockVersionUnsupported(
            source, f"is lock version {version}, this reads {LOCK_VERSION}"
        )
    if top["hashAlgorithm"] != HASH_ALGORITHM:
        raise reader.fail("hashAlgorithm", "is not the algorithm this yakiire hashes with")
    raw = top["entries"]
    if not isinstance(raw, dict):
        raise reader.fail("entries", "is not a JSON object")
    entries = {
        key: reader.entry_of(key, value, f"entries[{index}]")
        for index, (key, value) in enumerate(raw.items())
    }
    return Lockfile(entries, version, HASH_ALGORITHM)


def load_lock(path: Path | str) -> Lockfile:
    """Read and parse the lock at `path`. A file that does not exist is `FileNotFoundError`; one
    that is a symlink, not a regular file, too large, not UTF-8 or not a lock is `LockCorrupt`."""
    name = os.fspath(path)
    if not os.path.lexists(name):
        raise FileNotFoundError(errno.ENOENT, "skills.lock does not exist", name)
    try:
        data = read_untrusted_bytes(name, max_bytes=MAX_LOCK_BYTES)
    except UnsafeFile as exc:
        raise LockCorrupt(name, f"cannot be read ({exc.reason})") from exc
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise LockCorrupt(name, "is not valid UTF-8") from None
    return parse_lock(text, source=name)


def load_lock_or_empty(path: Path | str) -> Lockfile:
    """`load_lock`, or an empty lock when the file does not exist yet."""
    if not os.path.lexists(os.fspath(path)):
        return Lockfile()
    return load_lock(path)


# --- write --------------------------------------------------------------------------------------


@contextlib.contextmanager
def _exclusive(path: Path, wait_seconds: float) -> Iterator[None]:
    """Hold `flock` on `<name>.lck` beside the lock, waiting up to `wait_seconds` for it."""
    lock_path = path.with_name(path.name + _LOCK_SUFFIX)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(lock_path, flags, 0o666)
    try:
        deadline = time.monotonic() + wait_seconds
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise LockBusy(
                        lock_path.name, f"still held after {wait_seconds:g} seconds"
                    ) from None
                time.sleep(_POLL_SECONDS)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _write_unlocked(path: Path, lock: Lockfile) -> None:
    text = dump_lock(lock)
    parse_lock(text, source=path.name)  # never put on disk what this module cannot read back
    write_shared_file(path, text.encode("utf-8"))


def write_lock(
    path: Path | str, lock: Lockfile, *, wait_seconds: float = LOCK_WAIT_SECONDS
) -> None:
    """Write `lock` to `path` under the flock, atomically, with mode 0666 minus the umask."""
    target = Path(path)
    with _exclusive(target, wait_seconds):
        _write_unlocked(target, lock)


def update_lock(
    path: Path | str,
    change: Callable[[Lockfile], Lockfile],
    *,
    wait_seconds: float = LOCK_WAIT_SECONDS,
) -> None:
    """Read the lock (empty when absent), apply `change` and write the result, all under the one
    flock, so that concurrent updates do not lose each other's entries. When `change` raises, the
    file is left as it was."""
    target = Path(path)
    with _exclusive(target, wait_seconds):
        _write_unlocked(target, change(load_lock_or_empty(target)))
