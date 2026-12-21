"""Read `index.json` back from a release commit, and the release commit message (S02 4.2, D11).

`parse_index` is the strict inverse of `index.index_to_bytes`. The bytes go through
`safe_io.load_strict_object` (a duplicate key, `NaN`, bytes that are not UTF-8 and a top level that
is not an object are refused). The shape must then be exactly the one of S02 4.2 at every level:
schema `yakiire.market.index/1`, no key missing and no unknown key, a 40 hex `source_commit`, a
`generated_at` written `YYYY-MM-DDTHH:MM:SSZ`, every hash written `sha256:` plus 64 lowercase hex as
it stands IN THE FILE (a bare hash is refused), the tiers `always-on`, `core`, `domain` in that
order, integers that are not booleans, lists of strings. The last check is the strongest one:
writing the parsed index again with `index_to_bytes` must give the input byte for byte, so key
order, spacing and the final newline have one owner (the writer) and the reader cannot drift
from it.

`IndexPlugin.owners` is not part of `index.json`: a parsed plugin has `owners == ()`. Marketplace
bytes are therefore always rendered from the index `build_index` made at release time, never from a
parsed one.

Hash forms (contract C4): files hold `sha256:<64 hex>`, the database holds 64 bare hex, and
`bare_hash` is the one helper every later unit uses to store a hash bare. `release_message` and
`parse_release_message` are the two halves of the release commit message
`release <source_commit 40hex> index <index_sha256 64hex>`; the release step and the sync both
import them, so the format has one owner.

Every refusal is an `IndexReadError` (a `MarketError`, exit code 2). Its text names the part of the
document and the field, never a value, a key or a byte of the file.

PROPOSALS where the spec is silent: an integer must also be non-negative, and the `tier` of a
plugin must be one of the three tier names.

The module is pure: standard library and `yakiire.market` only; git is reached through the port.
"""

import re
from collections.abc import Mapping
from datetime import datetime
from typing import Final

from yakiire.market.errors import MarketError
from yakiire.market.git_port import GitRunner
from yakiire.market.index import (
    HASH_PREFIX,
    INDEX_SCHEMA,
    TIER_NAMES,
    TIMESTAMP_FORMAT,
    EvidenceRef,
    IndexPlugin,
    IndexSkill,
    MarketIndex,
    TierStats,
    index_to_bytes,
)
from yakiire.market.safe_io import UnsafeFile, load_strict_object

__all__ = [
    "INDEX_PATH",
    "MARKETPLACE_PATH",
    "MAX_INDEX_BYTES",
    "IndexReadError",
    "bare_hash",
    "parse_index",
    "parse_release_message",
    "read_release_index",
    "release_message",
]

INDEX_PATH: Final = ".yakiire/index.json"
MARKETPLACE_PATH: Final = ".claude-plugin/marketplace.json"
MAX_INDEX_BYTES: Final = 4_194_304

_WHAT: Final = "index.json"
_TOP_KEYS: Final = (
    "schema",
    "marketplace",
    "generated_at",
    "source_commit",
    "tiers",
    "plugins",
    "evidence",
)
_STATS_KEYS: Final = ("plugins", "skills", "listing_chars")
_PLUGIN_KEYS: Final = (
    "name",
    "version",
    "tier",
    "area",
    "path",
    "description",
    "license",
    "maintainers",
    "content_hash",
    "tag",
    "has_scripts",
    "code_components",
    "dependencies",
    "listing_chars",
    "skills",
)
_SKILL_KEYS: Final = (
    "name",
    "qualified",
    "path",
    "description",
    "when_to_use",
    "lines",
    "has_scripts",
    "content_hash",
    "listing_chars",
)
_EVIDENCE_KEYS: Final = ("plugin", "path", "evidence_sha256")

_MK_BARE_HASH: Final = re.compile(r"[0-9a-f]{64}")
_MK_PREFIXED_HASH: Final = re.compile(r"sha256:[0-9a-f]{64}")
_MK_COMMIT: Final = re.compile(r"[0-9a-f]{40}")
_MK_TIMESTAMP: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_MK_RELEASE_MESSAGE: Final = re.compile(r"release ([0-9a-f]{40}) index ([0-9a-f]{64})\n?")
_HASH_FORM: Final = "sha256: followed by 64 lowercase hex characters"


class IndexReadError(MarketError):
    """An index or a release message does not have the form the release step writes."""


# --- hashes and the release message -----------------------------------------------------------


def bare_hash(text: str) -> str:
    """The 64 lowercase hex characters of `text`, with at most one leading `sha256:` removed."""
    digest = text.removeprefix(HASH_PREFIX)
    if _MK_BARE_HASH.fullmatch(digest) is None:
        raise IndexReadError("a hash is not 64 lowercase hex characters")
    return digest


def release_message(source_commit: str, index_sha256: str) -> str:
    """`release <source_commit> index <index_sha256>`: 40 hex, then the BARE 64 hex digest."""
    if _MK_COMMIT.fullmatch(source_commit) is None:
        raise IndexReadError("source_commit is not 40 lowercase hex characters")
    if _MK_BARE_HASH.fullmatch(index_sha256) is None:
        raise IndexReadError("index_sha256 is not 64 lowercase hex characters")
    return f"release {source_commit} index {index_sha256}"


def parse_release_message(text: str) -> tuple[str, str]:
    """`(source_commit, index_sha256)` of a release message; one line, one optional newline."""
    found = _MK_RELEASE_MESSAGE.fullmatch(text)
    if found is None:
        raise IndexReadError("the commit message is not a release message")
    return found.group(1), found.group(2)


# --- parsing ----------------------------------------------------------------------------------


class _Fields:
    """One JSON object whose keys are exactly `keys`, read field by field with typed getters."""

    __slots__ = ("_data", "_where")

    def __init__(self, value: object, keys: tuple[str, ...], where: str) -> None:
        if not isinstance(value, Mapping) or set(value) != set(keys):
            raise IndexReadError(f"index {where} must be an object with exactly its keys")
        self._data: Mapping[str, object] = value
        self._where = where

    def _fail(self, key: str, problem: str) -> IndexReadError:
        return IndexReadError(f"index {self._where} field {key} {problem}")

    def raw(self, key: str) -> object:
        return self._data[key]

    def text(self, key: str) -> str:
        value = self._data[key]
        if not isinstance(value, str):
            raise self._fail(key, "must be a string")
        return value

    def optional_text(self, key: str) -> str | None:
        return None if self._data[key] is None else self.text(key)

    def matching(self, key: str, pattern: re.Pattern[str], what: str) -> str:
        value = self.text(key)
        if pattern.fullmatch(value) is None:
            raise self._fail(key, f"must be {what}")
        return value

    def timestamp(self, key: str) -> str:
        value = self.matching(key, _MK_TIMESTAMP, "a UTC time written YYYY-MM-DDTHH:MM:SSZ")
        try:
            datetime.strptime(value, TIMESTAMP_FORMAT)
        except ValueError:
            raise self._fail(key, "must be a real UTC time") from None
        return value

    def integer(self, key: str) -> int:
        value = self._data[key]
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise self._fail(key, "must be a non-negative integer")
        return value

    def flag(self, key: str) -> bool:
        value = self._data[key]
        if not isinstance(value, bool):
            raise self._fail(key, "must be true or false")
        return value

    def items(self, key: str) -> list[object]:
        value = self._data[key]
        if not isinstance(value, list):
            raise self._fail(key, "must be a list")
        return list(value)

    def texts(self, key: str) -> tuple[str, ...]:
        items = self.items(key)
        if not all(isinstance(item, str) for item in items):
            raise self._fail(key, "must be a list of strings")
        return tuple(item for item in items if isinstance(item, str))


def _parse_skill(value: object) -> IndexSkill:
    fields = _Fields(value, _SKILL_KEYS, "skill")
    return IndexSkill(
        name=fields.text("name"),
        qualified=fields.text("qualified"),
        path=fields.text("path"),
        description=fields.text("description"),
        when_to_use=fields.optional_text("when_to_use"),
        lines=fields.integer("lines"),
        has_scripts=fields.flag("has_scripts"),
        content_hash=fields.matching("content_hash", _MK_PREFIXED_HASH, _HASH_FORM),
        listing_chars=fields.integer("listing_chars"),
    )


def _parse_plugin(value: object) -> IndexPlugin:
    fields = _Fields(value, _PLUGIN_KEYS, "plugin")
    tier = fields.text("tier")
    if tier not in TIER_NAMES:
        raise IndexReadError("index plugin field tier must be always-on, core or domain")
    return IndexPlugin(
        name=fields.text("name"),
        version=fields.text("version"),
        tier=tier,
        area=fields.optional_text("area"),
        path=fields.text("path"),
        description=fields.optional_text("description"),
        license=fields.optional_text("license"),
        maintainers=fields.texts("maintainers"),
        content_hash=fields.matching("content_hash", _MK_PREFIXED_HASH, _HASH_FORM),
        tag=fields.text("tag"),
        has_scripts=fields.flag("has_scripts"),
        code_components=fields.texts("code_components"),
        dependencies=fields.texts("dependencies"),
        listing_chars=fields.integer("listing_chars"),
        skills=tuple(_parse_skill(item) for item in fields.items("skills")),
        owners=(),
    )


def _parse_evidence(value: object) -> EvidenceRef:
    fields = _Fields(value, _EVIDENCE_KEYS, "evidence entry")
    return EvidenceRef(
        plugin=fields.text("plugin"),
        path=fields.text("path"),
        evidence_sha256=fields.matching("evidence_sha256", _MK_PREFIXED_HASH, _HASH_FORM),
    )


def _parse_tiers(value: object) -> dict[str, TierStats]:
    if not isinstance(value, Mapping) or tuple(value) != TIER_NAMES:
        raise IndexReadError("index tiers must hold always-on, core and domain, in that order")
    tiers: dict[str, TierStats] = {}
    for name in TIER_NAMES:
        fields = _Fields(value[name], _STATS_KEYS, "tier")
        tiers[name] = TierStats(
            plugins=fields.integer("plugins"),
            skills=fields.integer("skills"),
            listing_chars=fields.integer("listing_chars"),
        )
    return tiers


def _parse_document(document: Mapping[str, object]) -> MarketIndex:
    fields = _Fields(document, _TOP_KEYS, "document")
    schema = fields.text("schema")
    if schema != INDEX_SCHEMA:
        raise IndexReadError(f"index schema is not {INDEX_SCHEMA}")
    return MarketIndex(
        schema=schema,
        marketplace=fields.text("marketplace"),
        generated_at=fields.timestamp("generated_at"),
        source_commit=fields.matching("source_commit", _MK_COMMIT, "40 lowercase hex characters"),
        tiers=_parse_tiers(fields.raw("tiers")),
        plugins=tuple(_parse_plugin(item) for item in fields.items("plugins")),
        evidence=tuple(_parse_evidence(item) for item in fields.items("evidence")),
    )


def _require_canonical(index: MarketIndex, raw: bytes) -> None:
    try:
        rebuilt = index_to_bytes(index)
    except ValueError:
        raise IndexReadError(f"{_WHAT} is not canonical") from None
    if rebuilt != raw:
        raise IndexReadError(f"{_WHAT} is not canonical")


def parse_index(raw: bytes) -> MarketIndex:
    """The `MarketIndex` of `index.json` bytes, or an `IndexReadError`.

    The inverse of `index_to_bytes`: `index_to_bytes(parse_index(raw)) == raw` always holds for a
    result. `owners` of every plugin is `()` because the file does not carry it.
    """
    try:
        document = load_strict_object(raw, what=_WHAT)
    except UnsafeFile as exc:
        raise IndexReadError(str(exc)) from None
    index = _parse_document(document)
    _require_canonical(index, raw)
    return index


def read_release_index(
    git: GitRunner, commit: str, *, max_bytes: int = MAX_INDEX_BYTES
) -> MarketIndex:
    """The index of `commit`: a missing file is a `GitError`, a bad one an `IndexReadError`."""
    return parse_index(git.show(commit, INDEX_PATH, max_bytes=max_bytes))
