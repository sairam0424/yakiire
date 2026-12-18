"""The policy of the supply-chain engine: a strict loader, a tighten-only project merge, sanction.

S12 4.2 Policy, 5.6 and D-S12-25. A policy file is untrusted text: the user file lives in the state
folder, the project file in the repository, and either may be hostile. The loader therefore refuses
with a PolicyError that says WHERE (policy forbidden_indicators[1].sha256) and never WHAT: a key, a
kind or a value of the file is not repeated in any message.

The document has the root keys approved and forbidden (catalog ids), tenant_domains,
approved_indicators, forbidden_indicators, min_provenance, feed_max_age_hours, fail_on and
trusted_signers, and an optional schema that must be the one of this version. The indicator kinds:
skill_sha256, file_sha256, name, publisher and signer (ADR's mcp_endpoint and package are refused).
The scanner switches are not policy keys.

A policy is frozen and keeps what the file did not say as unset (an empty tuple, or None), so that
the merge can tell "the project said nothing" from "the project said the default"; the effective
values come from required_provenance, effective_fail_on and effective_feed_age.

The size and shape caps are the proposal recorded as defect S-8: a text over 1 MiB is refused before
it is parsed, nesting deeper than 8 levels is refused, at most 10,000 indicators (both lists
together), 10,000 catalog ids per list, 1,000 tenant domains and 64 trusted signers, strings up to
1,024 characters, whole numbers of at most 9 characters. Standard library, core.safeio and
core.canonical_json only: no database and no scanner.
"""

import json
import os
import re
import unicodedata
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Final, Literal, assert_never

from yakiire.core.canonical_json import canonical_json
from yakiire.core.safeio import UnsafeFile, read_untrusted_text
from yakiire.supplychain.errors import PolicyError

__all__ = [
    "ASSET_KINDS",
    "DEFAULT_FAIL_ON",
    "DEFAULT_FEED_MAX_AGE_HOURS",
    "DEFAULT_MIN_PROVENANCE",
    "FAIL_ON_VALUES",
    "INDICATOR_KINDS",
    "MAX_INDICATORS",
    "MAX_NESTING_DEPTH",
    "MAX_POLICY_BYTES",
    "POLICY_SCHEMA",
    "TIERS",
    "AssetView",
    "FailOnValue",
    "FeedAge",
    "FileSha256Indicator",
    "Indicator",
    "NameIndicator",
    "Policy",
    "PublisherIndicator",
    "Sanction",
    "SignerBackend",
    "SignerIndicator",
    "SkillSha256Indicator",
    "Tier",
    "TrustedSigner",
    "dump_policy",
    "load_policy",
    "merge_project",
    "parse_policy",
    "policy_to_dict",
    "sanction_for",
]

type Tier = Literal["always-on", "core", "domain", "external"]
type FailOnValue = Literal["caution", "do-not-install"]
type SignerBackend = Literal["cosign", "gh"]
type Sanction = Literal["forbidden", "approved", "unsanctioned", "unknown"]

POLICY_SCHEMA: Final = "yakiire.security.policy/1"
MAX_POLICY_BYTES: Final = 1 << 20
MAX_NESTING_DEPTH: Final = 8
MAX_INDICATORS: Final = 10_000
MAX_CATALOG_IDS: Final = 10_000
MAX_TENANT_DOMAINS: Final = 1_000
MAX_TRUSTED_SIGNERS: Final = 64
MAX_STRING_CHARS: Final = 1_024
MAX_DOMAIN_CHARS: Final = 253
MAX_NUMBER_CHARS: Final = 9
MAX_PROVENANCE_LEVEL: Final = 3
MAX_FEED_HOURS: Final = 24 * 365

TIERS: Final[tuple[Tier, ...]] = ("always-on", "core", "domain", "external")
FAIL_ON_VALUES: Final[tuple[FailOnValue, ...]] = ("caution", "do-not-install")
SIGNER_BACKENDS: Final[tuple[SignerBackend, ...]] = ("cosign", "gh")
ASSET_KINDS: Final = ("skill", "plugin")
INDICATOR_KINDS: Final = ("skill_sha256", "file_sha256", "name", "publisher", "signer")
DEFAULT_FAIL_ON: Final[FailOnValue] = "do-not-install"

_DEFAULT_LEVELS: Final[dict[Tier, int]] = {"always-on": 3, "core": 2, "domain": 1, "external": 0}
DEFAULT_MIN_PROVENANCE: Final[Mapping[Tier, int]] = MappingProxyType(_DEFAULT_LEVELS)

_ROOT_KEYS: Final = (
    "schema",
    "approved",
    "forbidden",
    "tenant_domains",
    "approved_indicators",
    "forbidden_indicators",
    "min_provenance",
    "feed_max_age_hours",
    "fail_on",
    "trusted_signers",
)
_SIGNER_FIELDS: Final = (
    "id",
    "backend",
    "repo",
    "identity",
    "issuer",
    "max_level",
    "signer_workflow",
    "source_ref",
    "trusted_root",
    "bundle_path",
)
_SIGNER_REQUIRED: Final = ("id", "identity", "issuer", "max_level")
_UNSUPPORTED_KINDS: Final = frozenset({"mcp_endpoint", "package"})
_UNSAFE_CATEGORIES: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_SHA256: Final = re.compile(r"[0-9a-f]{64}")
_SIGNER_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
_DOMAIN: Final = re.compile(
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*",
    re.ASCII | re.IGNORECASE,
)
_READ_PROBLEMS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "not_regular": "is not a regular file",
        "symlink": "is a symbolic link, which is not followed",
        "too_large": f"is larger than {MAX_POLICY_BYTES} bytes",
        "unreadable": "cannot be read",
        "changed": "changed while it was being read",
        "not_text": "is not valid UTF-8 text, or it contains a NUL byte",
    }
)


# --- the model ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FeedAge:
    """How old a revocation feed may be, in hours: warn above `warn`, deny the reviewed tiers
    (always-on and core) above `deny_reviewed_tiers` (D-S12-22)."""

    warn: int
    deny_reviewed_tiers: int


DEFAULT_FEED_MAX_AGE_HOURS: Final = FeedAge(warn=24, deny_reviewed_tiers=168)


@dataclass(frozen=True, slots=True)
class SkillSha256Indicator:
    """An asset whose tree hash (a skill or a plugin) is this sha256."""

    sha256: str


@dataclass(frozen=True, slots=True)
class FileSha256Indicator:
    """An asset that holds a file with this sha256."""

    sha256: str


@dataclass(frozen=True, slots=True)
class NameIndicator:
    """An asset of this kind (skill or plugin) with this name."""

    asset_kind: str
    name: str


@dataclass(frozen=True, slots=True)
class PublisherIndicator:
    """An asset that comes from this origin (a marketplace, local, or git:host/owner/repo)."""

    origin: str


@dataclass(frozen=True, slots=True)
class SignerIndicator:
    """An asset whose provenance was signed by this exact identity (a certificate SAN string)."""

    identity: str


type Indicator = (
    SkillSha256Indicator
    | FileSha256Indicator
    | NameIndicator
    | PublisherIndicator
    | SignerIndicator
)


@dataclass(frozen=True, slots=True)
class TrustedSigner:
    """A signer the user trusts: an exact identity and issuer, and the highest level it may give
    (S12 5.9, D-S12-20). Only the user policy can hold one."""

    id: str
    identity: str
    issuer: str
    max_level: int
    backend: SignerBackend = "cosign"
    repo: str | None = None
    signer_workflow: str | None = None
    source_ref: str | None = None
    trusted_root: str | None = None
    bundle_path: str | None = None


@dataclass(frozen=True, slots=True)
class AssetView:
    """What sanction_for reads of an asset. skill_sha256s are the hashes the asset is known by (the
    one on disk and, when it differs, the one it was published under); file_sha256s are the hashes
    of its files. The catalog id is name@origin, or None for an asset that has none."""

    asset_kind: str
    name: str | None = None
    catalog_id: str | None = None
    skill_sha256s: tuple[str, ...] = ()
    file_sha256s: tuple[str, ...] = ()
    origin: str | None = None
    signer_identity: str | None = None


@dataclass(frozen=True, slots=True)
class Policy:
    """A policy as loaded. min_provenance holds only the tiers the file set, in tier order."""

    approved: tuple[str, ...] = ()
    forbidden: tuple[str, ...] = ()
    tenant_domains: tuple[str, ...] = ()
    approved_indicators: tuple[Indicator, ...] = ()
    forbidden_indicators: tuple[Indicator, ...] = ()
    min_provenance: tuple[tuple[Tier, int], ...] = ()
    feed_max_age_hours: FeedAge | None = None
    fail_on: FailOnValue | None = None
    trusted_signers: tuple[TrustedSigner, ...] = ()

    def required_provenance(self, tier: Tier) -> int:
        """The provenance level this policy requires of an asset of `tier`."""
        return dict(self.min_provenance).get(tier, DEFAULT_MIN_PROVENANCE[tier])

    @property
    def effective_fail_on(self) -> FailOnValue:
        return DEFAULT_FAIL_ON if self.fail_on is None else self.fail_on

    @property
    def effective_feed_age(self) -> FeedAge:
        if self.feed_max_age_hours is None:
            return DEFAULT_FEED_MAX_AGE_HOURS
        return self.feed_max_age_hours


# --- errors and the JSON hooks ------------------------------------------------------------------


def _fail(source: str, path: str, problem: str, *, offending: object = None) -> PolicyError:
    where = f"policy {path} ({source})" if path else f"policy ({source})"
    return PolicyError(where, problem, offending=offending if isinstance(offending, str) else None)


class _Refused(Exception):
    """Raised inside a JSON hook, where the place is not known: it carries a fixed sentence."""

    def __init__(self, problem: str) -> None:
        super().__init__(problem)
        self.problem = problem


def _refuse_constant(_name: str) -> object:
    raise _Refused("NaN and infinity are not allowed")


def _refuse_fraction(_token: str) -> object:
    raise _Refused("only whole numbers are allowed")


def _whole_number(token: str) -> int:
    if len(token) > MAX_NUMBER_CHARS:
        raise _Refused("a number is too large")
    return int(token)


def _object_of(pairs: list[tuple[str, object]]) -> dict[str, object]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise _Refused("an object has the same key twice")
    return dict(pairs)


def _check_size(text: str, source: str) -> None:
    too_long = len(text) > MAX_POLICY_BYTES
    if too_long or len(text.encode("utf-8", "surrogatepass")) > MAX_POLICY_BYTES:
        raise _fail(source, "", f"is larger than {MAX_POLICY_BYTES} bytes")


def _decode(text: str, source: str) -> object:
    if text.startswith("\ufeff"):
        raise _fail(source, "", "starts with a byte order mark")
    try:
        return json.loads(
            text,
            object_pairs_hook=_object_of,
            parse_int=_whole_number,
            parse_float=_refuse_fraction,
            parse_constant=_refuse_constant,
        )
    except _Refused as exc:
        raise _fail(source, "", exc.problem) from None
    except json.JSONDecodeError as exc:
        problem = f"is not valid JSON ({exc.msg}, line {exc.lineno}, column {exc.colno})"
        raise _fail(source, "", problem) from None
    except RecursionError:
        raise _fail(source, "", f"is nested more than {MAX_NESTING_DEPTH} levels deep") from None


def _depth(document: object) -> int:
    deepest = 0
    stack: list[tuple[object, int]] = [(document, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children: Collection[object] = list(node.values())
        elif isinstance(node, list):
            children = node
        else:
            continue
        deepest = max(deepest, depth)
        stack.extend((child, depth + 1) for child in children)
    return deepest


# --- the value checks ---------------------------------------------------------------------------


def _fields(
    value: object,
    path: str,
    source: str,
    *,
    allowed: Collection[str],
    required: Collection[str] = (),
) -> dict[str, object]:
    if not isinstance(value, dict):
        raise _fail(source, path, "must be an object")
    unexpected = next((key for key in value if key not in allowed), None)
    if unexpected is not None:
        listed = ", ".join(sorted(allowed))
        problem = f"has a key that is not allowed here (allowed: {listed})"
        raise _fail(source, path, problem, offending=unexpected)
    absent = sorted(key for key in required if key not in value)
    if absent:
        raise _fail(source, path, f"is missing {', '.join(absent)}")
    return value


def _array(value: object, path: str, source: str, *, limit: int) -> list[object]:
    if not isinstance(value, list):
        raise _fail(source, path, "must be an array")
    if len(value) > limit:
        raise _fail(source, path, f"has more than {limit} entries")
    return value


def _plain(value: object, path: str, source: str, *, limit: int = MAX_STRING_CHARS) -> str:
    if not isinstance(value, str):
        raise _fail(source, path, "must be a string")
    if not 1 <= len(value) <= limit:
        raise _fail(source, path, f"must be 1 to {limit} characters long", offending=value)
    if any(unicodedata.category(char) in _UNSAFE_CATEGORIES for char in value):
        raise _fail(source, path, "must not hold a control or format character", offending=value)
    return value


def _optional(fields: Mapping[str, object], key: str, path: str, source: str) -> str | None:
    value = fields.get(key)
    return None if value is None else _plain(value, f"{path}.{key}", source)


def _sha256(value: object, path: str, source: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise _fail(source, path, "must be 64 lowercase hexadecimal characters", offending=value)
    return value


def _whole(value: object, path: str, source: str, *, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise _fail(source, path, f"must be a whole number from {low} to {high}")
    return value


# --- the sections of the document ---------------------------------------------------------------


def _ids(value: object, path: str, source: str) -> tuple[str, ...]:
    entries = _array(value, path, source, limit=MAX_CATALOG_IDS)
    return tuple(_plain(entry, f"{path}[{index}]", source) for index, entry in enumerate(entries))


def _domain(value: object, path: str, source: str) -> str:
    text = _plain(value, path, source, limit=MAX_DOMAIN_CHARS)
    if _DOMAIN.fullmatch(text) is None:
        problem = "must be a host name of letters, digits, hyphens and dots"
        raise _fail(source, path, problem, offending=text)
    return text.lower()


def _domains(value: object, source: str) -> tuple[str, ...]:
    entries = _array(value, "tenant_domains", source, limit=MAX_TENANT_DOMAINS)
    return tuple(
        _domain(entry, f"tenant_domains[{index}]", source) for index, entry in enumerate(entries)
    )


def _skill_sha256(fields: dict[str, object], path: str, source: str) -> Indicator:
    return SkillSha256Indicator(_sha256(fields["sha256"], f"{path}.sha256", source))


def _file_sha256(fields: dict[str, object], path: str, source: str) -> Indicator:
    return FileSha256Indicator(_sha256(fields["sha256"], f"{path}.sha256", source))


def _named(fields: dict[str, object], path: str, source: str) -> Indicator:
    kind = _plain(fields["asset_kind"], f"{path}.asset_kind", source)
    if kind not in ASSET_KINDS:
        raise _fail(source, f"{path}.asset_kind", "must be skill or plugin", offending=kind)
    return NameIndicator(kind, _plain(fields["name"], f"{path}.name", source))


def _publisher(fields: dict[str, object], path: str, source: str) -> Indicator:
    return PublisherIndicator(_plain(fields["origin"], f"{path}.origin", source))


def _signer_indicator(fields: dict[str, object], path: str, source: str) -> Indicator:
    return SignerIndicator(_plain(fields["identity"], f"{path}.identity", source))


_INDICATOR_FIELDS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "skill_sha256": ("sha256",),
        "file_sha256": ("sha256",),
        "name": ("asset_kind", "name"),
        "publisher": ("origin",),
        "signer": ("identity",),
    }
)
_INDICATOR_BUILDERS: Final[Mapping[str, Callable[[dict[str, object], str, str], Indicator]]] = (
    MappingProxyType(
        {
            "skill_sha256": _skill_sha256,
            "file_sha256": _file_sha256,
            "name": _named,
            "publisher": _publisher,
            "signer": _signer_indicator,
        }
    )
)


def _indicator(raw: object, path: str, source: str) -> Indicator:
    if not isinstance(raw, dict):
        raise _fail(source, path, "must be an object")
    if "kind" not in raw:
        raise _fail(source, path, "has no kind")
    kind = raw["kind"]
    if not isinstance(kind, str):
        raise _fail(source, f"{path}.kind", "must be a string")
    if kind in _UNSUPPORTED_KINDS:
        raise _fail(source, f"{path}.kind", f"{kind} is an ADR kind that yakiire does not support")
    names = _INDICATOR_FIELDS.get(kind)
    if names is None:
        problem = f"is not a known indicator kind (known: {', '.join(INDICATOR_KINDS)})"
        raise _fail(source, f"{path}.kind", problem, offending=kind)
    fields = _fields(raw, path, source, allowed=("kind", *names), required=("kind", *names))
    return _INDICATOR_BUILDERS[kind](fields, path, source)


def _indicators(entries: list[object], path: str, source: str) -> tuple[Indicator, ...]:
    return tuple(
        _indicator(entry, f"{path}[{index}]", source) for index, entry in enumerate(entries)
    )


def _min_provenance(value: object, source: str) -> tuple[tuple[Tier, int], ...]:
    fields = _fields(value, "min_provenance", source, allowed=TIERS)
    return tuple(
        (tier, _whole(fields[tier], f"min_provenance.{tier}", source, low=0, high=3))
        for tier in TIERS
        if tier in fields
    )


def _feed_age(value: object, source: str) -> FeedAge:
    names = ("warn", "deny_reviewed_tiers")
    fields = _fields(value, "feed_max_age_hours", source, allowed=names, required=names)
    path = "feed_max_age_hours"
    warn = _whole(fields["warn"], f"{path}.warn", source, low=1, high=MAX_FEED_HOURS)
    deny = _whole(
        fields["deny_reviewed_tiers"],
        f"{path}.deny_reviewed_tiers",
        source,
        low=1,
        high=MAX_FEED_HOURS,
    )
    if warn > deny:
        raise _fail(source, path, "warn must not be larger than deny_reviewed_tiers")
    return FeedAge(warn=warn, deny_reviewed_tiers=deny)


def _fail_on(value: object, source: str) -> FailOnValue:
    for allowed in FAIL_ON_VALUES:
        if value == allowed:
            return allowed
    raise _fail(source, "fail_on", f"must be one of {', '.join(FAIL_ON_VALUES)}", offending=value)


def _backend(value: object, path: str, source: str) -> SignerBackend:
    for allowed in SIGNER_BACKENDS:
        if value == allowed:
            return allowed
    raise _fail(source, path, f"must be one of {', '.join(SIGNER_BACKENDS)}", offending=value)


def _signer(value: object, path: str, source: str) -> TrustedSigner:
    fields = _fields(value, path, source, allowed=_SIGNER_FIELDS, required=_SIGNER_REQUIRED)
    identifier = _plain(fields["id"], f"{path}.id", source, limit=64)
    if _SIGNER_ID.fullmatch(identifier) is None:
        problem = "must be letters, digits, dots, underscores or hyphens"
        raise _fail(source, f"{path}.id", problem, offending=identifier)
    level = _whole(
        fields["max_level"], f"{path}.max_level", source, low=0, high=MAX_PROVENANCE_LEVEL
    )
    return TrustedSigner(
        id=identifier,
        identity=_plain(fields["identity"], f"{path}.identity", source),
        issuer=_plain(fields["issuer"], f"{path}.issuer", source),
        max_level=level,
        backend=_backend(fields.get("backend", "cosign"), f"{path}.backend", source),
        repo=_optional(fields, "repo", path, source),
        signer_workflow=_optional(fields, "signer_workflow", path, source),
        source_ref=_optional(fields, "source_ref", path, source),
        trusted_root=_optional(fields, "trusted_root", path, source),
        bundle_path=_optional(fields, "bundle_path", path, source),
    )


def _signers(value: object, source: str) -> tuple[TrustedSigner, ...]:
    entries = _array(value, "trusted_signers", source, limit=MAX_TRUSTED_SIGNERS)
    signers = tuple(
        _signer(entry, f"trusted_signers[{index}]", source) for index, entry in enumerate(entries)
    )
    seen: set[str] = set()
    for index, signer in enumerate(signers):
        if signer.id in seen:
            raise _fail(source, f"trusted_signers[{index}].id", "is used by an earlier signer")
        seen.add(signer.id)
    return signers


# --- loading ------------------------------------------------------------------------------------


def parse_policy(text: str, *, source: str) -> Policy:
    """The policy in `text`, or a PolicyError that names the place of the first problem.

    `source` says where the text came from (a file name, or a word such as "project policy") and
    appears in the message. The text is refused before it is parsed when it is over 1 MiB.
    """
    _check_size(text, source)
    document = _decode(text, source)
    if _depth(document) > MAX_NESTING_DEPTH:
        raise _fail(source, "", f"is nested more than {MAX_NESTING_DEPTH} levels deep")
    root = _fields(document, "", source, allowed=_ROOT_KEYS)
    if root.get("schema", POLICY_SCHEMA) != POLICY_SCHEMA:
        raise _fail(source, "schema", "is not the schema this version reads")
    approved = _array(
        root.get("approved_indicators", []), "approved_indicators", source, limit=MAX_INDICATORS
    )
    forbidden = _array(
        root.get("forbidden_indicators", []), "forbidden_indicators", source, limit=MAX_INDICATORS
    )
    if len(approved) + len(forbidden) > MAX_INDICATORS:
        problem = f"has more than {MAX_INDICATORS} entries together with approved_indicators"
        raise _fail(source, "forbidden_indicators", problem)
    return Policy(
        approved=_ids(root.get("approved", []), "approved", source),
        forbidden=_ids(root.get("forbidden", []), "forbidden", source),
        tenant_domains=_domains(root.get("tenant_domains", []), source),
        approved_indicators=_indicators(approved, "approved_indicators", source),
        forbidden_indicators=_indicators(forbidden, "forbidden_indicators", source),
        min_provenance=_min_provenance(root.get("min_provenance", {}), source),
        feed_max_age_hours=(
            _feed_age(root["feed_max_age_hours"], source) if "feed_max_age_hours" in root else None
        ),
        fail_on=_fail_on(root["fail_on"], source) if "fail_on" in root else None,
        trusted_signers=_signers(root.get("trusted_signers", []), source),
    )


def load_policy(path: Path | str, *, source: str | None = None) -> Policy:
    """The policy in the file `path`, read through the untrusted-file reader (at most 1 MiB, no
    symlink, no pipe, strict UTF-8 without a NUL). Any refusal is a PolicyError."""
    label = os.fspath(path) if source is None else source
    try:
        text = read_untrusted_text(path, max_bytes=MAX_POLICY_BYTES)
    except UnsafeFile as exc:
        raise PolicyError(f"policy ({label})", _READ_PROBLEMS[exc.reason]) from exc
    except OSError as exc:
        raise PolicyError(f"policy ({label})", "cannot be read") from exc
    return parse_policy(text, source=label)


# --- dumping ------------------------------------------------------------------------------------


def _indicator_to_dict(indicator: Indicator) -> dict[str, str]:
    match indicator:
        case SkillSha256Indicator(sha256=digest):
            return {"kind": "skill_sha256", "sha256": digest}
        case FileSha256Indicator(sha256=digest):
            return {"kind": "file_sha256", "sha256": digest}
        case NameIndicator(asset_kind=asset_kind, name=name):
            return {"kind": "name", "asset_kind": asset_kind, "name": name}
        case PublisherIndicator(origin=origin):
            return {"kind": "publisher", "origin": origin}
        case SignerIndicator(identity=identity):
            return {"kind": "signer", "identity": identity}
        case _:
            assert_never(indicator)


def _signer_to_dict(signer: TrustedSigner) -> dict[str, object]:
    return {
        "id": signer.id,
        "backend": signer.backend,
        "repo": signer.repo,
        "identity": signer.identity,
        "issuer": signer.issuer,
        "max_level": signer.max_level,
        "signer_workflow": signer.signer_workflow,
        "source_ref": signer.source_ref,
        "trusted_root": signer.trusted_root,
        "bundle_path": signer.bundle_path,
    }


def policy_to_dict(policy: Policy) -> dict[str, object]:
    """The document of `policy`, leaving out every key it does not set."""
    document: dict[str, object] = {"schema": POLICY_SCHEMA}
    if policy.approved:
        document["approved"] = list(policy.approved)
    if policy.forbidden:
        document["forbidden"] = list(policy.forbidden)
    if policy.tenant_domains:
        document["tenant_domains"] = list(policy.tenant_domains)
    if policy.approved_indicators:
        document["approved_indicators"] = [
            _indicator_to_dict(i) for i in policy.approved_indicators
        ]
    if policy.forbidden_indicators:
        document["forbidden_indicators"] = [
            _indicator_to_dict(i) for i in policy.forbidden_indicators
        ]
    if policy.min_provenance:
        document["min_provenance"] = dict(policy.min_provenance)
    if policy.feed_max_age_hours is not None:
        document["feed_max_age_hours"] = {
            "warn": policy.feed_max_age_hours.warn,
            "deny_reviewed_tiers": policy.feed_max_age_hours.deny_reviewed_tiers,
        }
    if policy.fail_on is not None:
        document["fail_on"] = policy.fail_on
    if policy.trusted_signers:
        document["trusted_signers"] = [_signer_to_dict(s) for s in policy.trusted_signers]
    return document


def dump_policy(policy: Policy) -> str:
    """`policy` as canonical JSON text (sorted keys, no spaces): parse_policy gives it back."""
    return canonical_json(policy_to_dict(policy)).decode("utf-8")


# --- the project merge --------------------------------------------------------------------------


def _union[T](first: tuple[T, ...], extra: tuple[T, ...]) -> tuple[T, ...]:
    known = set(first)
    return (*first, *(each for each in dict.fromkeys(extra) if each not in known))


def _tightened_levels(
    user: Policy, project: Policy, warnings: list[str]
) -> tuple[tuple[Tier, int], ...]:
    chosen = dict(user.min_provenance)
    for tier, wanted in project.min_provenance:
        required = user.required_provenance(tier)
        if wanted > required:
            chosen[tier] = wanted
        elif wanted < required:
            warnings.append(
                f"project policy: min_provenance.{tier} ignored: "
                f"{wanted} would lower the required {required}"
            )
    return tuple((tier, chosen[tier]) for tier in TIERS if tier in chosen)


def _tightened_fail_on(user: Policy, project: Policy, warnings: list[str]) -> FailOnValue | None:
    if project.fail_on is None:
        return user.fail_on
    wanted = FAIL_ON_VALUES.index(project.fail_on)
    current = FAIL_ON_VALUES.index(user.effective_fail_on)
    if wanted < current:
        return project.fail_on
    if wanted > current:
        warnings.append(
            f"project policy: fail_on ignored: {project.fail_on} is looser than "
            f"{user.effective_fail_on}"
        )
    return user.fail_on


def merge_project(user: Policy, project: Policy) -> tuple[Policy, tuple[str, ...]]:
    """The user policy tightened by the project policy, and a warning for each key the project
    set that was ignored (D-S12-25).

    A project policy can add to forbidden and forbidden_indicators, raise a min_provenance tier and
    make fail_on stricter, and nothing else: a lower tier, a looser fail_on, approved,
    approved_indicators, trusted_signers, tenant_domains and feed_max_age_hours are ignored. A
    warning names the key and never a value of the project file.
    """
    warnings: list[str] = []
    levels = _tightened_levels(user, project, warnings)
    fail_on = _tightened_fail_on(user, project, warnings)
    ignored = (
        ("approved", bool(project.approved)),
        ("approved_indicators", bool(project.approved_indicators)),
        ("tenant_domains", bool(project.tenant_domains)),
        ("trusted_signers", bool(project.trusted_signers)),
        ("feed_max_age_hours", project.feed_max_age_hours is not None),
    )
    warnings.extend(
        f"project policy: {key} ignored: only the user policy may set it"
        for key, present in ignored
        if present
    )
    merged = replace(
        user,
        forbidden=_union(user.forbidden, project.forbidden),
        forbidden_indicators=_union(user.forbidden_indicators, project.forbidden_indicators),
        min_provenance=levels,
        fail_on=fail_on,
    )
    return merged, tuple(warnings)


# --- sanction -----------------------------------------------------------------------------------


def _indicator_matches(indicator: Indicator, asset: AssetView) -> bool:
    match indicator:
        case SkillSha256Indicator(sha256=digest):
            return digest in asset.skill_sha256s
        case FileSha256Indicator(sha256=digest):
            return digest in asset.file_sha256s
        case NameIndicator(asset_kind=asset_kind, name=name):
            return asset.asset_kind == asset_kind and asset.name == name
        case PublisherIndicator(origin=origin):
            return asset.origin == origin
        case SignerIndicator(identity=identity):
            return asset.signer_identity == identity
        case _:
            assert_never(indicator)


def _addresses(indicator: Indicator, asset: AssetView) -> bool:
    """Whether the indicator speaks about assets of this kind: a name indicator only about its own
    asset kind, every other kind about every asset."""
    if isinstance(indicator, NameIndicator):
        return indicator.asset_kind == asset.asset_kind
    return True


def _decides(asset: AssetView, ids: tuple[str, ...], indicators: tuple[Indicator, ...]) -> bool:
    if asset.catalog_id is not None and asset.catalog_id in ids:
        return True
    return any(_indicator_matches(each, asset) for each in indicators)


def sanction_for(asset: AssetView, policy: Policy) -> Sanction:
    """forbidden, then approved, then unsanctioned, else unknown (the ADR state logic, S12 5.11).

    A forbidden catalog id or indicator wins over an approved one for the same asset. An asset is
    unsanctioned when the policy has approved ids and the asset has a catalog id, or when an
    approved indicator addresses it, and it is not approved.
    """
    if _decides(asset, policy.forbidden, policy.forbidden_indicators):
        return "forbidden"
    if _decides(asset, policy.approved, policy.approved_indicators):
        return "approved"
    if asset.catalog_id is not None and policy.approved:
        return "unsanctioned"
    if any(_addresses(each, asset) for each in policy.approved_indicators):
        return "unsanctioned"
    return "unknown"
