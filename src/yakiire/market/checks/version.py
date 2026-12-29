"""MK-010 version-bump (S02 section 5.3): a changed tree needs a higher version.

`version_verdict(h0, v0, h1, v1)` is the pure table of the rule, over the injected tuple of the
folder hash and the version at the base (`h0`, `v0`) and at head (`h1`, `v1`). Versions are strict
`X.Y.Z` (`parse_version`) compared as integer triples, never as text:

| case                                  | verdict                              |
|---------------------------------------|--------------------------------------|
| new at head (`h0` is None)            | `v1` is a valid version              |
| `h0 == h1`                            | `v1 == v0` (a pure move or a no-op)  |
| `h0 != h1`                            | `v1 > v0`                            |
| `v1 < v0`, a pre-release, a build suffix | error                             |

A real hasher cannot give `h0 == h1` with `v1 != v0`, because `plugin.json` is inside the hashed
tree; that row is a defensive branch that only an injected stub hasher reaches.

`VersionCheck` (MK-010, error) maps the verdict to a finding for every selected plugin. The base
values come from `ctx.base_view.plugins[dir_name]`, so a moved plugin is judged against its record
at the old path. A plugin the base does not have, or a run with no base, gets the new-plugin rule
(a valid version) and nothing else.

PROPOSAL where the spec is silent: a base version that is not strict `X.Y.Z` (the base was already
wrong) is not compared, so that a pull request that repairs it is not blocked; and a plugin whose
tree could not be hashed (`content_hash` is None, MK-012 reports it) is judged on the version
alone: valid, and not lower than the base. A manifest with no usable version gets no finding here,
because MK-004 reports it.

Hashes are compared as given: a real hasher returns `sha256:<64 hex>` and a stub may return bare
hex; the message shows the first 6 hex after an optional `sha256:` prefix.

This module is pure: no file, no process, no network.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from yakiire.core.redact import redact_text
from yakiire.market.checks.issues import plugin_label, unique_findings
from yakiire.market.ci_model import CheckContext
from yakiire.market.models import PluginRecord
from yakiire.market.report import CheckFinding, Severity, finding

__all__ = [
    "CODE_BACKWARDS",
    "CODE_BASE_UNUSABLE",
    "CODE_BUMPED",
    "CODE_INVALID",
    "CODE_NEW",
    "CODE_NOT_BUMPED",
    "CODE_UNCHANGED",
    "CODE_VERSION_ONLY",
    "VersionCheck",
    "VersionVerdict",
    "parse_version",
    "version_verdict",
]

CHECK_ID: Final = "MK-010"

CODE_NEW: Final = "new-plugin"
CODE_UNCHANGED: Final = "unchanged"
CODE_BUMPED: Final = "bumped"
CODE_BASE_UNUSABLE: Final = "base-version-unusable"
CODE_INVALID: Final = "invalid-version"
CODE_NOT_BUMPED: Final = "tree-changed-version-kept"
CODE_BACKWARDS: Final = "version-went-backwards"
CODE_VERSION_ONLY: Final = "version-changed-tree-kept"

SHORT_HEX: Final = 6
MAX_SHOWN_CHARS: Final = 40
_HASH_PREFIX: Final = "sha256:"

_MK_VERSION_NUMBER: Final = r"(0|[1-9][0-9]{0,8})"
_MK_VERSION_TRIPLE: Final = re.compile(
    rf"{_MK_VERSION_NUMBER}\.{_MK_VERSION_NUMBER}\.{_MK_VERSION_NUMBER}"
)

type Version = tuple[int, int, int]

_FIXES: Final = {
    CODE_INVALID: "Write version in plugin.json as X.Y.Z, with no pre-release or build suffix.",
    CODE_NOT_BUMPED: "Raise version in plugin.json above the version at the base.",
    CODE_BACKWARDS: "Raise version in plugin.json above the version at the base.",
    CODE_VERSION_ONLY: "Revert the version, or change the plugin so that its tree changes too.",
}


@dataclass(frozen=True, slots=True)
class VersionVerdict:
    """What the table says: whether the pair is acceptable, a stable code and a one-line message."""

    ok: bool
    code: str
    message: str


def parse_version(text: str) -> Version | None:
    """The `(major, minor, patch)` of a strict `X.Y.Z` text, else None.

    Each part is 0 or has no leading zero and at most 9 digits; a pre-release, a build suffix, a
    missing part, a space or a line break all give None.
    """
    match = _MK_VERSION_TRIPLE.fullmatch(text)
    if match is None:
        return None
    major, minor, patch = match.groups()
    return (int(major), int(minor), int(patch))


def _shown(text: str) -> str:
    """Text from a manifest as a message quotes it: cut short and never trusted for layout."""
    safe = redact_text(text)
    cut = safe[:MAX_SHOWN_CHARS]
    return f"'{cut}...'" if len(safe) > MAX_SHOWN_CHARS else f"'{cut}'"


def _short(digest: str) -> str:
    return f"{digest.removeprefix(_HASH_PREFIX)[:SHORT_HEX]}.."


def _verdict(ok: bool, code: str, message: str) -> VersionVerdict:
    return VersionVerdict(ok=ok, code=code, message=message)


def _invalid(text: str) -> VersionVerdict:
    return _verdict(
        False,
        CODE_INVALID,
        f"version {_shown(text)} is not a strict X.Y.Z version "
        "(no pre-release, no build suffix, no leading zeros)",
    )


def _backwards(v0: str, v1: str) -> VersionVerdict:
    return _verdict(
        False,
        CODE_BACKWARDS,
        f"version went backwards from {_shown(v0)} to {_shown(v1)}; a version only goes up",
    )


def _same_tree(old: Version, new: Version, v0: str, v1: str, digest: str) -> VersionVerdict:
    if new == old:
        return _verdict(True, CODE_UNCHANGED, "tree and version are unchanged")
    if new < old:
        return _backwards(v0, v1)
    return _verdict(
        False,
        CODE_VERSION_ONLY,
        f"version changed from {_shown(v0)} to {_shown(v1)} "
        f"but the tree did not change ({_short(digest)})",
    )


def _changed_tree(old: Version, new: Version, v0: str, v1: str, hashes: str) -> VersionVerdict:
    if new > old:
        return _verdict(True, CODE_BUMPED, f"version raised from {_shown(v0)} to {_shown(v1)}")
    if new < old:
        return _backwards(v0, v1)
    return _verdict(
        False, CODE_NOT_BUMPED, f"tree changed ({hashes}) but version stayed {v1}; bump plugin.json"
    )


def version_verdict(h0: str | None, v0: str | None, h1: str, v1: str) -> VersionVerdict:
    """The table of the rule for one plugin: `h0` None means the plugin is new at head."""
    new = parse_version(v1)
    if new is None:
        return _invalid(v1)
    if h0 is None:
        return _verdict(True, CODE_NEW, "new plugin with a valid version")
    old = None if v0 is None else parse_version(v0)
    if v0 is None or old is None:
        return _verdict(
            True,
            CODE_BASE_UNUSABLE,
            "the version at the base is not a strict X.Y.Z version, so only the new one is checked",
        )
    if h0 == h1:
        return _same_tree(old, new, v0, v1, h1)
    return _changed_tree(old, new, v0, v1, f"{_short(h0)}->{_short(h1)}")


def _version_only_verdict(v0: str | None, v1: str) -> VersionVerdict:
    """The verdict when a hash is missing: the new version must be valid and not lower."""
    new = parse_version(v1)
    if new is None:
        return _invalid(v1)
    old = None if v0 is None else parse_version(v0)
    if v0 is not None and old is not None and new < old:
        return _backwards(v0, v1)
    return _verdict(True, CODE_UNCHANGED, "the version is valid and not lower than the base")


def _base_record(ctx: CheckContext, record: PluginRecord) -> PluginRecord | None:
    if ctx.base_view is None:
        return None
    return ctx.base_view.plugins.get(record.dir_name)


def _record_verdict(ctx: CheckContext, record: PluginRecord) -> VersionVerdict | None:
    if record.version is None:
        return None
    base = _base_record(ctx, record)
    if base is None:
        return version_verdict(None, None, record.content_hash or "", record.version)
    if base.content_hash is None or record.content_hash is None:
        return _version_only_verdict(base.version, record.version)
    return version_verdict(base.content_hash, base.version, record.content_hash, record.version)


class VersionCheck:
    """MK-010: a plugin whose tree changed has a higher strict version than at the base."""

    id = CHECK_ID
    name = "version-bump"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        found: list[CheckFinding] = []
        for record in ctx.selected:
            verdict = _record_verdict(ctx, record)
            if verdict is None or verdict.ok:
                continue
            found.append(
                finding(
                    CHECK_ID,
                    Severity.ERROR,
                    verdict.message,
                    plugin=plugin_label(record),
                    path=record.path,
                    fix=_FIXES[verdict.code],
                )
            )
        return unique_findings(found)
