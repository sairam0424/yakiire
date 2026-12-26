"""Verify the folder Claude registered for a native plugin install (S03 D-2 option 1, fail closed).

A native Claude install is gated BEFORE the CLI runs: the plugin tree is hashed and scanned, and
the `GateToken` carries that hash. The CLI then copies the plugin into its own cache, so the bytes
that will run are the cache copy, not the tree the gate saw. `verify_native` closes that gap after
`ClaudeAdapter.apply`: it finds the entry of `installed_plugins.json` for this plugin and scope,
hashes the registered folder, and accepts only when that hash is the one the gate named. The
verdict's path and hash are what the caller stores as the row's `target_path` and
`installed_sha256`.

The cache copy is not always what runs: Claude Code loads the plugins of a directory marketplace
IN PLACE (S03 lead-1). So the caller also passes what the plugin list said (`OpResult.listed` and
`OpResult.read_from`) and `published`, the plugin folder of yakiire's own marketplace
(`native_source`). In this order:

1. `listed` is False: refused, the list did not confirm the plugin.
2. `read_from` is set: it must be `published` (real paths), and that folder is hashed and is the
   verdict. The cache copy does not run, so it is not looked at. A caller that passes no
   `published` is refused.
3. `read_from` is None: the registered folder is hashed and is the verdict, and `published`, when
   given, must hash to the gated hash too.

The registry must be `ok` and hold an entry for the plugin and scope in both 2 and 3.

Every refusal is `E_SECURITY_GATE` (exit 3) with `{reason, plugin, expected, observed}`:

- `native_installs_refused`: the policy is `refuse` (checked first, so nothing is read);
- `native_unverifiable`: the plugin is not listed, Claude reads another folder, the registry is
  not `ok` or has no entry for the plugin and scope, or a folder to hash is missing, a link, not
  a folder, too large or cannot be hashed;
- `native_ambiguous`: the registered folder is needed, several entries of the scope differ in
  `install_path` and the version of the op does not pick exactly one of them;
- `native_copy_mismatch`: a hashed folder hashes to something other than the gated hash.

The registered folder is `RegisteredPlugin.install_path`, the absolute path from the registry. The
`installPath:` note that `ClaudeAdapter.apply` returns is scrubbed display text and is never read
here. The hasher defaults to `folder_hash`, the one the gate uses for a plugin tree
(`gate.installer_source_hash`), so the two hashes are comparable.

Known limits. (1) Whether a real Claude cache copy is byte-identical to the marketplace plugin
tree is UNVERIFIED and human-only (OD-W2-14): if it is not, every native install that needs the
registered folder refuses and the caller rolls the install back. (2) Claude's project scope is the
registry scope `local`, which is kept per project, and a `RegisteredPlugin` has no project path;
when the registered folder is needed, two projects with the same plugin at the same version in
different cache folders are still refused as ambiguous. That fails closed.

Never starts a process, never reads the home folder or the environment (the registry arrives as
an argument), and never writes.
"""

import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from yakiire.core.folderhash import HashRefused, folder_hash
from yakiire.install.adapters.claude import (
    CLAUDE_SCOPES,
    RegisteredPlugin,
    RegistryRead,
    same_folder,
)
from yakiire.install.errors import InstallError, install_error
from yakiire.install.gate_token import GateToken
from yakiire.install.seam import PlannedOp

REASON_REFUSED: Final = "native_installs_refused"
REASON_UNVERIFIABLE: Final = "native_unverifiable"
REASON_AMBIGUOUS: Final = "native_ambiguous"
REASON_MISMATCH: Final = "native_copy_mismatch"
NATIVE_REASONS: Final = (
    REASON_UNVERIFIABLE,
    REASON_MISMATCH,
    REASON_REFUSED,
    REASON_AMBIGUOUS,
)

VERIFIED_OPS: Final = frozenset({"install", "update", "repair"})

NativePolicy = Literal["verify", "refuse"]


@dataclass(frozen=True, slots=True)
class NativeVerdict:
    """The registered folder whose hash is the gated hash: what the row stores."""

    install_path: Path
    installed_sha256: str


def verify_native(
    op: PlannedOp,
    token: GateToken,
    registry: RegistryRead,
    hasher: Callable[[Path], str] = folder_hash,
    *,
    policy: NativePolicy = "verify",
    read_from: Path | None = None,
    listed: bool | None = None,
    published: Path | None = None,
) -> NativeVerdict:
    """The verdict for the copy of `op`'s plugin that runs, or E_SECURITY_GATE (see the module).

    `op` is a native install, update or repair (a remove has nothing to verify and any other op is
    a caller bug: ValueError). `registry` is what `ClaudeAdapter.registry_read` returned after the
    CLI ran; `token` is the one the gate issued for this plugin. `read_from` and `listed` come
    from the result of `ClaudeAdapter.apply`; `published` is the gated plugin folder.
    """
    _require_native(op)
    plugin = op.plugin or op.name
    expected = token.source_sha256
    if policy == "refuse":
        raise _refusal(REASON_REFUSED, plugin, expected, None, "native installs are refused")
    if listed is False:
        message = "the Claude plugin list did not confirm it, so what runs is not known"
        raise _refusal(REASON_UNVERIFIABLE, plugin, expected, "registry:unlisted", message)
    in_place = _in_place(read_from, published, plugin, expected)
    if registry.status != "ok":
        message = f"the Claude plugin registry is {registry.status}, so the copy cannot be checked"
        raise _refusal(
            REASON_UNVERIFIABLE, plugin, expected, f"registry:{registry.status}", message
        )
    entries = _entries(op, registry, plugin, expected)
    if in_place is not None:
        return _gated_folder(in_place, "published folder", hasher, plugin, expected)
    cached = _select(op, entries, plugin, expected).install_path
    verdict = _gated_folder(cached, "registered copy", hasher, plugin, expected)
    if published is not None:
        _gated_folder(published, "published folder", hasher, plugin, expected)
    return verdict


def _require_native(op: PlannedOp) -> None:
    if op.mode != "native" or op.op not in VERIFIED_OPS:
        raise ValueError(
            f"verify_native takes a native install, update or repair, got {op.op} in {op.mode} mode"
        )


def _refusal(
    reason: str, plugin: str, expected: str, observed: str | None, message: str
) -> InstallError:
    details: dict[str, object] = {
        "reason": reason,
        "plugin": plugin,
        "expected": expected,
        "observed": observed,
    }
    return install_error("E_SECURITY_GATE", f"native plugin {plugin}: {message}", details)


def _in_place(
    read_from: Path | None, published: Path | None, plugin: str, expected: str
) -> Path | None:
    """The published folder Claude loads in place, None when it names no folder."""
    if read_from is None:
        return None
    if published is not None and same_folder(read_from, published):
        return published
    message = f"Claude reads it from {read_from}, which is not a folder the gate scanned"
    if published is not None:
        message += (
            f"; the gated copy is in {published}, so run `claude plugin marketplace add` on its "
            f"marketplace folder {published.parent.parent} and install again"
        )
    raise _refusal(REASON_UNVERIFIABLE, plugin, expected, "registry:read_elsewhere", message)


def _entries(
    op: PlannedOp, registry: RegistryRead, plugin: str, expected: str
) -> tuple[RegisteredPlugin, ...]:
    """The registry entries of this plugin and scope; none is a refusal."""
    key = f"{plugin}@{op.marketplace}"
    scope = CLAUDE_SCOPES[op.scope]
    matches = tuple(e for e in registry.plugins if e.key == key and e.scope == scope)
    if not matches:
        message = f"the Claude plugin registry has no {scope}-scope entry for {key}"
        raise _refusal(REASON_UNVERIFIABLE, plugin, expected, "registry:no_entry", message)
    return matches


def _select(
    op: PlannedOp, matches: tuple[RegisteredPlugin, ...], plugin: str, expected: str
) -> RegisteredPlugin:
    """The one entry whose folder to hash, or the refusal that says why there is none."""
    key, scope = matches[0].key, matches[0].scope
    if len({entry.install_path for entry in matches}) == 1:
        return matches[0]
    versioned = tuple(e for e in matches if op.version is not None and e.version == op.version)
    if len({entry.install_path for entry in versioned}) == 1:
        return versioned[0]
    message = (
        f"the registry has {len(matches)} {scope}-scope entries for {key} in different folders"
    )
    raise _refusal(REASON_AMBIGUOUS, plugin, expected, "registry:ambiguous", message)


def _gated_folder(
    path: Path, what: str, hasher: Callable[[Path], str], plugin: str, expected: str
) -> NativeVerdict:
    """The verdict for `path`, which must hash to the gated hash; `what` names it in a refusal."""
    observed = _hash_folder(path, what, hasher, plugin, expected)
    if observed != expected:
        message = f"the {what} at {path} is not the tree the gate scanned"
        raise _refusal(REASON_MISMATCH, plugin, expected, observed, message)
    return NativeVerdict(path, observed)


def _hash_folder(
    path: Path, what: str, hasher: Callable[[Path], str], plugin: str, expected: str
) -> str:
    """The hash of `path`, a real folder; anything else is `native_unverifiable`."""
    try:
        info = os.lstat(path)
    except OSError as exc:
        message = f"the {what} at {path} cannot be read: {exc.strerror or 'error'}"
        raise _refusal(REASON_UNVERIFIABLE, plugin, expected, "path:unreadable", message) from exc
    if stat.S_ISLNK(info.st_mode):
        message = f"the {what} at {path} is a link, not a folder"
        raise _refusal(REASON_UNVERIFIABLE, plugin, expected, "path:symlink", message)
    if not stat.S_ISDIR(info.st_mode):
        message = f"the {what} at {path} is not a folder"
        raise _refusal(REASON_UNVERIFIABLE, plugin, expected, "path:not_a_directory", message)
    try:
        return hasher(path)
    except (HashRefused, InstallError, OSError) as exc:
        message = f"the {what} at {path} cannot be hashed: {type(exc).__name__}"
        raise _refusal(REASON_UNVERIFIABLE, plugin, expected, "path:unhashable", message) from exc
