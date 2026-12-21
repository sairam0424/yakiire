"""Claude validation of the generated marketplace (S02 5.1, MK-021) over an injected validator.

`validate_marketplace` stages a small marketplace in a fresh temporary folder and hands that folder
to the validator it was given. It never imports the validator, the lint package or a process
runner: the real one (`core.lint.claude_validate.run_validate`, wrapped by a three-line adapter)
is injected by the wiring wave, and the tests inject fakes and, once, the real adapter in front of
a stand-in program. This module reads no environment variable and starts no process.

What is staged, and only this:
- `plugins/` of the checkout, copied entry by entry: a regular file is read through
  `safe_io.read_regular_file` (never through a link, capped by `limits.max_file_bytes`), a
  directory is walked, a symbolic link is recreated as a link with the same target text and is
  never followed, and any other kind of entry (a pipe, a socket, a device) refuses the copy;
- the generated `.claude-plugin/marketplace.json`, written fresh. An existing
  `.claude-plugin/marketplace.json` of the checkout is never read and never touched.

The copy is bounded: `limits.max_files` entries and `limits.max_plugin_bytes` bytes for each plugin
of the run (the caller says how many there are), `limits.max_file_bytes` for a file. A copy that
goes over a bound or cannot be made is a `failed` outcome with a finished message: a partial copy
would let a half-validated marketplace pass, so the bound is a refusal and never a silent cut.

The outcome has three states. `missing`: no validator was given, or the adapter says it could not
run (`skipped`); the validator did not look, so nothing was validated. `failed`: the validator ran
and found something. `ok`: it ran and found nothing. Strict mode is EMULATED here, because the
adapter never passes `--strict`: any finding of severity `error` or `warn` makes the outcome
`failed`; findings of any other severity are ignored.

PROPOSALS where the spec is silent:
- the copy limits scale with the number of plugins, because the configuration states them for one
  plugin and a marketplace has many;
- the text of a finding is shortened to its first printable line of at most 200 characters, the
  path of the temporary folder is replaced by `<marketplace>` (it names the machine and the run),
  and repeated messages are kept once, in the order the validator gave them;
- a validator status that is neither `ok` nor `skipped` is a mistake of the caller, so it raises
  `ValueError` (the engine turns that into `CheckCrashed`) and never counts as a pass.

Known limit (risk R12): `run_validate` does not read the `directory` block of the output of
`claude plugin validate`, so a listing-only error comes back as `success: false` with nothing
listed, which the adapter reports as `skipped`; that is `missing` here, never a pass.
"""

import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from yakiire.market.ci_model import (
    VALIDATOR_OK,
    VALIDATOR_SKIPPED,
    ClaudeValidator,
    ValidatorOutcomeLike,
)
from yakiire.market.config_model import DEFAULT_CONFIG, LimitsSection
from yakiire.market.errors import sanitize_detail
from yakiire.market.safe_io import REASON_TOO_LARGE, UnsafeFile, read_regular_file

__all__ = [
    "DEFAULT_TIMEOUT_S",
    "MARKETPLACE_DIR",
    "MARKETPLACE_FILE",
    "NO_VALIDATOR_MESSAGE",
    "PLUGINS_DIR",
    "STATUS_FAILED",
    "STATUS_MISSING",
    "STATUS_OK",
    "ClaudeOutcome",
    "validate_marketplace",
]

STATUS_OK: Final = "ok"
STATUS_FAILED: Final = "failed"
STATUS_MISSING: Final = "missing"
STATUSES: Final = frozenset({STATUS_OK, STATUS_FAILED, STATUS_MISSING})
DEFAULT_TIMEOUT_S: Final = 30.0
PLUGINS_DIR: Final = "plugins"
MARKETPLACE_DIR: Final = ".claude-plugin"
MARKETPLACE_FILE: Final = "marketplace.json"
TEMP_PREFIX: Final = "yakiire-market-claude-"
NO_VALIDATOR_MESSAGE: Final = "no-claude-validator"
HIDDEN_ROOT: Final = "<marketplace>"
STRICT_SEVERITIES: Final = frozenset({"error", "warn"})
_WARNING_LABEL: Final = "warning"
_ERROR_LABEL: Final = "error"
_SKIPPED_FALLBACK: Final = "the claude validator could not run"
_NO_MESSAGE: Final = "the validator reported a problem without a message"
_COPY_FAILED: Final = "the plugins folder could not be copied for validation"
_COPY_MODE_MASK: Final = 0o755
_MAX_MESSAGE_CHARS: Final = 200


@dataclass(frozen=True, slots=True)
class ClaudeOutcome:
    """What validating the marketplace came to: a status and the finished messages behind it."""

    status: Literal["ok", "failed", "missing"]
    messages: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError("ClaudeOutcome.status must be ok, failed or missing")
        if not isinstance(self.messages, tuple):
            raise TypeError("ClaudeOutcome.messages must be a tuple")
        if (self.status == STATUS_OK) != (not self.messages):
            raise ValueError("ClaudeOutcome has messages exactly when it is not ok")


class _CopyRefused(Exception):
    """The staging copy is refused; the text is the finished message."""


def _refusal_for(path: str, error: UnsafeFile) -> _CopyRefused:
    if error.reason == REASON_TOO_LARGE:
        return _CopyRefused(f"{path} is larger than the limit max_file_bytes allows")
    return _CopyRefused(f"{path} could not be read as a plain file")


def _copy_tree(
    source: Path,
    target: Path,
    *,
    max_entries: int,
    max_file_bytes: int,
    max_total_bytes: int,
) -> None:
    """Copy `source` to the new folder `target`, links kept as links, within the three bounds."""
    entries = 0
    total = 0
    pending = [(source, target)]
    while pending:
        folder, copy = pending.pop()
        copy.mkdir()
        with os.scandir(folder) as listing:
            children = sorted(listing, key=lambda item: item.name)
        for child in children:
            entries += 1
            shown = f"{PLUGINS_DIR}/{Path(child.path).relative_to(source).as_posix()}"
            if entries > max_entries:
                raise _CopyRefused("the plugins folder has more entries than max_files allows")
            info = child.stat(follow_symlinks=False)
            destination = copy / child.name
            if stat.S_ISLNK(info.st_mode):
                os.symlink(os.readlink(child.path), destination)
            elif stat.S_ISDIR(info.st_mode):
                pending.append((Path(child.path), destination))
            elif stat.S_ISREG(info.st_mode):
                total += info.st_size
                if total > max_total_bytes:
                    raise _CopyRefused("the plugins folder is larger than max_plugin_bytes allows")
                try:
                    data = read_regular_file(child.path, max_bytes=max_file_bytes)
                except UnsafeFile as refusal:
                    raise _refusal_for(shown, refusal) from refusal
                destination.write_bytes(data)
                destination.chmod(stat.S_IMODE(info.st_mode) & _COPY_MODE_MASK)
            else:
                raise _CopyRefused(f"{shown} is not a file, a folder or a link")


def _stage(
    root: Path,
    marketplace_bytes: bytes,
    workdir: Path,
    *,
    limits: LimitsSection,
    plugin_count: int,
) -> None:
    plugins = root / PLUGINS_DIR
    if plugins.is_symlink():
        raise _CopyRefused("the plugins folder is a link, so it was not copied for validation")
    if plugins.is_dir():
        _copy_tree(
            plugins,
            workdir / PLUGINS_DIR,
            max_entries=limits.max_files * plugin_count,
            max_file_bytes=limits.max_file_bytes,
            max_total_bytes=limits.max_plugin_bytes * plugin_count,
        )
    else:
        (workdir / PLUGINS_DIR).mkdir()
    (workdir / MARKETPLACE_DIR).mkdir()
    (workdir / MARKETPLACE_DIR / MARKETPLACE_FILE).write_bytes(marketplace_bytes)


def _clean(text: str, workdir: Path) -> str:
    """The first printable line of `text`, the temporary folder hidden, at most 200 characters."""
    names = sorted({str(workdir), str(workdir.resolve())}, key=len, reverse=True)
    for name in names:
        text = text.replace(name, HIDDEN_ROOT)
    return sanitize_detail(text)[:_MAX_MESSAGE_CHARS]


def _strict_messages(raw: ValidatorOutcomeLike, workdir: Path) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for item in raw.findings:
        if item.severity not in STRICT_SEVERITIES:
            continue
        label = _WARNING_LABEL if item.severity == "warn" else _ERROR_LABEL
        seen[f"{label}: {_clean(item.message, workdir) or _NO_MESSAGE}"] = None
    return tuple(seen)


def _outcome_of(raw: ValidatorOutcomeLike, workdir: Path) -> ClaudeOutcome:
    if raw.status == VALIDATOR_SKIPPED:
        reason = _clean(raw.reason or "", workdir) or _SKIPPED_FALLBACK
        return ClaudeOutcome(STATUS_MISSING, (reason,))
    if raw.status != VALIDATOR_OK:
        raise ValueError("the claude validator returned a status that is neither ok nor skipped")
    messages = _strict_messages(raw, workdir)
    return ClaudeOutcome(STATUS_FAILED if messages else STATUS_OK, messages)


def validate_marketplace(
    root: Path,
    marketplace_bytes: bytes,
    *,
    validator: ClaudeValidator | None,
    claude_bin: str | None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    limits: LimitsSection | None = None,
    plugin_count: int = 1,
) -> ClaudeOutcome:
    """Validate the generated marketplace and the plugins of `root` with `validator`.

    `validator(folder, claude_bin, timeout_s)` is called once, on a temporary copy that this
    function makes and removes. With no validator nothing is copied and the outcome is `missing`.
    A `limits` of None means the default limits; `plugin_count` below 1 counts as 1.
    """
    if validator is None:
        return ClaudeOutcome(STATUS_MISSING, (NO_VALIDATOR_MESSAGE,))
    bounds = DEFAULT_CONFIG.limits if limits is None else limits
    with tempfile.TemporaryDirectory(prefix=TEMP_PREFIX) as folder:
        workdir = Path(folder)
        try:
            _stage(
                root,
                marketplace_bytes,
                workdir,
                limits=bounds,
                plugin_count=max(1, plugin_count),
            )
        except _CopyRefused as refusal:
            return ClaudeOutcome(STATUS_FAILED, (str(refusal),))
        except OSError:
            return ClaudeOutcome(STATUS_FAILED, (_COPY_FAILED,))
        return _outcome_of(validator(workdir, claude_bin, timeout_s), workdir)
