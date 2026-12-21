"""The model of the CI engine: the event, the options, the context a check reads, the check itself.

This module is pure: types, validation and nothing that runs. It reads no file, starts no process
and imports no capability of `yakiire.core` that does either. What a check needs from those
packages arrives in two ways only: through the `Ports` (hasher, inspector, scanner, git, clock),
and through the two injected callables `McpFinder` and `ClaudeValidator`, whose protocols are
written here so that the real implementations satisfy them by shape and are never imported.

`CheckContext.cfg` is the JUDGING configuration: the base configuration when there is a base, the
head configuration otherwise, so a change cannot loosen the rules it is judged by. `head_cfg` is
the configuration at head and is read only to generate `marketplace.json` and the index metadata.
`repo` (`owner/name`) is where MK-017 and MK-018 ask GitHub; `None` means the run does not know it
and those checks report a missing capability.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Final, Protocol, runtime_checkable

from yakiire.core.errors import ConfigError
from yakiire.market.area import AreaSpec, RetiredEntry
from yakiire.market.config_model import MarketConfig
from yakiire.market.errors import MarketError
from yakiire.market.gh_port import GitHubPort, is_repo_slug
from yakiire.market.git_port import DiffEntry
from yakiire.market.models import PluginRecord
from yakiire.market.ports import Ports
from yakiire.market.report import ChangedPlugin, CheckFinding

__all__ = [
    "DEFAULT_JOBS",
    "MAX_JOBS",
    "MIN_JOBS",
    "VALIDATOR_OK",
    "VALIDATOR_SKIPPED",
    "AreaEntry",
    "BaseView",
    "CheckContext",
    "CheckCrashed",
    "CiEvent",
    "CiOptions",
    "ClaudeMode",
    "ClaudeUnavailable",
    "ClaudeValidator",
    "McpFinder",
    "PullContext",
    "RetiredLoad",
    "SurfaceHit",
    "ValidatorFinding",
    "ValidatorOutcomeLike",
    "Check",
]

MIN_JOBS: Final = 1
MAX_JOBS: Final = 16
DEFAULT_JOBS: Final = 4
VALIDATOR_OK: Final = "ok"
VALIDATOR_SKIPPED: Final = "skipped"
_CRASHED_SUFFIX: Final = " crashed"
_UNAVAILABLE_TEXT: Final = "claude validation is unavailable"


class CiEvent(StrEnum):
    """The event the CI runs for; `local` is a run outside GitHub."""

    PULL_REQUEST = "pull_request"
    MERGE_GROUP = "merge_group"
    PUSH = "push"
    LOCAL = "local"


class ClaudeMode(StrEnum):
    """`--claude-validate`: run the validator when it can (`auto`), insist on it, or never."""

    AUTO = "auto"
    ALWAYS = "always"
    NEVER = "never"


class CheckCrashed(MarketError):
    """A check raised something that is not a `MarketError`; the run has no report (exit 2).

    Takes the check id (`MK-007`) or the finished message (`MK-007 crashed`); the text is always
    `<id> crashed`, and never the text of the exception that caused it.
    """

    def __init__(self, check_id: str) -> None:
        stem = check_id.removesuffix(_CRASHED_SUFFIX)
        super().__init__(f"{stem}{_CRASHED_SUFFIX}")
        self.check_id = stem


class ClaudeUnavailable(MarketError):
    """`--claude-validate always` was asked and the validator is missing or skipped (exit 2)."""

    def __init__(self, reason: str = _UNAVAILABLE_TEXT) -> None:
        super().__init__(reason or _UNAVAILABLE_TEXT)


@dataclass(frozen=True, slots=True)
class CiOptions:
    """The flags of a run that are not the event: parallelism, scope, network, strictness."""

    jobs: int = DEFAULT_JOBS
    all_plugins: bool = False
    offline: bool = False
    strict_skips: bool = False

    def __post_init__(self) -> None:
        if type(self.jobs) is not int or not MIN_JOBS <= self.jobs <= MAX_JOBS:
            raise ConfigError(f"--jobs must be a whole number from {MIN_JOBS} to {MAX_JOBS}")
        for name in ("all_plugins", "offline", "strict_skips"):
            if type(getattr(self, name)) is not bool:
                raise ConfigError(f"ci option {name} must be true or false")


@dataclass(frozen=True, slots=True)
class PullContext:
    """The pull request a run is for: the repository, its number, the head commit and the author."""

    repo: str
    number: int
    head_sha: str
    author: str

    def __post_init__(self) -> None:
        if not is_repo_slug(self.repo):
            raise ValueError("PullContext.repo must be an owner/name slug")
        if type(self.number) is not int or self.number < 1:
            raise ValueError("PullContext.number must be a pull request number of at least 1")
        for name in ("head_sha", "author"):
            text = getattr(self, name)
            if not text or not text.isprintable() or any(char.isspace() for char in text):
                raise ValueError(f"PullContext.{name} must be a non-empty text without spaces")


@dataclass(frozen=True, slots=True)
class BaseView:
    """The plugins at the base ref: all of them by directory name, and the always-on ones."""

    plugins: Mapping[str, PluginRecord]
    always_on: tuple[PluginRecord, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.always_on, tuple):
            raise TypeError("BaseView.always_on must be a tuple")
        object.__setattr__(self, "plugins", MappingProxyType(dict(self.plugins)))

    @property
    def always_on_skill_count(self) -> int:
        """The skills the always-on listing holds at the base."""
        return sum(len(plugin.skills) for plugin in self.always_on)

    @property
    def always_on_listing_chars(self) -> int:
        """The characters the always-on listing takes at the base."""
        return sum(plugin.listing_chars for plugin in self.always_on)


@dataclass(frozen=True, slots=True)
class AreaEntry:
    """One area folder: its parsed `AREA.yaml`, or the reason it could not be read. Never both."""

    name: str
    spec: AreaSpec | None
    error: str | None

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("AreaEntry.name must not be empty")
        if (self.spec is None) == (self.error is None):
            raise ValueError("AreaEntry has exactly one of spec and error")


@dataclass(frozen=True, slots=True)
class RetiredLoad:
    """The outcome of reading `retired.yaml`: its entries, or the reason it could not be read."""

    entries: tuple[RetiredEntry, ...]
    error: str | None

    def __post_init__(self) -> None:
        if not isinstance(self.entries, tuple):
            raise TypeError("RetiredLoad.entries must be a tuple")
        if self.error is not None and self.entries:
            raise ValueError("RetiredLoad has entries or an error, not both")


@runtime_checkable
class SurfaceHit(Protocol):
    """One MCP surface a finder reports; `core.mcpsurfaces` hits have these four attributes."""

    @property
    def id(self) -> str:
        """The rule id of the hit."""
        ...

    @property
    def kind(self) -> str:
        """What kind of surface it is."""
        ...

    @property
    def path(self) -> str:
        """The file it was found in, relative to the folder that was searched."""
        ...

    @property
    def severity(self) -> str:
        """How serious the hit is, as text."""
        ...


McpFinder = Callable[[Path], Sequence[SurfaceHit]]


@runtime_checkable
class ValidatorFinding(Protocol):
    """One finding of the Claude validator."""

    @property
    def severity(self) -> str:
        """How serious it is, as text."""
        ...

    @property
    def message(self) -> str:
        """What the validator said."""
        ...


@runtime_checkable
class ValidatorOutcomeLike(Protocol):
    """What a validator run returns; `status` is `VALIDATOR_OK` or `VALIDATOR_SKIPPED`."""

    @property
    def status(self) -> str:
        """`ok` when the validator ran, `skipped` when it could not."""
        ...

    @property
    def findings(self) -> Sequence[ValidatorFinding]:
        """The findings of a run that happened."""
        ...

    @property
    def reason(self) -> str | None:
        """Why a run was skipped."""
        ...


ClaudeValidator = Callable[[Path, str | None, float], ValidatorOutcomeLike]


@dataclass(frozen=True, slots=True, eq=False, kw_only=True)
class CheckContext:
    """Everything a check reads, built once by the engine. A check never changes it."""

    root: Path
    cfg: MarketConfig
    head_cfg: MarketConfig
    base: str | None
    head: str
    head_sha: str
    event: CiEvent
    pr: PullContext | None
    repo: str | None = None
    ports: Ports
    github: GitHubPort | None
    options: CiOptions
    claude_validate: ClaudeMode
    claude_bin: str | None
    plugins: tuple[PluginRecord, ...]
    selected: tuple[PluginRecord, ...]
    changes: tuple[ChangedPlugin, ...]
    diff_paths: tuple[DiffEntry, ...]
    base_view: BaseView | None
    areas: Mapping[str, AreaEntry]
    retired: RetiredLoad
    base_retired: RetiredLoad | None
    mcp_finder: McpFinder | None = None
    claude_validator: ClaudeValidator | None = None

    def __post_init__(self) -> None:
        for name in ("plugins", "selected", "changes", "diff_paths"):
            if not isinstance(getattr(self, name), tuple):
                raise TypeError(f"CheckContext.{name} must be a tuple")
        if not self.head or not self.head_sha:
            raise ValueError("CheckContext.head and CheckContext.head_sha must not be empty")
        if self.repo is not None and not is_repo_slug(self.repo):
            raise ValueError("CheckContext.repo must be an owner/name slug")
        if self.pr is not None and self.repo is not None and self.pr.repo != self.repo:
            raise ValueError("CheckContext.pr is for another repository than CheckContext.repo")
        object.__setattr__(self, "areas", MappingProxyType(dict(self.areas)))


@runtime_checkable
class Check(Protocol):
    """One rule of the engine: `MK-nnn`, a short name, and a function of the context.

    A check returns findings for bad plugin content and never raises for it. A `MarketError` it
    raises ends the run unchanged; any other exception becomes `CheckCrashed`.
    """

    @property
    def id(self) -> str:
        """The rule id, `MK-nnn`."""
        ...

    @property
    def name(self) -> str:
        """A short name for the rule."""
        ...

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        """The findings of this rule for the context; empty when the rule has nothing to say."""
        ...
