"""The GitHub Actions event of a CI run: read the payload safely, then resolve it with the flags.

`read_event` is given the environment as a mapping (the caller builds it, this module never
touches the process environment) and reads exactly three names from it, by name and never by
iteration: `GITHUB_EVENT_NAME`, `GITHUB_EVENT_PATH` and `GITHUB_REPOSITORY`.

- `pull_request`, `merge_group` and `push` are the events a CI run is judged under.
- `pull_request_target` is refused with a `ConfigError`: it runs with the secrets of the base
  repository on code from a fork, and a marketplace judge never runs under it (OD-W2-29 A).
- Any other name is a `ConfigError` that names only the event, and an empty name counts as one.
- The payload file is read with `safe_io.read_regular_file` (no link, no folder, at most 1 MiB)
  and parsed with `safe_io.load_strict_object`; both refusals become a `ConfigError` whose text
  holds no content of the file and not its path.

Fields read, from payloads written after the GitHub documentation (UNVERIFIED until a run in a
throwaway repository, KU-S02-6): `pull_request.number`, `pull_request.base.sha`,
`pull_request.head.sha` and `pull_request.user.login`; `merge_group.base_sha` and `head_sha`; the
top-level `before` and `after` of a push. Every ref passes `git_port.validate_ref`, a login must
match the GitHub login shape, the number must be an integer from 1 to 2147483647 and the
repository must be `owner/name`. A value that fails is dropped to `None`; the payload is never
trusted into a message. An all-zero sha (a push that creates or deletes a branch) is dropped too.

`resolve` merges the flags of the command line with what was read: an explicit flag always wins,
the event defaults to `local`, the head to `HEAD`, and a push or a local run has no pull request.

PROPOSAL (labelled): `EventInfo` and `ResolvedEvent` also carry `pr_author` and `repo`, after the
four fields of the unit text, because the login and the repository are validated here and the
review check needs them; a caller that builds the four-field form is unaffected. A known event
without `GITHUB_EVENT_PATH` is a `ConfigError`, and a repository segment of `.` or `..` is
dropped. This module is pure: standard library plus `yakiire.market.*`.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final, Protocol

from yakiire.market.ci_model import CiEvent
from yakiire.market.errors import ConfigError, GitError
from yakiire.market.git_port import HEAD_REF, validate_ref
from yakiire.market.safe_io import UnsafeFile, load_strict_object, read_regular_file

__all__ = [
    "ENV_EVENT_NAME",
    "ENV_EVENT_PATH",
    "ENV_REPOSITORY",
    "MAX_PAYLOAD_BYTES",
    "ByteReader",
    "EventInfo",
    "FlagValues",
    "ResolvedEvent",
    "read_event",
    "resolve",
]

ENV_EVENT_NAME: Final = "GITHUB_EVENT_NAME"
ENV_EVENT_PATH: Final = "GITHUB_EVENT_PATH"
ENV_REPOSITORY: Final = "GITHUB_REPOSITORY"

MAX_PAYLOAD_BYTES: Final = 1024 * 1024
MAX_PR_NUMBER: Final = 2_147_483_647
PAYLOAD_LABEL: Final = "event payload"
REFUSED_EVENT: Final = "pull_request_target"
CURRENT_DIR_PART: Final = "."
PARENT_DIR_PART: Final = ".."

_EVENTS: Final = MappingProxyType(
    {
        "pull_request": CiEvent.PULL_REQUEST,
        "merge_group": CiEvent.MERGE_GROUP,
        "push": CiEvent.PUSH,
    }
)
_NO_PULL_REQUEST: Final = frozenset({CiEvent.PUSH, CiEvent.LOCAL})
_EMPTY: Final[Mapping[str, object]] = MappingProxyType({})

_MK_EVENT_NAME: Final = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_MK_LOGIN: Final = re.compile(r"[A-Za-z0-9-]{1,39}(?:\[bot\])?")
_MK_REPOSITORY: Final = re.compile(r"[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}")


class ByteReader(Protocol):
    """The seam of the payload read; `safe_io.read_regular_file` is the real one."""

    def __call__(self, path: Path, /, *, max_bytes: int) -> bytes: ...


@dataclass(frozen=True, slots=True)
class EventInfo:
    """What the environment and the payload said. `None` means absent or invalid."""

    event: CiEvent | None
    base: str | None
    head: str | None
    pr: int | None
    pr_author: str | None = None
    repo: str | None = None


@dataclass(frozen=True, slots=True)
class FlagValues:
    """The command-line flags that name the event; `None` means the flag was not given."""

    event: CiEvent | None = None
    base: str | None = None
    head: str | None = None
    pr: int | None = None
    pr_author: str | None = None
    repo: str | None = None


@dataclass(frozen=True, slots=True)
class ResolvedEvent:
    """The event a CI run is judged under, flags and payload merged."""

    event: CiEvent
    base: str | None
    head: str
    pr: int | None
    pr_author: str | None = None
    repo: str | None = None


def _section(parent: Mapping[str, object], key: str) -> Mapping[str, object]:
    value = parent.get(key)
    return value if isinstance(value, Mapping) else _EMPTY


def _sha(value: object) -> str | None:
    if not isinstance(value, str) or not value.strip("0"):
        return None
    try:
        return validate_ref(value)
    except GitError:
        return None


def _login(value: object) -> str | None:
    if isinstance(value, str) and _MK_LOGIN.fullmatch(value):
        return value
    return None


def _number(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_PR_NUMBER:
        return value
    return None


def _repository(value: object) -> str | None:
    if not isinstance(value, str) or not _MK_REPOSITORY.fullmatch(value):
        return None
    if {CURRENT_DIR_PART, PARENT_DIR_PART} & set(value.split("/")):
        return None
    return value


def _event_of(name: str) -> CiEvent:
    if name == REFUSED_EVENT:
        raise ConfigError(f"event {REFUSED_EVENT} is refused: it is never judged")
    known = _EVENTS.get(name)
    if known is None:
        shown = name if _MK_EVENT_NAME.fullmatch(name) else "(not printable)"
        raise ConfigError(f"event {shown} is not supported; use pull_request, merge_group or push")
    return known


def _load_payload(env: Mapping[str, str], read_bytes: ByteReader) -> Mapping[str, object]:
    path = env.get(ENV_EVENT_PATH)
    if not isinstance(path, str) or not path:
        raise ConfigError(f"{ENV_EVENT_PATH} is not set")
    try:
        raw = read_bytes(Path(path), max_bytes=MAX_PAYLOAD_BYTES)
        return load_strict_object(raw, what=PAYLOAD_LABEL)
    except UnsafeFile as exc:
        # `UnsafeFile` text is fixed wording: no content and no path.
        raise ConfigError(f"{PAYLOAD_LABEL} refused: {exc}") from None


def _from_pull_request(payload: Mapping[str, object], repo: str | None) -> EventInfo:
    pull = _section(payload, "pull_request")
    return EventInfo(
        event=CiEvent.PULL_REQUEST,
        base=_sha(_section(pull, "base").get("sha")),
        head=_sha(_section(pull, "head").get("sha")),
        pr=_number(pull.get("number")),
        pr_author=_login(_section(pull, "user").get("login")),
        repo=repo,
    )


def _from_merge_group(payload: Mapping[str, object], repo: str | None) -> EventInfo:
    group = _section(payload, "merge_group")
    return EventInfo(
        event=CiEvent.MERGE_GROUP,
        base=_sha(group.get("base_sha")),
        head=_sha(group.get("head_sha")),
        pr=None,
        repo=repo,
    )


def _from_push(payload: Mapping[str, object], repo: str | None) -> EventInfo:
    return EventInfo(
        event=CiEvent.PUSH,
        base=_sha(payload.get("before")),
        head=_sha(payload.get("after")),
        pr=None,
        repo=repo,
    )


def read_event(env: Mapping[str, str], *, read_bytes: ByteReader = read_regular_file) -> EventInfo:
    """What the three GitHub variables of `env` and the event payload say.

    Without `GITHUB_EVENT_NAME` the run is not a GitHub one: only the repository, if any, is
    reported and no file is read. An unsupported event, a missing or unsafe payload and a payload
    that is not a strict JSON object are a `ConfigError`.
    """
    repo = _repository(env.get(ENV_REPOSITORY))
    name = env.get(ENV_EVENT_NAME)
    if name is None:
        return EventInfo(event=None, base=None, head=None, pr=None, repo=repo)
    event = _event_of(name)
    payload = _load_payload(env, read_bytes)
    if event is CiEvent.PULL_REQUEST:
        return _from_pull_request(payload, repo)
    if event is CiEvent.MERGE_GROUP:
        return _from_merge_group(payload, repo)
    return _from_push(payload, repo)


def resolve(*, flags: FlagValues, info: EventInfo) -> ResolvedEvent:
    """The flags first, then the payload, then the defaults (`local`, `HEAD`, no base)."""
    if flags.event is not None:
        event = flags.event
    elif info.event is not None:
        event = info.event
    else:
        event = CiEvent.LOCAL
    pr = flags.pr if flags.pr is not None else info.pr
    return ResolvedEvent(
        event=event,
        base=flags.base if flags.base is not None else info.base,
        head=flags.head or info.head or HEAD_REF,
        pr=None if event in _NO_PULL_REQUEST else pr,
        pr_author=flags.pr_author if flags.pr_author is not None else info.pr_author,
        repo=flags.repo if flags.repo is not None else info.repo,
    )
