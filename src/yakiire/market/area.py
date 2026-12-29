"""The area file, the retired list and the grammar of an owner token (S02 section 4, D-S02-3).

`plugins/domain/<area>/AREA.yaml` names a team's area and the people who review it, and
`retired.yaml` records every plugin that was removed. Both are read with the strict YAML reader of
core, so a tag, an anchor, a merge key or a duplicate key is refused before anything is built.
A text longer than 1 MiB is refused here, before the reader sees it.

Every refusal is a `ConfigError` that names a key (or a position in a list) and never a value, so
a file that carries something hostile or private cannot leak it through an error message. The one
piece of the file that is named is an unknown key, cut to printable text of at most 40 characters.

An owner token is one of three forms and nothing else: `@user` (a GitHub login), `@org/team`, or
a plain e-mail. A reviewer list needs at least one team or two distinct users (D-S02-3).

PROPOSALS where the spec is silent, all recorded in the unit notes:
- e-mail tokens do not count toward the minimum, because an address cannot be matched to a login;
- two tokens are the same owner when they are equal ignoring case, since logins and addresses are
  not case sensitive, so `@alice` and `@Alice` cannot pass as two users;
- an e-mail token is ASCII only: the local part uses letters, digits and `._%+-`, and the domain is
  made of at least two labels of letters, digits and inner hyphens, 63 characters at most each;
- a key that is present with the value null is a wrong type, not an absent key.
"""

import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime
from typing import Final, Literal

from yakiire.core.redact import redact_text
from yakiire.core.strictyaml import load_mapping
from yakiire.market.errors import ConfigError

__all__ = [
    "AREA_SCHEMA",
    "RETIRED_SCHEMA",
    "AreaSpec",
    "OwnerKind",
    "RetiredEntry",
    "is_owner_token",
    "owner_kind",
    "parse_area",
    "parse_retired",
]

AREA_SCHEMA: Final = "yakiire.market.area/1"
RETIRED_SCHEMA: Final = "yakiire.market.retired/1"

AREA_FILE: Final = "AREA.yaml"
RETIRED_FILE: Final = "retired.yaml"

MAX_TEXT_BYTES: Final = 1024 * 1024
MAX_AREA_NAME_CHARS: Final = 40
MAX_TITLE_CHARS: Final = 80
MIN_REVIEWERS: Final = 1
MAX_REVIEWERS: Final = 20
MAX_DESCRIPTION_CHARS: Final = 280
MIN_TEAMS: Final = 1
MIN_USERS: Final = 2
MAX_PLUGIN_NAME_CHARS: Final = 64
MAX_REASON_CHARS: Final = 280
MAX_LOGIN_CHARS: Final = 39
MAX_SLUG_CHARS: Final = 100
MAX_EMAIL_CHARS: Final = 254
MAX_DOMAIN_LABEL_CHARS: Final = 63
MIN_DOMAIN_LABELS: Final = 2
MAX_SHOWN_KEY_CHARS: Final = 40

type OwnerKind = Literal["user", "team", "email"]

_LOGIN: Final = r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*"
_MK_KEBAB: Final = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_MK_USER: Final = re.compile(rf"@({_LOGIN})")
_MK_TEAM: Final = re.compile(rf"@({_LOGIN})/([A-Za-z0-9_.-]+)")
_MK_EMAIL_LOCAL: Final = re.compile(r"[A-Za-z0-9._%+-]+")
_MK_DOMAIN_LABEL: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?")
_MK_DAY: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


@dataclass(frozen=True, slots=True)
class AreaSpec:
    """What an `AREA.yaml` says: the area, its title, its reviewers in file order, a description."""

    name: str
    title: str
    reviewers: tuple[str, ...]
    description: str | None


@dataclass(frozen=True, slots=True)
class RetiredEntry:
    """One plugin that was retired, when, why, and what took its place (if anything)."""

    name: str
    retired_at: date
    reason: str
    replaced_by: str | None


# --- the owner token --------------------------------------------------------------------------


def _is_email(token: str) -> bool:
    local, at, domain = token.partition("@")
    if not at or "@" in domain or _MK_EMAIL_LOCAL.fullmatch(local) is None:
        return False
    labels = domain.split(".")
    return len(labels) >= MIN_DOMAIN_LABELS and all(
        len(label) <= MAX_DOMAIN_LABEL_CHARS and _MK_DOMAIN_LABEL.fullmatch(label) is not None
        for label in labels
    )


def _handle_kind(token: str) -> OwnerKind | None:
    user = _MK_USER.fullmatch(token)
    if user is not None:
        return "user" if len(user.group(1)) <= MAX_LOGIN_CHARS else None
    team = _MK_TEAM.fullmatch(token)
    if team is None:
        return None
    login, slug = team.groups()
    fits = len(login) <= MAX_LOGIN_CHARS and len(slug) <= MAX_SLUG_CHARS
    return "team" if fits else None


def _classify(token: str) -> OwnerKind | None:
    if not token or len(token) > MAX_EMAIL_CHARS:
        return None
    if token.startswith("@"):
        return _handle_kind(token)
    return "email" if _is_email(token) else None


def is_owner_token(token: str) -> bool:
    """True when the text is exactly one `@user`, `@org/team` or plain e-mail token."""
    return _classify(token) is not None


def owner_kind(token: str) -> OwnerKind:
    """Which of the three forms a valid owner token is; a text that is none of them is refused."""
    kind = _classify(token)
    if kind is None:
        raise ConfigError("the text is not an owner token")
    return kind


# --- reading a file ---------------------------------------------------------------------------


def _refusal(source: str, message: str) -> ConfigError:
    return ConfigError(f"{source}: {message}")


def _shown(key: object) -> str:
    # redacted on both sides: an unprintable character can stand before or inside a token
    printable = "".join(char for char in redact_text(str(key)) if char.isprintable())
    return redact_text(printable)[:MAX_SHOWN_KEY_CHARS]


def _load(text: str, source: str) -> Mapping[str, object]:
    too_long = len(text) > MAX_TEXT_BYTES or (
        len(text.encode("utf-8", "surrogatepass")) > MAX_TEXT_BYTES
    )
    if too_long:
        raise _refusal(source, f"the file is longer than {MAX_TEXT_BYTES} bytes")
    loaded = load_mapping(text)
    if loaded.problem is not None:
        problem = loaded.problem
        raise _refusal(source, f"{problem.message} (line {problem.line}, column {problem.col})")
    return loaded.mapping or {}


def _check_schema(mapping: Mapping[str, object], source: str, expected: str) -> None:
    if "schema" not in mapping:
        raise _refusal(source, "missing key 'schema'")
    if mapping["schema"] != expected:
        raise _refusal(source, f"key 'schema' must be '{expected}'")


def _check_keys(
    mapping: Mapping[str, object],
    source: str,
    required: tuple[str, ...],
    optional: tuple[str, ...],
) -> None:
    for key in required:
        if key not in mapping:
            raise _refusal(source, f"missing key '{key}'")
    for key in mapping:
        if key not in required and key not in optional:
            raise _refusal(source, f"unknown key '{_shown(key)}'")


def _text(
    mapping: Mapping[str, object], source: str, key: str, max_chars: int, min_chars: int = 1
) -> str:
    value = mapping[key]
    if not isinstance(value, str):
        raise _refusal(source, f"key '{key}' must be text")
    if not min_chars <= len(value) <= max_chars:
        raise _refusal(source, f"key '{key}' must be {min_chars}-{max_chars} characters long")
    return value


def _kebab(mapping: Mapping[str, object], source: str, key: str, max_chars: int) -> str:
    value = _text(mapping, source, key, max_chars)
    if _MK_KEBAB.fullmatch(value) is None:
        raise _refusal(source, f"key '{key}' must be kebab-case (a-z, 0-9, single hyphens)")
    return value


# --- AREA.yaml --------------------------------------------------------------------------------


def _reviewers(value: object) -> tuple[str, ...]:
    if not isinstance(value, tuple) or not all(isinstance(item, str) for item in value):
        raise _refusal(AREA_FILE, "key 'reviewers' must be a list of text values")
    tokens = tuple(str(item) for item in value)
    if not MIN_REVIEWERS <= len(tokens) <= MAX_REVIEWERS:
        raise _refusal(
            AREA_FILE, f"key 'reviewers' must hold {MIN_REVIEWERS}-{MAX_REVIEWERS} entries"
        )
    for position, token in enumerate(tokens):
        if not is_owner_token(token):
            raise _refusal(AREA_FILE, f"key 'reviewers' entry {position} is not an owner token")
    if len({token.casefold() for token in tokens}) != len(tokens):
        raise _refusal(AREA_FILE, "key 'reviewers' names the same owner twice")
    kinds = Counter(owner_kind(token) for token in tokens)
    if kinds["team"] < MIN_TEAMS and kinds["user"] < MIN_USERS:
        raise _refusal(
            AREA_FILE, f"key 'reviewers' needs at least {MIN_TEAMS} team or {MIN_USERS} users"
        )
    return tokens


def parse_area(text: str, *, directory_name: str) -> AreaSpec:
    """Read an `AREA.yaml`; `directory_name` is the folder it sits in and must equal `name`."""
    mapping = _load(text, AREA_FILE)
    _check_schema(mapping, AREA_FILE, AREA_SCHEMA)
    _check_keys(mapping, AREA_FILE, ("schema", "name", "title", "reviewers"), ("description",))
    name = _kebab(mapping, AREA_FILE, "name", MAX_AREA_NAME_CHARS)
    if name != directory_name:
        raise _refusal(AREA_FILE, "key 'name' must equal the name of its folder")
    title = _text(mapping, AREA_FILE, "title", MAX_TITLE_CHARS)
    reviewers = _reviewers(mapping["reviewers"])
    description = (
        _text(mapping, AREA_FILE, "description", MAX_DESCRIPTION_CHARS, min_chars=0)
        if "description" in mapping
        else None
    )
    return AreaSpec(name=name, title=title, reviewers=reviewers, description=description)


# --- retired.yaml -----------------------------------------------------------------------------


def _parse_day(value: str) -> date | None:
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _day(mapping: Mapping[str, object], source: str) -> date:
    value = mapping["retired_at"]
    if isinstance(value, datetime):
        day = None
    elif isinstance(value, date):
        day = value
    elif isinstance(value, str) and _MK_DAY.fullmatch(value) is not None:
        day = _parse_day(value)
    else:
        day = None
    if day is None:
        raise _refusal(source, "key 'retired_at' must be a real date written YYYY-MM-DD")
    return day


def _entry(item: object, position: int) -> RetiredEntry:
    source = f"{RETIRED_FILE} entry {position}"
    if not isinstance(item, Mapping):
        raise _refusal(source, "an entry must be a mapping")
    _check_keys(item, source, ("name", "retired_at", "reason"), ("replaced_by",))
    return RetiredEntry(
        name=_kebab(item, source, "name", MAX_PLUGIN_NAME_CHARS),
        retired_at=_day(item, source),
        reason=_text(item, source, "reason", MAX_REASON_CHARS),
        replaced_by=(
            _kebab(item, source, "replaced_by", MAX_PLUGIN_NAME_CHARS)
            if "replaced_by" in item
            else None
        ),
    )


def parse_retired(text: str) -> tuple[RetiredEntry, ...]:
    """Read a `retired.yaml`: its entries in file order, every plugin name at most once."""
    mapping = _load(text, RETIRED_FILE)
    _check_schema(mapping, RETIRED_FILE, RETIRED_SCHEMA)
    _check_keys(mapping, RETIRED_FILE, ("schema", "retired"), ())
    items = mapping["retired"]
    if not isinstance(items, tuple):
        raise _refusal(RETIRED_FILE, "key 'retired' must be a list")
    entries = tuple(_entry(item, position) for position, item in enumerate(items))
    seen: set[str] = set()
    for position, entry in enumerate(entries):
        if entry.name in seen:
            raise _refusal(
                f"{RETIRED_FILE} entry {position}", "key 'name' repeats an earlier entry"
            )
        seen.add(entry.name)
    return entries
