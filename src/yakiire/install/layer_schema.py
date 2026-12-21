"""The shape of one config layer file (spec 4.2): which keys each layer accepts, and the typed doc.

A layer file is untrusted (a repo file comes from a clone), so every key is checked against the
allowlist of its layer before any value is read. Three refusals are told apart because the owner
fixes them differently: a key that removes things (`exclude`, `remove`, `disable`, `deny`) is
`E_CONFIG_REMOVAL_KEY` in every layer (the merge only adds), a key some other layer may carry is
`E_CONFIG_FORBIDDEN_KEY` (a repo file may not set `mcp` or `marketplace`: that is how a clone would
redirect the gateway token), and a key nobody knows is `E_CONFIG_UNKNOWN_KEY`. The same refusal
covers `marketplace.max_tier` (the cap on a marketplace's declared tier, D-4) in every layer
but the local one: the company file is read from the marketplace copy, so a cap there would be
the marketplace's own word about itself. `x-*` keys are extensions: they are accepted at the top
level only and their values are never looked at. Every other refusal (a wrong type, a bad name, an
unknown agent) is `E_CONFIG_PARSE`.

Nothing here reads a file or the environment. A message names the layer and, for a key, the key
(shown with control characters escaped and cut short); it never repeats a value or a piece of the
source. A name that ends up in a path is checked against `LAYER_NAME_RE` here, so `../x` cannot
get past.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final, Literal

from yakiire.core.strictyaml import load_mapping
from yakiire.core.terminal import printable
from yakiire.install.errors import InstallError, install_error
from yakiire.install.seam import AGENT_IDS, AgentId, ItemKind, ItemRequest
from yakiire.install.tiers import TIER_ORDER

FileLayerKind = Literal["company", "persona", "group", "repo", "dir", "user", "local"]
LayerKind = Literal["company", "persona", "group", "repo", "dir", "user", "local", "env"]

LAYER_VERSION: Final = 1
MIN_SYNC_MINUTES: Final = 15
MAX_LIST_ENTRIES: Final = 500
MAX_SHOWN_CHARS: Final = 64
MAX_URL_CHARS: Final = 2048
MAX_PATH_CHARS: Final = 4096
MAX_DESCRIPTION_CHARS: Final = 200
EXTENSION_PREFIX: Final = "x-"

LAYER_NAME_RE: Final = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$")
VERSION_RE: Final = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$")
ENV_NAME_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_UNSAFE_TEXT_RE: Final = re.compile(r"[\s\x00-\x1f\x7f]")
_CONTROL_RE: Final = re.compile(r"[\x00-\x1f\x7f]")

REMOVAL_KEYS: Final = frozenset({"exclude", "remove", "disable", "deny"})
_ITEM_KEYS: Final = frozenset({"version", "agents", "plugins", "skills"})
_FILE_KEYS: Final = _ITEM_KEYS | {"description"}
_PROJECT_KEYS: Final = _ITEM_KEYS | {"group", "personas"}
LAYER_KEYS: Final[Mapping[FileLayerKind, frozenset[str]]] = MappingProxyType(
    {
        "company": _ITEM_KEYS | {"personas", "marketplace", "sync", "mcp"},
        "persona": _FILE_KEYS,
        "group": _FILE_KEYS,
        "repo": _PROJECT_KEYS,
        "dir": _PROJECT_KEYS,
        "user": _PROJECT_KEYS | {"sync"},
        "local": _PROJECT_KEYS | {"marketplace", "sync"},
    }
)
KNOWN_KEYS: Final = frozenset().union(*LAYER_KEYS.values())
_ENTRY_KEYS: Final = frozenset({"name", "marketplace", "version", "agents"})
_MARKETPLACE_KEYS: Final = frozenset({"name", "url", "ref", "max_tier"})
_SYNC_KEYS: Final = frozenset({"interval_minutes", "auto_update"})
_MCP_KEYS: Final = frozenset({"gateway_url", "token_env", "token_file", "allow_direct"})


def _no_fields() -> Mapping[str, object]:
    return MappingProxyType({})


@dataclass(frozen=True, slots=True)
class LayerDoc:
    """One validated layer: what it asks for, tagged with the `ref` that `declared_by` shows.

    `scope_dir` is the folder that holds the declaring `.yakiire/` (repo, dir and local layers),
    else None. `marketplace`, `sync` and `mcp` hold only the fields the layer set (a field set to
    null is kept as None), so the merge can take them last-wins field by field.
    """

    kind: LayerKind
    ref: str
    scope_dir: Path | None = None
    description: str | None = None
    group: str | None = None
    personas: tuple[str, ...] = ()
    agents: tuple[AgentId, ...] = ()
    plugins: tuple[ItemRequest, ...] = ()
    skills: tuple[ItemRequest, ...] = ()
    marketplace: Mapping[str, object] = field(default_factory=_no_fields)
    sync: Mapping[str, object] = field(default_factory=_no_fields)
    mcp: Mapping[str, object] = field(default_factory=_no_fields)


def fail(code: str, ref: str, message: str, **details: object) -> InstallError:
    """The installer error `code` for layer `ref`; the message never carries source text."""
    shown = printable(ref)
    return install_error(code, f"{shown}: {message}", {"layer": shown, **details})


def shown_key(key: object) -> str:
    """A key as it may be printed: control characters escaped, cut at `MAX_SHOWN_CHARS`."""
    text = printable(str(key))
    return text if len(text) <= MAX_SHOWN_CHARS else f"{text[:MAX_SHOWN_CHARS]}..."


def parse_layer_text(
    text: str, kind: FileLayerKind, ref: str, scope_dir: Path | None = None
) -> LayerDoc:
    """The layer in `text` (strict YAML 1.2), validated for `kind`; E_CONFIG_* when it is not."""
    loaded = load_mapping(text)
    if loaded.mapping is None or loaded.problem is not None:
        problem = loaded.problem
        if problem is None:
            raise fail("E_CONFIG_PARSE", ref, "the file cannot be read", reason="unreadable")
        where = f"line {problem.line}, column {problem.col}"
        raise fail(
            "E_CONFIG_PARSE",
            ref,
            f"{problem.message} ({where})",
            reason=problem.reason,
            line=problem.line,
            col=problem.col,
        )
    return validate_layer(loaded.mapping, kind, ref, scope_dir)


def validate_layer(
    mapping: Mapping[str, object], kind: FileLayerKind, ref: str, scope_dir: Path | None = None
) -> LayerDoc:
    """Check `mapping` against the allowlist of `kind` and read its values into a `LayerDoc`."""
    _check_top_level_keys(mapping, kind, ref)
    if "version" not in mapping:
        raise fail("E_CONFIG_PARSE", ref, "version is required", reason="no_version")
    version = mapping["version"]
    if type(version) is not int or version != LAYER_VERSION:
        raise fail("E_CONFIG_PARSE", ref, f"version must be {LAYER_VERSION}", reason="version")
    return LayerDoc(
        kind=kind,
        ref=ref,
        scope_dir=scope_dir,
        description=_description(mapping.get("description"), ref),
        group=_name_or_none(mapping.get("group"), ref, "group"),
        personas=_names(mapping.get("personas"), ref, "personas"),
        agents=_agents(mapping.get("agents"), ref, "agents"),
        plugins=_entries(mapping.get("plugins"), "plugin", ref, "plugins"),
        skills=_entries(mapping.get("skills"), "skill", ref, "skills"),
        marketplace=_marketplace(mapping.get("marketplace"), ref, kind),
        sync=_sync(mapping.get("sync"), ref),
        mcp=_mcp(mapping.get("mcp"), ref),
    )


def _check_top_level_keys(mapping: Mapping[str, object], kind: FileLayerKind, ref: str) -> None:
    for key in mapping:
        if key in REMOVAL_KEYS:
            raise _removal(ref, key)
    allowed = LAYER_KEYS[kind]
    for key in mapping:
        if key.startswith(EXTENSION_PREFIX) and len(key) > len(EXTENSION_PREFIX):
            continue
        if key not in KNOWN_KEYS:
            raise fail(
                "E_CONFIG_UNKNOWN_KEY", ref, f"unknown key {shown_key(key)!r}", key=shown_key(key)
            )
        if key not in allowed:
            raise fail(
                "E_CONFIG_FORBIDDEN_KEY",
                ref,
                f"key {key!r} is not allowed in a {kind} layer",
                key=key,
                kind=kind,
            )


def _removal(ref: str, key: object) -> InstallError:
    return fail(
        "E_CONFIG_REMOVAL_KEY",
        ref,
        f"key {shown_key(key)!r} would remove things and no layer may: layers only add",
        key=shown_key(key),
    )


def _check_nested_keys(value: Mapping[object, object], allowed: frozenset[str], ref: str) -> None:
    for key in value:
        if key in REMOVAL_KEYS:
            raise _removal(ref, key)
    for key in value:
        if key not in allowed:
            raise fail(
                "E_CONFIG_UNKNOWN_KEY", ref, f"unknown key {shown_key(key)!r}", key=shown_key(key)
            )


def _bad(ref: str, key: str, why: str) -> InstallError:
    return fail("E_CONFIG_PARSE", ref, f"{key}: {why}", reason="value", key=key)


def _as_list(value: object, ref: str, key: str) -> Sequence[object]:
    if value is None:
        return ()
    if not isinstance(value, list | tuple):
        raise _bad(ref, key, "must be a list")
    if len(value) > MAX_LIST_ENTRIES:
        raise _bad(ref, key, f"has more than {MAX_LIST_ENTRIES} entries")
    return value


def _name(value: object, ref: str, key: str) -> str:
    if not isinstance(value, str) or LAYER_NAME_RE.fullmatch(value) is None:
        raise _bad(ref, key, "must be a lowercase name of letters, digits, '.', '_' and '-'")
    return value


def _name_or_none(value: object, ref: str, key: str) -> str | None:
    return None if value is None else _name(value, ref, key)


def _names(value: object, ref: str, key: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(_name(item, ref, key) for item in _as_list(value, ref, key)))


def _agent(value: object, ref: str, key: str) -> AgentId:
    for agent in AGENT_IDS:
        if agent == value:
            return agent
    raise _bad(ref, key, f"must name an agent of {', '.join(AGENT_IDS)}")


def _agents(value: object, ref: str, key: str) -> tuple[AgentId, ...]:
    return tuple(dict.fromkeys(_agent(item, ref, key) for item in _as_list(value, ref, key)))


def _description(value: object, ref: str) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or len(value) > MAX_DESCRIPTION_CHARS
        or _CONTROL_RE.search(value)
    ):
        raise _bad(ref, "description", "must be short single-line text")
    return value


def _entries(value: object, kind: ItemKind, ref: str, key: str) -> tuple[ItemRequest, ...]:
    return tuple(_entry(item, kind, ref, key) for item in _as_list(value, ref, key))


def _entry(item: object, kind: ItemKind, ref: str, key: str) -> ItemRequest:
    if isinstance(item, str):
        return ItemRequest(kind, _name(item, ref, key), declared_by=(ref,))
    if not isinstance(item, Mapping):
        raise _bad(ref, key, "each entry must be a name or a mapping with a name")
    _check_nested_keys(item, _ENTRY_KEYS, ref)
    if "name" not in item:
        raise _bad(ref, key, "an entry needs a name")
    agents = item.get("agents")
    if agents is not None and not _as_list(agents, ref, key):
        raise _bad(ref, key, "an entry's agents must not be empty")
    return ItemRequest(
        kind,
        _name(item["name"], ref, key),
        _name_or_none(item.get("marketplace"), ref, key),
        _version(item.get("version"), ref, key),
        None if agents is None else _agents(agents, ref, key),
        (ref,),
    )


def _version(value: object, ref: str, key: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or VERSION_RE.fullmatch(value) is None:
        raise _bad(ref, key, 'a version must be text (quote it), such as "1.2.0"')
    return value


def _block(value: object, allowed: frozenset[str], ref: str, key: str) -> Mapping[object, object]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise _bad(ref, key, "must be a mapping")
    _check_nested_keys(value, allowed, ref)
    return value


def _link(value: object, ref: str, key: str) -> str | None:
    """A URL or a ref: text without whitespace or control characters, not starting with '-'."""
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value
        or len(value) > MAX_URL_CHARS
        or value.startswith("-")
        or _UNSAFE_TEXT_RE.search(value)
    ):
        raise _bad(ref, key, "must be text without spaces or control characters, not '-...'")
    return value


def _max_tier(value: object, ref: str) -> str | None:
    """The cap on a marketplace's declared tier: one of `TIER_ORDER`, or null to clear it."""
    if value is None:
        return None
    if not isinstance(value, str) or value not in TIER_ORDER:
        raise _bad(ref, "marketplace.max_tier", f"must be one of {', '.join(TIER_ORDER)}")
    return value


def _marketplace(value: object, ref: str, kind: FileLayerKind) -> Mapping[str, object]:
    block = _block(value, _MARKETPLACE_KEYS, ref, "marketplace")
    if "max_tier" in block and kind != "local":
        # the company file comes from the marketplace copy, so a cap there is self-declared
        raise fail(
            "E_CONFIG_FORBIDDEN_KEY",
            ref,
            f"key 'marketplace.max_tier' is not allowed in a {kind} layer: only the local layer"
            " may cap a marketplace",
            key="marketplace.max_tier",
            kind=kind,
        )
    found: dict[str, object] = {}
    if "name" in block:
        found["name"] = _name(block["name"], ref, "marketplace.name")
    for field_name in ("url", "ref"):
        if field_name in block:
            found[field_name] = _link(block[field_name], ref, f"marketplace.{field_name}")
    if "max_tier" in block:
        found["max_tier"] = _max_tier(block["max_tier"], ref)
    return MappingProxyType(found)


def _sync(value: object, ref: str) -> Mapping[str, object]:
    block = _block(value, _SYNC_KEYS, ref, "sync")
    found: dict[str, object] = {}
    if "interval_minutes" in block:
        minutes = block["interval_minutes"]
        if type(minutes) is not int or minutes < MIN_SYNC_MINUTES:
            raise _bad(ref, "sync.interval_minutes", "must be a whole number, at least 15")
        found["interval_minutes"] = minutes
    if "auto_update" in block:
        if type(block["auto_update"]) is not bool:
            raise _bad(ref, "sync.auto_update", "must be true or false")
        found["auto_update"] = block["auto_update"]
    return MappingProxyType(found)


def _mcp(value: object, ref: str) -> Mapping[str, object]:
    block = _block(value, _MCP_KEYS, ref, "mcp")
    found: dict[str, object] = {}
    if "gateway_url" in block:
        found["gateway_url"] = _link(block["gateway_url"], ref, "mcp.gateway_url")
    if "token_env" in block:
        token_env = block["token_env"]
        if token_env is not None and (
            not isinstance(token_env, str) or ENV_NAME_RE.fullmatch(token_env) is None
        ):
            raise _bad(ref, "mcp.token_env", "must be an environment variable name")
        found["token_env"] = token_env
    if "token_file" in block:
        token_file = block["token_file"]
        if token_file is not None and (
            not isinstance(token_file, str)
            or not token_file
            or len(token_file) > MAX_PATH_CHARS
            or _CONTROL_RE.search(token_file)
        ):
            raise _bad(ref, "mcp.token_file", "must be a file path")
        found["token_file"] = token_file
    if "allow_direct" in block:
        if type(block["allow_direct"]) is not bool:
            raise _bad(ref, "mcp.allow_direct", "must be true or false")
        found["allow_direct"] = block["allow_direct"]
    return MappingProxyType(found)
