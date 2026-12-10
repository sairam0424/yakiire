"""The typed schema of `$YAKIIRE_HOME/config.yaml` (OD-X2, OD12, OD18): pure, standard library only.

`settings_from_mapping` turns the mapping that `strictyaml.load_mapping` returns into a `Settings`,
or raises one `SettingsError`. It reads no file and checks nothing outside the mapping it is given;
the file, its size and who may write it belong to the loader that sits on top of it.

The schema is the one of BUILD-SPEC 3.1 and EDITOR-X17. `scanner` and `discover` are typed:
`scanner.approve_without_tty`, `scanner.skillspector.enabled`, `scanner.skillspector.osv_ack` and
`discover.peer.enabled` are switches that default to false, and `discover.servers` is the list of
the `find search --server` URLs that are allowed, empty by default. `papercuts`, `signals` and
`ablate` are passed through as read-only mappings that their modules read themselves.

It fails closed (OD12). A switch is a boolean: `true` and `false`, and the `True`, `TRUE`, `False`
and `FALSE` that the YAML 1.2 core schema also reads as booleans, and no other spelling. YAML 1.2
reads `yes`, `on` and `"false"` as text, and taking those for a boolean would let a typo switch
off a gate or give consent to send dependency names to api.osv.dev (D-S12-11). An unknown key is
refused wherever it
sits in `scanner` and `discover` (the specification names only top-level keys, so the nested check
is an addition of this plan), `trace` and `route` are refused until their owner question (OD-X2)
is answered, and each entry of `discover.servers` must be an `http://` or `https://` URL that
names a host and has no user name, fragment, space or control character (D-S04-28, "checked when
the config loads"). A refused key can be accepted later without breaking anyone; the reverse
cannot.

The first problem found is the one raised, in a fixed order, so that the same file always gives the
same message: the unknown top-level keys, then the sections in the order of `Settings`, and inside
a section its unknown keys, then its values in the order of its fields. A message is
`<dotted key>: <reason>`. It names the key (escaped and cut to a short length, since the file can
put anything there) and the kind of value that was expected and found, and never the value itself.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from types import MappingProxyType
from typing import Final
from urllib.parse import urlsplit

from yakiire.core.errors import ConfigError
from yakiire.core.strictyaml import freeze_mapping
from yakiire.core.terminal import printable

_NOT_YET: Final = frozenset({"trace", "route"})  # OD12: refused until OD-X2 is answered
_NO_KEYS: Final[Mapping[str, object]] = MappingProxyType({})
_SERVER_PREFIXES: Final = ("http://", "https://")
_SERVER_RULE: Final = (
    "an http:// or https:// URL with a host, "
    "without user name, fragment, space or control character"
)
_MAX_SHOWN_CHARS: Final = 60  # a key longer than this is cut, then marked
_CUT_MARK: Final = "..."


def _empty_mapping() -> Mapping[str, object]:
    return MappingProxyType({})


@dataclass(frozen=True, slots=True)
class PeerSettings:
    """`discover.peer`: D-S04-14, peers are off unless the file turns them on."""

    enabled: bool = False


@dataclass(frozen=True, slots=True)
class DiscoverSettings:
    """`discover:`. `servers` are the URLs `find search --server` may use (D-S04-28), in order."""

    peer: PeerSettings = field(default_factory=PeerSettings)
    servers: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SkillSpectorSettings:
    """`scanner.skillspector` (D-S12-11): it runs only when both are true, since it sends the
    names of the dependencies to api.osv.dev."""

    enabled: bool = False
    osv_ack: bool = False


@dataclass(frozen=True, slots=True)
class ScannerSettings:
    """`scanner:`. A project file cannot set these (D-S12-11): only the home file is read."""

    approve_without_tty: bool = False
    skillspector: SkillSpectorSettings = field(default_factory=SkillSpectorSettings)


@dataclass(frozen=True, slots=True)
class Settings:
    """Every setting of the file, with the defaults of the specification for what it leaves out.

    The sections come in the order in which problems are looked for. A mapping given for
    `papercuts`, `signals` or `ablate` is copied and frozen all the way down, so the values are
    read-only whoever built them. Two settings are equal when their values are.
    """

    discover: DiscoverSettings = field(default_factory=DiscoverSettings)
    papercuts: Mapping[str, object] = field(default_factory=_empty_mapping)
    signals: Mapping[str, object] = field(default_factory=_empty_mapping)
    scanner: ScannerSettings = field(default_factory=ScannerSettings)
    ablate: Mapping[str, object] = field(default_factory=_empty_mapping)

    def __post_init__(self) -> None:
        object.__setattr__(self, "papercuts", freeze_mapping(self.papercuts))
        object.__setattr__(self, "signals", freeze_mapping(self.signals))
        object.__setattr__(self, "ablate", freeze_mapping(self.ablate))


class SettingsError(ConfigError):
    """A setting that cannot be used (exit code 2, like every configuration error).

    `key` is the dotted name as it is shown (escaped and cut) and `reason` is what was wrong with
    it; the message is `<key>: <reason>`. Neither holds the value that was refused.
    """

    def __init__(self, key: str, reason: str) -> None:
        super().__init__(key, reason)
        self.key = key
        self.reason = reason

    def __str__(self) -> str:
        return f"{self.key}: {self.reason}"


def settings_from_mapping(raw: Mapping[str, object]) -> Settings:
    """The settings in `raw` (the mapping of a `config.yaml`), or one `SettingsError`.

    `raw` is not changed and nothing in the result is shared with it. It must not contain itself,
    which a mapping loaded from YAML cannot (aliases are refused before anything is loaded).
    """
    _refuse_unknown_keys(raw, _names(Settings), "")
    return Settings(  # the arguments are evaluated in order: the order of the sections
        discover=_discover(raw),
        papercuts=_free_form(raw, "papercuts"),
        signals=_free_form(raw, "signals"),
        scanner=_scanner(raw),
        ablate=_free_form(raw, "ablate"),
    )


def _discover(raw: Mapping[str, object]) -> DiscoverSettings:
    section = _section(raw, "discover", "discover")
    _refuse_unknown_keys(section, _names(DiscoverSettings), "discover")
    return DiscoverSettings(peer=_peer(section), servers=_servers(section))


def _peer(parent: Mapping[str, object]) -> PeerSettings:
    path = "discover.peer"
    section = _section(parent, "peer", path)
    _refuse_unknown_keys(section, _names(PeerSettings), path)
    return PeerSettings(enabled=_switch(section, "enabled", path, PeerSettings().enabled))


def _scanner(raw: Mapping[str, object]) -> ScannerSettings:
    section = _section(raw, "scanner", "scanner")
    _refuse_unknown_keys(section, _names(ScannerSettings), "scanner")
    default = ScannerSettings()
    return ScannerSettings(
        approve_without_tty=_switch(
            section, "approve_without_tty", "scanner", default.approve_without_tty
        ),
        skillspector=_skillspector(section),
    )


def _skillspector(parent: Mapping[str, object]) -> SkillSpectorSettings:
    path = "scanner.skillspector"
    section = _section(parent, "skillspector", path)
    _refuse_unknown_keys(section, _names(SkillSpectorSettings), path)
    default = SkillSpectorSettings()
    return SkillSpectorSettings(
        enabled=_switch(section, "enabled", path, default.enabled),
        osv_ack=_switch(section, "osv_ack", path, default.osv_ack),
    )


def _servers(section: Mapping[str, object]) -> tuple[str, ...]:
    if "servers" not in section:
        return DiscoverSettings().servers
    value = section["servers"]
    if not isinstance(value, list | tuple):
        raise SettingsError("discover.servers", f"expected a list of text, got {_kind(value)}")
    servers: list[str] = []
    for index, entry in enumerate(value):
        if not isinstance(entry, str) or not _is_server_url(entry):
            raise SettingsError(f"discover.servers[{index}]", f"expected {_SERVER_RULE}")
        servers.append(entry)
    return tuple(servers)


def _free_form(raw: Mapping[str, object], name: str) -> Mapping[str, object]:
    """A section that its module reads: a mapping with text keys, otherwise left as it is."""
    section = _section(raw, name, name)
    for key in section:
        if not isinstance(key, str):
            raise SettingsError(_join(name, _shown(key)), "a key must be text")
    return section


def _section(parent: Mapping[str, object], name: str, path: str) -> Mapping[str, object]:
    """The mapping under `name`, no keys at all when `name` is absent, a refusal for anything
    else (a section written as `scanner:` with nothing under it is `null`, and refused)."""
    if name not in parent:
        return _NO_KEYS
    value = parent[name]
    if not isinstance(value, Mapping):
        raise SettingsError(path, f"expected a mapping, got {_kind(value)}")
    return value


def _switch(section: Mapping[str, object], name: str, path: str, default: bool) -> bool:
    """`default` when `name` is absent; else the value, which must already be a boolean."""
    if name not in section:
        return default
    value = section[name]
    if isinstance(value, bool):
        return value
    raise SettingsError(_join(path, name), f"expected true or false, got {_kind(value)}")


def _refuse_unknown_keys(
    section: Mapping[str, object], allowed: tuple[str, ...], path: str
) -> None:
    """Refuse the first key of `section` that is not in `allowed` (a top-level `trace` or `route`
    gets its own reason, since it is expected one day)."""
    for key in section:
        if key in allowed:
            continue
        shown = _join(path, _shown(key))
        if not path and key in _NOT_YET:
            raise SettingsError(shown, "not supported in this version")
        raise SettingsError(shown, f"unknown key; the keys here are {', '.join(allowed)}")


def _names(schema: type) -> tuple[str, ...]:
    return tuple(each.name for each in fields(schema))


def _is_server_url(text: str) -> bool:
    """D-S04-28: `http` or `https`, a host, and no user name, fragment, space or control
    character. A port must be a number above zero. The text is not changed (a URL has to equal an
    entry to be used), so the scheme is the lower-case one."""
    if not text.startswith(_SERVER_PREFIXES) or "#" in text:
        return False
    if any(char.isspace() or not char.isprintable() for char in text):
        return False
    try:
        parts = urlsplit(text)
        port = parts.port  # raises for a port that is not a number from 0 to 65535
    except ValueError:
        return False
    return bool(parts.hostname) and "@" not in parts.netloc and port != 0


def _kind(value: object) -> str:
    """What `value` is, in the words of the file, for a message (never the value itself)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true or false"
    if isinstance(value, int | float):
        return "a number"
    if isinstance(value, str):
        return "text"
    if isinstance(value, Mapping):
        return "a mapping"
    if isinstance(value, list | tuple):
        return "a list"
    if isinstance(value, set | frozenset):
        return "a set"
    return "another kind of value"


def _shown(key: object) -> str:
    """A key for a message: cut to a short length first, then every control character escaped."""
    text = key if isinstance(key, str) else str(key)
    if len(text) > _MAX_SHOWN_CHARS:
        text = text[:_MAX_SHOWN_CHARS] + _CUT_MARK
    return printable(text)


def _join(path: str, name: str) -> str:
    return f"{path}.{name}" if path else name
