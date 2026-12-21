"""The marketplace config as plain JSON data, and its SHA-256 (OD-W2-30).

`config_to_dict` turns a parsed `MarketConfig` into plain JSON types: records become mappings,
tuples become lists, enums become their value, and every key is spelled the way the file spells
it (`always-on`, not `always_on`), so the text of `json.dumps(config_to_dict(cfg))` is a valid
`yakiire.market.yaml` that `parse_config` reads back into an equal config. Every default is
filled in, because the parsed config holds no unset keys. The always-on gates are written as the
tier wrote them, not as the effective view: a key the tier leaves to the core tier is left out.

`config_sha256` is the digest of the canonical JSON of that mapping. It is taken over the PARSED
config, never the file bytes, so comments, key order and a key spelled out at its default value
change nothing, and any other change to a value does. The result is 64 lowercase hex characters
with no `sha256:` prefix; the prefix is added only where a file is written.
"""

import dataclasses
from enum import Enum
from typing import Any, Final, cast

from yakiire.core.canonical_json import canonical_sha256
from yakiire.market.config_model import AlwaysOnGates, MarketConfig

__all__ = ["config_sha256", "config_to_dict"]

# A field whose Python name cannot hold the hyphen of its key in the file.
_MK_KEY_NAMES: Final = {"always_on": "always-on"}


def _plain(value: object) -> object:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        plain: dict[str, object] = {}
        for field in dataclasses.fields(value):
            member = getattr(value, field.name)
            if member is None and isinstance(value, AlwaysOnGates):
                continue  # an unset override: the key is left out, and the core value applies
            plain[_MK_KEY_NAMES.get(field.name, field.name)] = _plain(member)
        return plain
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    if isinstance(value, Enum):
        return _plain(value.value)
    return value


def config_to_dict(cfg: MarketConfig) -> dict[str, Any]:
    """The config as plain JSON types, with every default filled in."""
    return cast(dict[str, Any], _plain(cfg))


def config_sha256(cfg: MarketConfig) -> str:
    """The SHA-256 of the canonical JSON of the parsed config: 64 lowercase hex, no prefix."""
    return canonical_sha256(config_to_dict(cfg))
