"""Valid `PluginRecord` and `SkillRecord` values for tests that need a record, not a discovery.

`make_record(**overrides)` has all 19 fields of `PluginRecord` set to values a check can read
(a core plugin `demo` at version 1.0.0 with one skill); an override replaces a field by name and
an unknown name is a `TypeError`, like a wrong field of the record itself. `make_skill` does the
same for `SkillRecord`. Nothing here reads a file or runs a program.
"""

from dataclasses import replace
from typing import Final

from yakiire.market.models import PluginRecord, SkillRecord, Tier

HASH_PREFIX: Final = "sha256:"
HEX_DIGITS: Final = 64
PLUGIN_HASH: Final = HASH_PREFIX + "a" * HEX_DIGITS
SKILL_HASH: Final = HASH_PREFIX + "b" * HEX_DIGITS


def make_skill(**overrides: object) -> SkillRecord:
    """A valid skill record `demo-skill` of the plugin `demo`, with the given fields replaced."""
    base = SkillRecord(
        name="demo-skill",
        qualified="demo:demo-skill",
        path="plugins/core/demo/skills/demo-skill",
        description="Demo skill",
        when_to_use=None,
        lines=12,
        has_scripts=False,
        content_hash=SKILL_HASH,
        listing_chars=40,
    )
    return replace(base, **overrides)


def make_record(**overrides: object) -> PluginRecord:
    """A valid plugin record `demo` of the core tier, with the given fields replaced."""
    base = PluginRecord(
        name="demo",
        dir_name="demo",
        version="1.0.0",
        tier=Tier.CORE,
        area=None,
        path="plugins/core/demo",
        description="Demo plugin",
        license="Apache-2.0",
        maintainers=(),
        dependencies=(),
        content_hash=PLUGIN_HASH,
        tag="demo--v1.0.0",
        has_scripts=False,
        code_components=(),
        listing_chars=40,
        skills=(make_skill(),),
        symlinks=(),
        special=(),
        issues=(),
    )
    return replace(base, **overrides)
