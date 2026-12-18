"""The capability table (spec 3.2) pinned row by row and field by field.

The adapters and the degrade policy both read `CAPABILITIES`, so a dropped row or a flipped flag
changes what gets installed where. The expected table below is a second, independent copy of the
spec matrix: editing the source table without editing this one fails here, on purpose.
"""

import dataclasses
from typing import Any, Final, cast, get_args

import pytest

from tests.install.support import fixtures
from yakiire.install import capabilities
from yakiire.install.capabilities import (
    CAPABILITIES,
    CapabilitySet,
    DisableInvocation,
    ListingCap,
    NativePlugin,
    capabilities_for,
)
from yakiire.install.seam import AgentId, InstallMode, ReloadKind

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

FIELDS: Final = (
    "agent",
    "reads_agents_skills",
    "reads_claude_skills",
    "native_plugin",
    "install_modes",
    "disable_model_invocation",
    "honours_claude_frontmatter",
    "listing_cap",
    "reload",
    "detect_binaries",
)

EXPECTED: Final[dict[str, dict[str, Any]]] = {
    "claude-code": {
        "agent": "claude-code",
        "reads_agents_skills": False,
        "reads_claude_skills": True,
        "native_plugin": "cli",
        "install_modes": ("native", "symlink"),
        "disable_model_invocation": "native",
        "honours_claude_frontmatter": True,
        "listing_cap": "percent-of-window",
        "reload": "new-session",
        "detect_binaries": ("claude",),
    },
    "codex": {
        "agent": "codex",
        "reads_agents_skills": True,
        "reads_claude_skills": False,
        "native_plugin": "cli-opt-in",
        "install_modes": ("skills-dir",),
        "disable_model_invocation": "overlay",
        "honours_claude_frontmatter": False,
        "listing_cap": "codex-budget",
        "reload": "hot",
        "detect_binaries": ("codex",),
    },
    "opencode": {
        "agent": "opencode",
        "reads_agents_skills": True,
        "reads_claude_skills": True,
        "native_plugin": "none",
        "install_modes": ("skills-dir",),
        "disable_model_invocation": "v2-only",
        "honours_claude_frontmatter": False,
        "listing_cap": "none-found",
        "reload": "unverified",
        "detect_binaries": ("opencode",),
    },
    "cursor": {
        "agent": "cursor",
        "reads_agents_skills": True,
        "reads_claude_skills": True,
        "native_plugin": "none",
        "install_modes": ("skills-dir",),
        "disable_model_invocation": "native",
        "honours_claude_frontmatter": False,
        "listing_cap": "undocumented",
        "reload": "restart",
        "detect_binaries": ("cursor-agent", "agent"),
    },
    "gemini": {
        "agent": "gemini",
        "reads_agents_skills": True,
        "reads_claude_skills": False,
        "native_plugin": "none",
        "install_modes": ("skills-dir",),
        "disable_model_invocation": "none",
        "honours_claude_frontmatter": False,
        "listing_cap": "none-found",
        "reload": "skills-reload",
        "detect_binaries": ("gemini",),
    },
}


def row_of(agent: str) -> CapabilitySet:
    return CAPABILITIES[cast(AgentId, agent)]


def row_values(agent: str) -> dict[str, Any]:
    row = row_of(agent)
    return {field.name: getattr(row, field.name) for field in dataclasses.fields(row)}


def test_the_table_holds_exactly_the_five_agents_in_the_pinned_order() -> None:
    assert tuple(CAPABILITIES) == ("claude-code", "codex", "opencode", "cursor", "gemini")
    assert set(CAPABILITIES) == set(get_args(AgentId))


def test_a_capability_set_has_exactly_the_pinned_fields() -> None:
    assert tuple(field.name for field in dataclasses.fields(capabilities.CapabilitySet)) == FIELDS


@pytest.mark.parametrize("agent", sorted(EXPECTED))
def test_each_row_holds_exactly_its_pinned_values(agent: str) -> None:
    assert row_values(agent) == EXPECTED[agent]


@pytest.mark.parametrize("agent", sorted(EXPECTED))
@pytest.mark.parametrize("field", FIELDS)
def test_each_field_of_each_row_is_pinned_on_its_own(agent: str, field: str) -> None:
    assert getattr(row_of(agent), field) == EXPECTED[agent][field]


def test_every_row_is_filed_under_its_own_agent() -> None:
    assert {key: row.agent for key, row in CAPABILITIES.items()} == {
        key: key for key in CAPABILITIES
    }


@pytest.mark.parametrize("agent", sorted(EXPECTED))
def test_capabilities_for_returns_the_row_of_the_table(agent: str) -> None:
    assert capabilities_for(cast(AgentId, agent)) is row_of(agent)


def test_only_claude_code_has_a_native_mode_a_symlink_mode_and_the_claude_frontmatter() -> None:
    assert {a for a, row in CAPABILITIES.items() if "native" in row.install_modes} == {
        "claude-code"
    }
    assert {a for a, row in CAPABILITIES.items() if "symlink" in row.install_modes} == {
        "claude-code"
    }
    assert {a for a, row in CAPABILITIES.items() if row.honours_claude_frontmatter} == {
        "claude-code"
    }


def test_codex_and_gemini_do_not_read_the_claude_skills_folder() -> None:
    assert {a for a, row in CAPABILITIES.items() if not row.reads_claude_skills} == {
        "codex",
        "gemini",
    }
    assert {a for a, row in CAPABILITIES.items() if not row.reads_agents_skills} == {"claude-code"}


def test_every_row_uses_only_the_values_the_seam_and_the_table_allow() -> None:
    modes = set(get_args(InstallMode))
    for row in CAPABILITIES.values():
        assert row.install_modes
        assert set(row.install_modes) <= modes
        assert len(set(row.install_modes)) == len(row.install_modes)
        assert row.reload in get_args(ReloadKind)
        assert row.native_plugin in get_args(NativePlugin)
        assert row.disable_model_invocation in get_args(DisableInvocation)
        assert row.listing_cap in get_args(ListingCap)
        assert row.detect_binaries
        assert all(name and name == name.strip() for name in row.detect_binaries)


def test_the_table_and_its_rows_cannot_be_changed() -> None:
    table = cast(Any, CAPABILITIES)
    with pytest.raises(TypeError):
        table["gemini"] = row_of("codex")
    with pytest.raises(TypeError):
        del table["codex"]
    attribute = "reads_claude_skills"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(row_of("codex"), attribute, True)
