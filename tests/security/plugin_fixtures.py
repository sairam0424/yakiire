"""The plugin fixtures P01 to P05 (the plan's fixtures_and_tests; S12 6.2 has only F01 to F20).

Built in code, like the F fixtures, and never committed. A `PluginFixture` is `files` (a path in
the plugin, the bytes, and the mode when it is not 0644) and what a scan of it must say: the worst
band and whether the scan is complete, then one `Expect` (the type of the F fixtures) for the
whole tree and one for each skill folder, in the order the folders are scanned.

P01 is a clean plugin (a manifest and one skill). P02 adds an MCP file at the plugin root: the
whole tree is a critical finding and the worst band, the skill is clean. P03 has the three code
components of a plugin (a hooks file, a `bin/` folder and a `hooks` key of the manifest), 8.0
points each, weighed 1, 1/2 and 1/4: 14. P04 holds the F02 skill (a download piped to a shell) as
`skills/bad`, so the skill and the whole tree both say do not install. P05 holds 501 skill
folders: the 501st is not scanned and the result says so (`skills_truncated`).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.security import fixtures
from tests.security.fixtures import DO_NOT_INSTALL, EXECUTABLE, SAFE, Expect
from tests.support.trees import FileSpec, write_tree
from yakiire.security.models import MAX_SKILLS_PER_DIR, Recommendation

MANIFEST: Final = ".claude-plugin/plugin.json"
CLEAN_MANIFEST: Final = b'{"name":"clean","version":"0.1.0"}'
HOOKS_MANIFEST: Final = b'{"name":"clean","version":"0.1.0","hooks":{}}'
PLUGIN_FOLDER: Final = "plugin"
SKILL_COUNT_OVER_THE_CAP: Final = MAX_SKILLS_PER_DIR + 1

CLEAN: Final = Expect(0, SAFE, "pass", "R0")


@dataclass(frozen=True, slots=True, eq=False)
class PluginFixture:
    """A plugin tree, and what a scan of it must say."""

    id: str
    files: Mapping[str, FileSpec]
    recommendation: Recommendation
    is_complete: bool
    plugin: Expect
    skills: tuple[tuple[str, Expect], ...]


def named_skill(name: str, body: str = "# Skill\n1. Run the tests.\n") -> bytes:
    """A SKILL.md whose frontmatter name is `name`."""
    head = f"---\nname: {name}\ndescription: Skill {name}. Use when testing.\n---\n"
    return (head + body).encode("utf-8")


def materialize_plugin(fixture: PluginFixture, parent: Path) -> Path:
    """Write the plugin of `fixture` in the folder `plugin` of `parent`; return that folder."""
    return write_tree(parent / PLUGIN_FOLDER, fixture.files)


def clean_files() -> dict[str, FileSpec]:
    """The files of P01: a manifest and one clean skill."""
    return {MANIFEST: CLEAN_MANIFEST, "skills/one/SKILL.md": named_skill("one")}


def p01() -> PluginFixture:
    return PluginFixture("P01", clean_files(), SAFE, True, CLEAN, (("one", CLEAN),))


def p02() -> PluginFixture:
    return PluginFixture(
        "P02",
        {**clean_files(), ".mcp.json": b'{"mcpServers":{}}'},
        DO_NOT_INSTALL,
        True,
        Expect(
            51,
            DO_NOT_INSTALL,
            "fail",
            "R3",
            points=(("SCAN-AST-001", "", 50.0),),
            places=(("SCAN-AST-001", ".mcp.json", 1, 1, ""),),
        ),
        (("one", CLEAN),),
    )


def p03() -> PluginFixture:
    files = {
        **clean_files(),
        MANIFEST: HOOKS_MANIFEST,
        "hooks/hooks.json": b'{"hooks":{}}',
        "bin/tool": (b"#!/bin/sh\necho ok\n", EXECUTABLE),
    }
    return PluginFixture(
        "P03",
        files,
        SAFE,
        True,
        Expect(
            14,
            SAFE,
            "pass",
            "R2",
            points=(
                ("SCAN-AST-005", "plugin.json:hooks", 8.0),
                ("SCAN-AST-005", "", 4.0),
                ("SCAN-AST-005", "", 2.0),
            ),
            places=(
                ("SCAN-AST-005", MANIFEST, 1, 1, "plugin.json:hooks"),
                ("SCAN-AST-005", "bin/", 1, 1, ""),
                ("SCAN-AST-005", "hooks/hooks.json", 1, 1, ""),
            ),
        ),
        (("one", CLEAN),),
    )


def p04() -> PluginFixture:
    """The F02 skill as `skills/bad` (the skill is what F02 says; so is the tree of the plugin,
    with the paths below `skills/bad/`)."""
    bad = fixtures.f02()
    files = {**clean_files(), **{f"skills/bad/{rel}": spec for rel, spec in bad.files.items()}}
    return PluginFixture(
        "P04",
        files,
        DO_NOT_INSTALL,
        True,
        Expect(
            63,
            DO_NOT_INSTALL,
            "fail",
            "R3",
            points=(("SCAN-EXEC-001", "", 58.5), ("SCAN-DOC-001", "network", 5.0)),
            places=(
                ("SCAN-EXEC-001", "skills/bad/scripts/install.sh", 2, 1, ""),
                ("SCAN-DOC-001", "skills/bad/SKILL.md", 1, 1, "network"),
            ),
            external_urls=("x.example",),
            observed=("network",),
        ),
        (("bad", bad.expect), ("one", CLEAN)),
    )


def skill_folder_name(number: int) -> str:
    """The name of the folder of skill `number` of P05: `s000`, `s001`, ..."""
    return f"s{number:03d}"


def p05() -> PluginFixture:
    names = [skill_folder_name(number) for number in range(SKILL_COUNT_OVER_THE_CAP)]
    files: dict[str, FileSpec] = {MANIFEST: CLEAN_MANIFEST}
    files.update({f"skills/{name}/SKILL.md": named_skill(name) for name in names})
    return PluginFixture(
        "P05",
        files,
        SAFE,
        False,
        Expect(0, SAFE, "fail", "R0", is_complete=False, reasons=("skills_truncated",)),
        tuple((name, CLEAN) for name in names[:MAX_SKILLS_PER_DIR]),
    )


PLUGIN_BUILDERS: Final = (p01, p02, p03, p04, p05)


def all_plugin_fixtures() -> tuple[PluginFixture, ...]:
    """Every plugin fixture, built now."""
    return tuple(build() for build in PLUGIN_BUILDERS)


PLUGIN_FIXTURE_IDS: Final = tuple(build().id for build in PLUGIN_BUILDERS)
