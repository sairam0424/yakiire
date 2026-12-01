"""Folder-hash goldens of the committed fixtures, written once so no two tests can disagree.

Each value was derived by running `yakiire.core.folderhash` on the tree built from the spec's own
file contents (every file mode 0644, because the hash includes the execute bit), then re-derived
from the committed fixtures and from an independent restatement of the formula in
tests/test_fixture_integrity.py. None was copied from a document unchecked.
"""

from typing import Final

PLUG_SKILL_HASH: Final = "82eade7c336e1f42af082eaa87cdee60597be58c4b20c611872bb086a8e8d53a"
CHECKING_API_HEALTH_HASH: Final = "57015a9df4861af616f9e78a54e8cf184dd7510b866280c933e90c6a35848bf1"

# The same tree with its three scripts set to 0755: the execute bit changes the hash, which is why
# the fixture is committed (and compared) with every file at 0644.
CHECKING_API_HEALTH_HASH_SCRIPTS_EXECUTABLE: Final = (
    "118d6c79762516b3ab248c79aafd3622405bbfc109ae0e538b4d8ba8036a7bd4"
)

# Every committed fixture file: path below tests/fixtures, size in bytes, sha256 of its bytes.
type FixtureFile = tuple[str, int, str]

PLUG_SKILL_FILES: Final[tuple[FixtureFile, ...]] = (
    (
        "skills/plug-skill/SKILL.md",
        264,
        "959805cbcaca22aab17b2d43d560da564ce712369f31e733f7e964743911c8c7",
    ),
)

SCRIPT_OK_SHA256: Final = "3a66aebdedbad3cf107d24e72a07d4b735819b1cf4020fdd922f63c064708172"

MINIMAL_PLUGIN_FILES: Final[tuple[FixtureFile, ...]] = (
    (
        "plugins/minimal/.claude-plugin/plugin.json",
        109,
        "c94a0b362fb592ac272e05b198593a0c576a2c318977271ce989b50c6d8f3309",
    ),
    # a byte-for-byte copy of skills/plug-skill/SKILL.md
    (
        "plugins/minimal/skills/plug-skill/SKILL.md",
        264,
        "959805cbcaca22aab17b2d43d560da564ce712369f31e733f7e964743911c8c7",
    ),
)

CHECKING_API_HEALTH_FILES: Final[tuple[FixtureFile, ...]] = (
    (
        "skills/checking-api-health/SKILL.md",
        1251,
        "ad5a90f1dcd96fa9e91dbf4b9967aae154233c43bb65cd672a969bd26b5307d3",
    ),
    (
        "skills/checking-api-health/references/endpoints.md",
        32,
        "d4ca870ec5e3b35d5af2ef619498b9521130adb181dd15daa1ebaeb3aa645721",
    ),
    ("skills/checking-api-health/scripts/check_url.py", 12, SCRIPT_OK_SHA256),
    ("skills/checking-api-health/scripts/report.py", 12, SCRIPT_OK_SHA256),
    ("skills/checking-api-health/scripts/smoke.py", 12, SCRIPT_OK_SHA256),
)
