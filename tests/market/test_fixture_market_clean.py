"""The market-clean fixture: market-min with only the two SKILL.md bodies rewritten (DERIVED).

OD-W2-27 option B keeps market-min byte-exact at three blocking MK-007 errors, so a lint-clean
twin is derived from it: the same names, versions, tiers, area, config and plugin manifests, and
two SKILL.md files whose bodies are a numbered procedure with a command and a result check in each
step (SK-WF-001, SK-WF-002) and an error-recovery table (SK-WF-003). The description lines are
untouched, so the listing sizes stay 80 and 90. The folder has no `scripts/` and no signals file,
so its tree hashes differ from the spec goldens of market-min: every size and hash below is a
DERIVED pin (contract C12), measured once on the written bytes and cross-checked by `adrhash`.

Mutation check, each of these turns the named tests red: removing the numbered steps of
review-pr/SKILL.md (the zero-blocking test, its size and sha256 pin and the hash pins), one byte
changed in a plugin.json (the equal-to-market-min test and the size or sha256 pin), one character
more in a description (the listing test and the front-matter test), and a lint at `domain` for
review-pr (not a mutant of the fixture: the market-min test pins that the old bytes still fail 3).
"""

import hashlib
from pathlib import Path, PurePosixPath
from typing import Final

import pytest

from tests.market import oracles
from tests.market.support import adrhash, fixtures
from yakiire.core.skillfmt.parser import read_stage1
from yakiire.market.listing import listing_chars, qualified_name
from yakiire.market.models import Tier
from yakiire.market.signal_adapters import CoreLintInspector

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

ROOT: Final = Path(__file__).resolve().parent / "fixtures" / "market-clean"
MIN_ROOT: Final = oracles.FIXTURE_ROOT
REVIEW_PR: Final = "plugins/always-on/pr-tools/skills/review-pr"
RUN_QUERY: Final = "plugins/domain/data/data-analyst/skills/run-query"
PR_TOOLS: Final = "plugins/always-on/pr-tools"
DATA_ANALYST: Final = "plugins/domain/data/data-analyst"
SKILL_FILES: Final = (f"{REVIEW_PR}/SKILL.md", f"{RUN_QUERY}/SKILL.md")

# DERIVED pins: relpath -> (size, sha256). Measured on the bytes after writing; nine files, no
# execute bit, no signals folder, no CODEOWNERS and no scripts folder.
EXPECTED_FILES: Final[dict[str, tuple[int, str]]] = {
    "plugins/always-on/pr-tools/.claude-plugin/plugin.json": (
        127,
        "5bffb387a7f9c422476205ff6e9be89bb15e1df36f034735822e629d4effc4ee",
    ),
    "plugins/always-on/pr-tools/README.md": (
        11,
        "28806a92d04155d8871b7a6ce067bcd2458d97692ab3445962c77cf143775ab7",
    ),
    "plugins/always-on/pr-tools/skills/review-pr/SKILL.md": (
        774,
        "e7349742758ca6762d467e0536b4167355c1a26412e3cc3a012dc7003603eb3a",
    ),
    "plugins/domain/data/AREA.yaml": (
        94,
        "848c397b1d6b6b969746de65eb4797c8bf4455ce5dbaf3b70969aafb72e72703",
    ),
    "plugins/domain/data/data-analyst/.claude-plugin/plugin.json": (
        135,
        "61a80694ed97c654521b9a31ff8600878ef76c4d39421482df08aa1ce0aadc2c",
    ),
    "plugins/domain/data/data-analyst/README.md": (
        15,
        "48ac1bc772a2d4b979a1a723dbdb8cb9fae78e2335a5ee131f34146798265dc2",
    ),
    "plugins/domain/data/data-analyst/skills/run-query/SKILL.md": (
        671,
        "12ba46643768e1df0dd05f183e5dae5bbc614e9c8853a1365ef59470a78e317e",
    ),
    "retired.yaml": (
        45,
        "53e3493094659843c5562ce7d84f25bd6422d62ac4dabf593b2771263139ad31",
    ),
    "yakiire.market.yaml": (
        2056,
        "88f8dad53620ece10351c4281c54471c0dc680618370f4ee32f287e6222d0bbc",
    ),
}

# DERIVED pins: the bare adrhash digest of each plugin and skill folder of market-clean.
TREE_HASHES: Final = {
    PR_TOOLS: "e5c3de70c8e8f5392a489ed5c1c94a0eee16d047529583c5c872ec6f6d65fc7b",
    REVIEW_PR: "452568709b9a1d1b7e8e0c86b25af9f90d64f1d630e832a55363d7677a8ec7bd",
    DATA_ANALYST: "5e1d1671e90f9019e85a9cafefd52e471ff6d59ce4b0b695a829833b7d594f5b",
    RUN_QUERY: "7fd9b4ab321a4436b17c3d7f6bc059cf0ec026ebc1ab160c0a5d1c1a57f49525",
}
MIN_TREE_HASHES: Final = {
    PR_TOOLS: oracles.PLUGIN_HASHES["pr-tools"],
    REVIEW_PR: oracles.SKILL_HASHES["review-pr"],
    DATA_ANALYST: oracles.PLUGIN_HASHES["data-analyst"],
    RUN_QUERY: oracles.SKILL_HASHES["run-query"],
}

# DERIVED pins of the lint counts at each skill's own tier: (warnings, passed, applicable).
CLEAN_LINT: Final = (
    pytest.param(REVIEW_PR, Tier.ALWAYS_ON, (0, 12, 12), id="review-pr-always-on"),
    pytest.param(RUN_QUERY, Tier.DOMAIN, (0, 26, 26), id="run-query-domain"),
)
# market-min, OD-W2-27 B: review-pr fails three blocking rules at always-on, run-query none.
MIN_LINT: Final = (
    pytest.param(REVIEW_PR, Tier.ALWAYS_ON, 3, id="review-pr-always-on"),
    pytest.param(RUN_QUERY, Tier.DOMAIN, 0, id="run-query-domain"),
)
MIN_WARNINGS: Final = 3
UNCHANGED_FILES: Final = sorted(rel for rel in EXPECTED_FILES if rel not in SKILL_FILES)
TIER_OF_PLUGIN: Final = {"pr-tools": Tier.ALWAYS_ON, "data-analyst": Tier.DOMAIN}


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _is_hex64(value: str) -> bool:
    return len(value) == 64 and set(value) <= set("0123456789abcdef")


def _split_skill(text: str) -> tuple[str, str]:
    """The front matter (with its two fences) and the body of a SKILL.md."""
    parts = text.split("---\n", 2)
    assert parts[0] == "", "a SKILL.md starts with its front matter fence"
    assert len(parts) == 3
    return f"---\n{parts[1]}---\n", parts[2]


# --- the exact tree (DERIVED) ---------------------------------------------------------------------


def test_derived_the_file_set_is_exactly_the_expected_set() -> None:
    files = {_rel(path) for path in ROOT.rglob("*") if path.is_symlink() or not path.is_dir()}
    assert files == set(EXPECTED_FILES)


def test_derived_every_folder_holds_a_file() -> None:
    folders = {_rel(path) for path in ROOT.rglob("*") if path.is_dir() and not path.is_symlink()}
    ancestors = {
        parent.as_posix()
        for rel in EXPECTED_FILES
        for parent in PurePosixPath(rel).parents
        if parent.as_posix() != "."
    }
    assert folders == ancestors


@pytest.mark.parametrize("rel", sorted(EXPECTED_FILES))
def test_derived_size_and_sha256_match_the_pin(rel: str) -> None:
    size, digest = EXPECTED_FILES[rel]
    data = (ROOT / rel).read_bytes()
    assert len(data) == size
    assert hashlib.sha256(data).hexdigest() == digest


def test_derived_no_symlink_no_cr_byte_and_no_execute_bit() -> None:
    for path in ROOT.rglob("*"):
        assert not path.is_symlink(), _rel(path)
        if path.is_file():
            assert b"\r" not in path.read_bytes(), _rel(path)
            assert path.stat().st_mode & 0o111 == 0, _rel(path)


def test_derived_every_hash_literal_is_64_lowercase_hex() -> None:
    digests = [
        *(digest for _size, digest in EXPECTED_FILES.values()),
        *TREE_HASHES.values(),
    ]
    assert [d for d in digests if not _is_hex64(d)] == []


# --- derived from market-min: only the two SKILL.md bodies differ ---------------------------------


@pytest.mark.parametrize("rel", UNCHANGED_FILES)
def test_derived_every_file_but_the_two_skills_equals_market_min(rel: str) -> None:
    assert (ROOT / rel).read_bytes() == (MIN_ROOT / rel).read_bytes()


def test_the_named_manifests_area_config_and_retired_files_are_among_the_equal_files() -> None:
    assert {
        "plugins/always-on/pr-tools/.claude-plugin/plugin.json",
        "plugins/domain/data/data-analyst/.claude-plugin/plugin.json",
        "plugins/domain/data/AREA.yaml",
        "yakiire.market.yaml",
        "retired.yaml",
    } <= set(UNCHANGED_FILES)


@pytest.mark.parametrize("rel", SKILL_FILES)
def test_derived_a_skill_keeps_its_front_matter_and_gets_a_new_body(rel: str) -> None:
    clean_front, clean_body = _split_skill((ROOT / rel).read_text(encoding="utf-8"))
    min_front, min_body = _split_skill((MIN_ROOT / rel).read_text(encoding="utf-8"))
    assert clean_front == min_front
    assert clean_body != min_body
    assert len(clean_body.splitlines()) > len(min_body.splitlines())


# --- the lint outcome ------------------------------------------------------------------------


@pytest.mark.parametrize(("rel", "tier", "counts"), CLEAN_LINT)
def test_derived_market_clean_skills_lint_with_zero_blocking_at_their_own_tier(
    rel: str, tier: Tier, counts: tuple[int, int, int]
) -> None:
    lint = CoreLintInspector().lint(ROOT / rel, tier)
    assert lint.blocking_failures == 0
    assert (lint.warnings, lint.nonblocking_passed, lint.nonblocking_total) == counts


@pytest.mark.parametrize(("rel", "tier", "blocking"), MIN_LINT)
def test_market_min_counterpart_still_has_three_blocking_and_zero(
    rel: str, tier: Tier, blocking: int
) -> None:
    lint = CoreLintInspector().lint(MIN_ROOT / rel, tier)
    assert lint.blocking_failures == blocking
    assert lint.warnings == MIN_WARNINGS


# --- listing sizes and tree hashes ---------------------------------------------------------------


def _chars(plugin: str, skill_dir: Path) -> int:
    stage1 = read_stage1(skill_dir)
    assert stage1.description is not None
    return listing_chars(
        qualified_name(plugin, skill_dir.name), stage1.description, stage1.when_to_use
    )


def test_listing_chars_stay_80_and_90() -> None:
    assert _chars("pr-tools", ROOT / REVIEW_PR) == oracles.LISTING_CHARS["review-pr"] == 80
    assert _chars("data-analyst", ROOT / RUN_QUERY) == oracles.LISTING_CHARS["run-query"] == 90


def test_the_always_on_budget_of_market_clean_is_one_skill_of_80_chars() -> None:
    skill_dirs = sorted((ROOT / "plugins/always-on").glob("*/skills/*"))
    total = sum(_chars(skill_dir.parent.parent.name, skill_dir) for skill_dir in skill_dirs)
    assert len(skill_dirs) == oracles.ALWAYS_ON_BUDGET["skills_total"]
    assert total == oracles.ALWAYS_ON_BUDGET["chars_total"]


@pytest.mark.parametrize("rel", sorted(TREE_HASHES))
def test_derived_tree_hashes_match_adrhash_and_differ_from_market_min(rel: str) -> None:
    digest = adrhash.folder_hash(ROOT / rel)
    assert digest == TREE_HASHES[rel]
    assert digest != MIN_TREE_HASHES[rel]
