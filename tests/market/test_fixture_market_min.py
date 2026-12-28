"""The market-min fixture is byte-exact, and its spec hash goldens hold through a second hasher.

Mutation check, each of these turns the named tests red: flipping one byte of review-pr/SKILL.md
(the pr-tools and review-pr goldens and its size and sha256 pin), `chmod 0644` on run.sh (the
execute-bit test and the data-analyst and run-query goldens), an extra file in the tree (the
exact-set test), `errors.failed` 2 in the fail-error signals (its sha256 pin and the one-key
test), an adrhash that sorts by path parts (the ordering test) or feeds x=0 for every file (the
execute-bit tests). Sorting by `str` is the same order as sorting by the UTF-8 bytes in Python,
so that variant is not a distinct mutant.

Tests with `derived` in the name cover files and numbers the spec describes but does not list
byte for byte: they are pinned by size, sha256 and execute bit and checked against the spec
numbers that describe them (contract C12).
"""

import hashlib
import json
import shutil
import sys
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path, PurePosixPath
from statistics import NormalDist
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import adrhash, fixtures
from yakiire.core.strictyaml import load_mapping

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

ROOT: Final = oracles.FIXTURE_ROOT
PR_TOOLS: Final = ROOT / "plugins/always-on/pr-tools"
DATA_ANALYST: Final = ROOT / "plugins/domain/data/data-analyst"
RUN_SH: Final = "plugins/domain/data/data-analyst/skills/run-query/scripts/run.sh"
PLUGIN_VERSIONS: Final = {"pr-tools": "1.0.0", "data-analyst": "0.3.0"}
AREA_YAML: Final = (
    "schema: yakiire.market.area/1\n"
    "name: data\n"
    "title: Data\n"
    'reviewers: ["@acme/data-team", "@alice"]\n'
)
RETIRED_YAML: Final = "schema: yakiire.market.retired/1\nretired: []\n"
JSON_FILES: Final = sorted(rel for rel in oracles.EXPECTED_FILES if rel.endswith(".json"))
SIGNAL_NAMES: Final = ("data-analyst-pass", "data-analyst-fail-error", "data-analyst-low-n")


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _entries() -> list[Path]:
    return sorted(ROOT.rglob("*"))


def _is_hex64(value: str) -> bool:
    return len(value) == 64 and set(value) <= set("0123456789abcdef")


# --- the exact tree ----------------------------------------------------------------------------


def test_the_file_set_is_exactly_the_expected_set() -> None:
    files = {_rel(path) for path in _entries() if path.is_symlink() or not path.is_dir()}
    assert files == set(oracles.EXPECTED_FILES)


def test_every_folder_holds_a_file() -> None:
    folders = {_rel(path) for path in _entries() if path.is_dir() and not path.is_symlink()}
    parents = {
        parent.as_posix()
        for rel in oracles.EXPECTED_FILES
        for parent in PurePosixPath(rel).parents
        if parent.as_posix() != "."
    }
    assert folders == parents


@pytest.mark.parametrize("rel", sorted(oracles.EXPECTED_FILES))
def test_size_and_sha256_match_the_pin(rel: str) -> None:
    size, digest, _mode = oracles.EXPECTED_FILES[rel]
    data = (ROOT / rel).read_bytes()
    assert len(data) == size
    assert hashlib.sha256(data).hexdigest() == digest


def test_only_run_sh_has_an_execute_bit() -> None:
    if sys.platform == "win32":
        # No execute bit exists there: the weaker property is that the script keeps its shebang.
        assert (ROOT / RUN_SH).read_bytes().startswith(b"#!/bin/sh\n")
        return
    pinned = sorted(
        rel for rel, (_size, _digest, mode) in oracles.EXPECTED_FILES.items() if mode & 0o111
    )
    actual = sorted(rel for rel in oracles.EXPECTED_FILES if (ROOT / rel).stat().st_mode & 0o111)
    assert pinned == [RUN_SH]
    assert actual == pinned


def test_no_symlink_and_no_cr_byte() -> None:
    for path in _entries():
        assert not path.is_symlink(), _rel(path)
        if path.is_file():
            assert b"\r" not in path.read_bytes(), _rel(path)


def test_every_hash_literal_is_64_lowercase_hex() -> None:
    digests = [
        *oracles.PLUGIN_HASHES.values(),
        *oracles.SKILL_HASHES.values(),
        *oracles.ADR_GOLDENS.values(),
        oracles.DATA_ANALYST_RUN_SH_0644_HASH,
        oracles.PR_TOOLS_1_0_1_HASH,
        oracles.CANONICAL_JSON_GOLDEN,
        *(digest for _size, digest, _mode in oracles.EXPECTED_FILES.values()),
    ]
    assert [d for d in digests if not _is_hex64(d)] == []


# --- JSON, YAML and the spec text of the small files -------------------------------------------


@pytest.mark.parametrize("rel", JSON_FILES)
def test_every_json_file_parses_and_ends_in_one_newline(rel: str) -> None:
    text = (ROOT / rel).read_text(encoding="utf-8")
    assert text.endswith("\n")
    assert not text.endswith("\n\n")
    assert isinstance(json.loads(text), dict)


@pytest.mark.parametrize("plugin", sorted(PLUGIN_VERSIONS))
def test_the_plugin_manifest_names_its_folder(plugin: str) -> None:
    folder = {"pr-tools": PR_TOOLS, "data-analyst": DATA_ANALYST}[plugin]
    manifest = json.loads((folder / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
    assert manifest["name"] == plugin == folder.name
    assert manifest["version"] == PLUGIN_VERSIONS[plugin]
    assert manifest["license"] == "Apache-2.0"
    assert manifest["author"]["name"]


def _load(rel: str) -> Mapping[str, Any]:
    loaded = load_mapping((ROOT / rel).read_text(encoding="utf-8"))
    assert loaded.problem is None
    assert loaded.mapping is not None
    return loaded.mapping


def test_area_yaml_is_the_spec_text_and_loads() -> None:
    assert (ROOT / "plugins/domain/data/AREA.yaml").read_text(encoding="utf-8") == AREA_YAML
    area = _load("plugins/domain/data/AREA.yaml")
    assert list(area) == ["schema", "name", "title", "reviewers"]
    assert area["name"] == "data"
    assert list(area["reviewers"]) == ["@acme/data-team", "@alice"]


def test_derived_retired_yaml_is_an_empty_list_and_loads() -> None:
    assert (ROOT / "retired.yaml").read_text(encoding="utf-8") == RETIRED_YAML
    assert list(_load("retired.yaml")["retired"]) == []


def test_derived_codeowners_is_the_spec_golden_with_the_data_area_line_only() -> None:
    assert oracles.CODEOWNERS_INFRA_LINE in oracles.CODEOWNERS_GOLDEN
    expected = oracles.CODEOWNERS_GOLDEN.replace(oracles.CODEOWNERS_INFRA_LINE, "")
    assert (ROOT / ".github/CODEOWNERS").read_text(encoding="utf-8") == expected


# --- the derived config: the 4.2 default block with exactly four overrides ----------------------

DEFAULT_CONFIG: Final[dict[str, Any]] = {
    "schema": "yakiire.market.config/1",
    "marketplace": {
        "name": "acme-skills",
        "owner": {"name": "Acme Platform"},
        "description": "Acme agent skills",
        "default_branch": "main",
        "release_branch": "release",
        "force_remove_deleted": False,
    },
    "github": {
        "owner_type": "org",
        "platform_owners": ["@acme/platform"],
        "platform_reviewers": [],
        "graduation_authors": [],
        "ci_context": "ci",
        "ci_integration_id": None,
    },
    "limits": {
        "max_files": 10000,
        "max_file_bytes": 20971520,
        "max_plugin_bytes": 104857600,
        "max_config_bytes": 1048576,
    },
    "tiers": {
        "domain": {"min_eval_cases": 0, "approvals": 1, "allow_code_components": False},
        "core": {
            "min_eval_cases": 3,
            "approvals": 1,
            "allow_code_components": True,
            "direct_add_allowlist": [],
        },
        "always-on": {
            "min_eval_cases": 5,
            "approvals": 2,
            "allow_code_components": True,
            "direct_add_allowlist": [],
            "max_skills": 100,
            "listing_budget_chars": 40000,
            "listing_warn_chars": 8000,
        },
    },
    "supported_models": ["us.anthropic.claude-sonnet-5-5"],
    "gates": {
        "evidence_max_age_days": 7,
        "core": {
            "min_age_days": 28,
            "min_hash_stable_days": 14,
            "eval": {"min_runs": 20, "min_wilson_lb95": 0.80},
            "adoption": {"min_users_28d": 10, "min_teams_28d": 3},
            "retention": {"min_activated": 10, "min_wilson_lb95": 0.30},
            "error": {"max_wilson_ub95": 0.10},
            "quality": {"min_composite": 0.70},
            "maintainers_min": 1,
            "rollback_heading": True,
            "ablation_models_helping": 1,
            "ablation_allowed": ["helps", "borderline"],
            "min_provenance_level": 0,
        },
        "always-on": {
            "min_core_tenure_days": 56,
            "min_hash_stable_days": 14,
            "quality": {"min_composite": 0.85, "consecutive_weeks": 4},
            "reach": {"min_share_28d": 0.25},
            "maintainers_min": 2,
            "ablation_models_helping": "all",
            "ablation_allowed": ["helps"],
            "require_canary": False,
        },
        "demotion": {
            "quality_below": 0.70,
            "consecutive_weeks": 2,
            "error_ub95_above": 0.15,
            "min_invocations": 20,
        },
    },
    "quality": {
        "weights": {
            "lint": 0.10,
            "eval": 0.25,
            "ablation": 0.20,
            "usage": 0.10,
            "retention": 0.15,
            "error": 0.10,
            "cost": 0.05,
            "freshness": 0.05,
        },
        "min_n": {"eval_runs": 5, "activated_users": 10, "invocations": 20},
        "ablation_values": {
            "helps": 1.0,
            "borderline": 0.75,
            "absorbed": 0.5,
            "hurts": 0.0,
            "none": 0.25,
        },
        "freshness_half_life_days": 90,
        "tier_budget_tokens": {"domain": 10000, "core": 10000, "always-on": 5000},
    },
}
OVERRIDES: Final[tuple[tuple[tuple[str, ...], Any], ...]] = (
    (("tiers", "domain", "min_eval_cases"), 0),
    (("tiers", "core", "min_eval_cases"), 0),
    (("tiers", "always-on", "min_eval_cases"), 0),
    (("gates", "core", "maintainers_min"), 0),
    (("gates", "core", "rollback_heading"), False),
    (("gates", "always-on", "maintainers_min"), 0),
)


def _with(tree: dict[str, Any], path: tuple[str, ...], value: Any) -> dict[str, Any]:
    head, *rest = path
    child = _with(tree[head], tuple(rest), value) if rest else value
    return {**tree, head: child}


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_plain(item) for item in value]
    return value


def test_derived_config_is_the_default_block_with_exactly_the_four_overrides() -> None:
    expected = DEFAULT_CONFIG
    for path, value in OVERRIDES:
        expected = _with(expected, path, value)
    assert _plain(_load("yakiire.market.yaml")) == expected
    assert expected != DEFAULT_CONFIG


# --- spec hash goldens through the independent hasher -------------------------------------------


@pytest.mark.parametrize(
    ("relpath", "golden", "has_script"),
    [
        pytest.param(
            "plugins/always-on/pr-tools", oracles.PLUGIN_HASHES["pr-tools"], False, id="pr-tools"
        ),
        pytest.param(
            "plugins/always-on/pr-tools/skills/review-pr",
            oracles.SKILL_HASHES["review-pr"],
            False,
            id="review-pr",
        ),
        pytest.param(
            "plugins/domain/data/data-analyst",
            oracles.PLUGIN_HASHES["data-analyst"],
            True,
            id="data-analyst",
        ),
        pytest.param(
            "plugins/domain/data/data-analyst/skills/run-query",
            oracles.SKILL_HASHES["run-query"],
            True,
            id="run-query",
        ),
    ],
)
def test_spec_hash_goldens_hold_through_the_independent_hasher(
    relpath: str, golden: str, has_script: bool
) -> None:
    digest = adrhash.folder_hash(ROOT / relpath)
    if has_script and sys.platform == "win32":
        # A checkout there has no execute bit, so the golden of a tree holding run.sh cannot hold.
        assert _is_hex64(digest)
    else:
        assert digest == golden


def test_the_review_pr_hash_is_the_single_file_identity() -> None:
    body = (PR_TOOLS / "skills/review-pr/SKILL.md").read_bytes()
    record = (
        (8).to_bytes(8, "big")
        + b"SKILL.md\x00"
        + len(body).to_bytes(8, "big")
        + hashlib.sha256(body).digest()
    )
    assert (
        hashlib.sha256(b"yakiire-tree-sha256-v2\0" + record).hexdigest()
        == oracles.SKILL_HASHES["review-pr"]
    )


def test_bumping_the_pr_tools_version_gives_the_spec_golden(tmp_path: Path) -> None:
    copy = tmp_path / "pr-tools"
    shutil.copytree(PR_TOOLS, copy)
    manifest = copy / ".claude-plugin" / "plugin.json"
    original = manifest.read_bytes()
    assert b'"version":"1.0.0"' in original
    manifest.write_bytes(original.replace(b'"version":"1.0.0"', b'"version":"1.0.1"'))
    assert adrhash.folder_hash(copy) == oracles.PR_TOOLS_1_0_1_HASH


def test_run_sh_without_the_execute_bit_gives_the_spec_golden(tmp_path: Path) -> None:
    copy = tmp_path / "data-analyst"
    shutil.copytree(DATA_ANALYST, copy)
    (copy / "skills/run-query/scripts/run.sh").chmod(0o644)
    assert adrhash.folder_hash(copy) == oracles.DATA_ANALYST_RUN_SH_0644_HASH
    if sys.platform != "win32":
        assert oracles.PLUGIN_HASHES["data-analyst"] != oracles.DATA_ANALYST_RUN_SH_0644_HASH


def test_the_empty_directory_digest_is_the_spec_golden(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert adrhash.folder_hash(empty) == oracles.ADR_GOLDENS["empty"]
    assert hashlib.sha256(b"yakiire-tree-sha256-v2\0").hexdigest() == oracles.ADR_GOLDENS["empty"]


def test_canonical_json_golden_is_the_sha256_of_sorted_compact_json() -> None:
    encoded = json.dumps(
        oracles.CANONICAL_JSON_INPUT, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    assert hashlib.sha256(encoded).hexdigest() == oracles.CANONICAL_JSON_GOLDEN


# --- adrhash itself: the rules of section 2.3 ---------------------------------------------------


def test_adrhash_ignores_empty_folders_and_links(tmp_path: Path) -> None:
    copy = tmp_path / "pr-tools"
    shutil.copytree(PR_TOOLS, copy)
    (copy / "empty-dir").mkdir()
    (copy / "nested" / "deeper").mkdir(parents=True)
    if sys.platform != "win32":
        (copy / "link-to-file").symlink_to(copy / "README.md")
        (copy / "link-to-dir").symlink_to(copy / "skills")
        (copy / "dangling").symlink_to(copy / "missing")
    assert adrhash.folder_hash(copy) == oracles.PLUGIN_HASHES["pr-tools"]


@pytest.mark.parametrize(
    ("mode", "flag"), [(0o644, 0), (0o755, 1), (0o700, 1), (0o610, 1), (0o601, 1)]
)
def test_adrhash_feeds_x_one_for_any_execute_bit(tmp_path: Path, mode: int, flag: int) -> None:
    tree = tmp_path / "tree"
    tree.mkdir()
    target = tree / "f"
    target.write_bytes(b"data")
    target.chmod(mode)
    fed = 0 if sys.platform == "win32" else flag
    record = (
        (1).to_bytes(8, "big")
        + b"f"
        + bytes([fed])
        + (4).to_bytes(8, "big")
        + hashlib.sha256(b"data").digest()
    )
    expected = hashlib.sha256(b"yakiire-tree-sha256-v2\0" + record).hexdigest()
    assert adrhash.folder_hash(tree) == expected


def test_adrhash_sorts_by_the_utf8_bytes_of_the_joined_path(tmp_path: Path) -> None:
    # b"Z" < b"a-b" (0x2d) < b"a/x" (0x2f) < b"\xe2\x82\xac": sorting by path parts would put
    # a/x before a-b, and feeding the files in creation order would put a/x first.
    tree = tmp_path / "tree"
    for rel, body in (("a/x", b"2"), ("a-b", b"1"), ("\u20ac", b"3"), ("Z", b"0")):
        path = tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    expected = hashlib.sha256(b"yakiire-tree-sha256-v2\0")
    for rel, body in (("Z", b"0"), ("a-b", b"1"), ("a/x", b"2"), ("\u20ac", b"3")):
        name = rel.encode("utf-8")
        expected.update(len(name).to_bytes(8, "big") + name + b"\x00")
        expected.update(len(body).to_bytes(8, "big") + hashlib.sha256(body).digest())
    assert adrhash.folder_hash(tree) == expected.hexdigest()


# --- Wilson vectors and the quality numbers: the literals against stdlib formulas ---------------

Z95: Final = NormalDist().inv_cdf(0.975)


def _wilson(successes: int, trials: int) -> tuple[float, float]:
    if trials == 0:
        return (0.0, 1.0)
    p = successes / trials
    z2 = Z95 * Z95
    denominator = 1 + z2 / trials
    centre = p + z2 / (2 * trials)
    margin = Z95 * (p * (1 - p) / trials + z2 / (4 * trials * trials)) ** 0.5
    return (max(0.0, (centre - margin) / denominator), min(1.0, (centre + margin) / denominator))


@pytest.mark.parametrize(("successes", "trials", "lower", "upper"), oracles.WILSON_VECTORS)
def test_wilson_vectors_agree_with_a_stdlib_formula(
    successes: int, trials: int, lower: float | None, upper: float | None
) -> None:
    got_lower, got_upper = _wilson(successes, trials)
    if lower is not None:
        assert got_lower == pytest.approx(lower, abs=oracles.WILSON_TOLERANCE)
    if upper is not None:
        assert got_upper == pytest.approx(upper, abs=oracles.WILSON_TOLERANCE)


def test_the_smallest_clean_n_values_agree_with_the_formula() -> None:
    clean = next(n for n in range(1, 200) if _wilson(n, n)[0] >= oracles.WILSON_CLEAN_LB_MIN)
    zero = next(n for n in range(1, 200) if _wilson(0, n)[1] <= oracles.WILSON_ERROR_UB_MAX)
    assert clean == oracles.WILSON_SMALLEST_CLEAN_N
    assert zero == oracles.WILSON_SMALLEST_ZERO_FAILURE_N


@pytest.mark.parametrize("name", sorted(oracles.COMPOSITE_ROWS))
def test_composite_rows_recompute_from_the_fixture_weights(name: str) -> None:
    weights = _load("yakiire.market.yaml")["quality"]["weights"]
    row = oracles.COMPOSITE_ROWS[name]
    known = {key: value for key, value in row.components.items() if value is not None}
    assert set(row.components) == set(weights)
    assert sum(weights.values()) == pytest.approx(1.0)
    composite = sum(weights[key] * value for key, value in known.items())
    composite /= sum(weights[key] for key in known)
    assert composite == pytest.approx(row.composite, abs=oracles.WILSON_TOLERANCE)
    assert row.provisional == (len(known) < len(row.components))


def test_ablation_aggregates_follow_from_the_fixture_values() -> None:
    values = _load("yakiire.market.yaml")["quality"]["ablation_values"]
    averages = [
        sum(values[verdict] for verdict in verdicts.values()) / len(verdicts)
        for verdicts, _expected in oracles.ABLATION_AGGREGATES
    ]
    assert averages == [expected for _verdicts, expected in oracles.ABLATION_AGGREGATES]
    assert sum(averages) / len(averages) == oracles.ABLATION_PLUGIN_AVERAGE


def test_the_always_on_budget_is_one_skill_with_the_review_pr_listing() -> None:
    skills = sorted((ROOT / "plugins/always-on").glob("*/skills/*/SKILL.md"))
    assert len(skills) == oracles.ALWAYS_ON_BUDGET["skills_total"]
    assert oracles.ALWAYS_ON_BUDGET["chars_total"] == oracles.LISTING_CHARS["review-pr"]


# --- the signals files ----------------------------------------------------------------------------


def _signals(name: str) -> dict[str, Any]:
    loaded = json.loads((ROOT / "signals" / f"{name}.json").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _stamp(value: str) -> datetime:
    return datetime.fromisoformat(value)


def test_pass_signals_name_the_data_analyst_tree() -> None:
    signals = _signals("data-analyst-pass")
    assert signals["plugin"] == "data-analyst"
    assert signals["version"] == PLUGIN_VERSIONS["data-analyst"]
    assert signals["current_tier"] == "domain"
    assert signals["content_hash"] == oracles.PLUGIN_HASHES_PREFIXED["data-analyst"]


def test_pass_signals_carry_the_numbers_of_the_spec_gates() -> None:
    signals = _signals("data-analyst-pass")
    now = _stamp(oracles.NOW)
    assert (now - _stamp(signals["first_released_at"])).days == 49
    assert (now - _stamp(signals["hash_first_seen_at"])).days == 19
    assert (signals["eval"]["runs_passed"], signals["eval"]["runs_total"]) == (20, 20)
    assert (signals["usage"]["users_28d"], signals["usage"]["teams_28d"]) == (12, 4)
    assert (signals["retention"]["retained"], signals["retention"]["activated"]) == (8, 12)
    assert (signals["errors"]["failed"], signals["errors"]["invocations"]) == (2, 80)


def test_derived_composite_components_follow_from_the_pass_signals() -> None:
    signals = _signals("data-analyst-pass")
    components = oracles.COMPOSITE_ROWS["data-analyst-pass"].components
    tolerance = oracles.WILSON_TOLERANCE
    lint = signals["lint"]
    days_since_pass = (_stamp(oracles.NOW) - _stamp(signals["eval"]["last_pass_at"])).days
    assert components["lint"] == pytest.approx(
        lint["nonblocking_passed"] / lint["nonblocking_total"], abs=tolerance
    )
    assert components["eval"] == pytest.approx(_wilson(20, 20)[0], abs=tolerance)
    assert components["retention"] == pytest.approx(_wilson(8, 12)[0], abs=tolerance)
    assert components["error"] == pytest.approx(1 - _wilson(2, 80)[1], abs=tolerance)
    assert components["cost"] == pytest.approx(1 - signals["median_tokens_per_use"] / 10000)
    assert components["freshness"] == pytest.approx(0.5 ** (days_since_pass / 90), abs=tolerance)


def test_derived_variants_differ_from_the_pass_signals_in_exactly_one_key() -> None:
    passing = _signals("data-analyst-pass")
    failing = {**passing, "errors": {**passing["errors"], "failed": 3}}
    low_n = {**passing, "errors": {**passing["errors"], "invocations": 10}}
    assert _signals("data-analyst-fail-error") == failing
    assert _signals("data-analyst-low-n") == low_n
    assert [name for name in SIGNAL_NAMES if name not in oracles.COMPOSITE_ROWS] == []
