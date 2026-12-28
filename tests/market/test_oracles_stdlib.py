"""The shipped code against independent oracles: folder hash, canonical JSON, Wilson, composite.

Every expected value is a literal from S02 section 6 (read through `tests.market.oracles`, which
imports nothing from `yakiire`) or comes from a stdlib implementation kept in this folder
(`tests.market.support.adrhash`, `json.dumps`, `statistics.NormalDist`). The code under test is
`yakiire.core.folderhash`, `yakiire.core.canonical_json` and `yakiire.core.stats`.

Pinned form, recorded for the market code that prints hashes: `canonical_sha256` returns the BARE
64 lowercase hex, never `sha256:<hex>`; so does `FolderHasher().hash`. The `sha256:` prefix of a
record is added by the market code when it builds the record.

Mutation check, each turns the named tests red: one digit of the data-analyst golden in
`oracles.py` (the hash goldens, here and in `test_fixture_market_min`), the weights of eval and
ablation swapped in `SPEC_WEIGHTS` (every composite test), the (20, 20) lower bound of `oracles.py`
moved by 0.01 (its Wilson vector test), `canonical_json` run with `ensure_ascii=True` (the UTF-8
test) or with unsorted keys (the key-order test and the golden).
"""

import hashlib
import json
import math
import shutil
import sys
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from statistics import NormalDist
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import adrhash, fixtures
from yakiire.core.canonical_json import canonical_json, canonical_sha256
from yakiire.core.folderhash import FolderHasher, tree_manifest
from yakiire.core.stats import wilson_interval

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

ROOT: Final = oracles.FIXTURE_ROOT
PR_TOOLS: Final = ROOT / "plugins/always-on/pr-tools"
DATA_ANALYST: Final = ROOT / "plugins/domain/data/data-analyst"
DATA_ANALYST_REL: Final = "plugins/domain/data/data-analyst/"
RUN_SH: Final = "skills/run-query/scripts/run.sh"
HAS_EXECUTE_BIT: Final = sys.platform != "win32"
HASHER: Final = FolderHasher()
HEX64: Final = frozenset("0123456789abcdef")
MAX_PLUGIN_BYTES: Final = 104857600


def _is_hex64(value: str) -> bool:
    return len(value) == 64 and set(value) <= HEX64


# --- core.folderhash against the independent hasher and the spec goldens ------------------------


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
def test_core_hash_agrees_with_the_independent_hasher_and_the_spec_golden(
    relpath: str, golden: str, has_script: bool
) -> None:
    digest = HASHER.hash(ROOT / relpath)
    assert _is_hex64(digest)
    assert digest == adrhash.folder_hash(ROOT / relpath)
    if has_script and not HAS_EXECUTE_BIT:
        # A checkout there has no execute bit, so the golden of a tree holding run.sh cannot hold.
        return
    assert digest == golden


def test_the_review_pr_hash_is_the_single_file_identity_for_core() -> None:
    skill = PR_TOOLS / "skills/review-pr"
    body = (skill / "SKILL.md").read_bytes()
    identity = hashlib.sha256(
        b"yakiire-tree-sha256-v2\0"
        + (8).to_bytes(8, "big")
        + b"SKILL.md\x00"
        + len(body).to_bytes(8, "big")
        + hashlib.sha256(body).digest()
    ).hexdigest()
    assert HASHER.hash(skill) == identity
    assert identity == oracles.SKILL_HASHES["review-pr"]


@pytest.mark.parametrize(("mode", "flag"), [(0o644, "0"), (0o755, "1"), (0o610, "1")])
def test_core_feeds_x_one_for_any_execute_bit_in_a_single_file_tree(
    tmp_path: Path, mode: int, flag: str
) -> None:
    tree = tmp_path / "skill"
    tree.mkdir()
    (tree / "SKILL.md").write_bytes(b"body\n")
    (tree / "SKILL.md").chmod(mode)
    fed = "0" if not HAS_EXECUTE_BIT else flag
    record = (
        (8).to_bytes(8, "big")
        + b"SKILL.md"
        + bytes([int(fed)])
        + (5).to_bytes(8, "big")
        + hashlib.sha256(b"body\n").digest()
    )
    assert HASHER.hash(tree) == hashlib.sha256(b"yakiire-tree-sha256-v2\0" + record).hexdigest()


def test_core_hash_of_run_sh_without_the_execute_bit_is_the_spec_golden(tmp_path: Path) -> None:
    copy = tmp_path / "data-analyst"
    shutil.copytree(DATA_ANALYST, copy)
    (copy / RUN_SH).chmod(0o644)
    digest = HASHER.hash(copy)
    assert digest == adrhash.folder_hash(copy)
    assert digest == oracles.DATA_ANALYST_RUN_SH_0644_HASH
    if HAS_EXECUTE_BIT:
        assert digest != HASHER.hash(DATA_ANALYST)


def test_core_hash_after_the_pr_tools_version_bump_is_the_spec_golden(tmp_path: Path) -> None:
    copy = tmp_path / "pr-tools"
    shutil.copytree(PR_TOOLS, copy)
    manifest = copy / ".claude-plugin" / "plugin.json"
    original = manifest.read_bytes()
    assert b'"version":"1.0.0"' in original
    manifest.write_bytes(original.replace(b'"version":"1.0.0"', b'"version":"1.0.1"'))
    digest = HASHER.hash(copy)
    assert digest == adrhash.folder_hash(copy)
    assert digest == oracles.PR_TOOLS_1_0_1_HASH
    assert digest != oracles.PLUGIN_HASHES["pr-tools"]


@pytest.mark.parametrize("name", ["pr-tools", "data-analyst"])
def test_copying_a_plugin_elsewhere_keeps_the_hash(tmp_path: Path, name: str) -> None:
    source = {"pr-tools": PR_TOOLS, "data-analyst": DATA_ANALYST}[name]
    destination = tmp_path / "somewhere" / "else" / "under-another-name"
    shutil.copytree(source, destination)
    assert HASHER.hash(destination) == HASHER.hash(source)
    assert adrhash.folder_hash(destination) == adrhash.folder_hash(source)
    if HAS_EXECUTE_BIT:
        assert HASHER.hash(destination) == oracles.PLUGIN_HASHES[name]


def test_the_empty_directory_digest_is_the_spec_golden_for_core(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert HASHER.hash(empty) == oracles.ADR_GOLDENS["empty"]
    assert HASHER.hash(empty) == hashlib.sha256(b"yakiire-tree-sha256-v2\0").hexdigest()


def test_core_sorts_by_the_utf8_bytes_of_the_joined_path(tmp_path: Path) -> None:
    # b"Z" < b"a-b" (0x2d) < b"a/x" (0x2f) < b"\xe2\x82\xac": sorting by path parts would put
    # a/x before a-b, and hashing in creation order would put a/x first.
    tree = tmp_path / "tree"
    bodies = (("a/x", b"2"), ("a-b", b"1"), ("\u20ac", b"3"), ("Z", b"0"))
    for rel, body in bodies:
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_bytes(body)
    expected = hashlib.sha256(b"yakiire-tree-sha256-v2\0")
    for rel, body in sorted(bodies, key=lambda item: item[0].encode("utf-8")):
        name = rel.encode("utf-8")
        expected.update(len(name).to_bytes(8, "big") + name + b"\x00")
        expected.update(len(body).to_bytes(8, "big") + hashlib.sha256(body).digest())
    assert [rel for rel, _ in sorted(bodies, key=lambda item: item[0].encode())] == [
        "Z",
        "a-b",
        "a/x",
        "\u20ac",
    ]
    assert HASHER.hash(tree) == expected.hexdigest()
    assert HASHER.hash(tree) == adrhash.folder_hash(tree)


def test_core_ignores_empty_folders_and_links_like_the_independent_hasher(tmp_path: Path) -> None:
    copy = tmp_path / "pr-tools"
    shutil.copytree(PR_TOOLS, copy)
    (copy / "empty-dir").mkdir()
    (copy / "nested" / "deeper").mkdir(parents=True)
    if HAS_EXECUTE_BIT:
        (copy / "link-to-file").symlink_to(copy / "README.md")
        (copy / "link-to-dir").symlink_to(copy / "skills")
        (copy / "dangling").symlink_to(copy / "missing")
    assert HASHER.hash(copy) == oracles.PLUGIN_HASHES["pr-tools"]
    assert adrhash.folder_hash(copy) == oracles.PLUGIN_HASHES["pr-tools"]


def test_the_manifest_lists_the_pinned_files_of_the_data_analyst_plugin() -> None:
    manifest = tree_manifest(DATA_ANALYST, budget_bytes=MAX_PLUGIN_BYTES)
    pinned = {
        rel.removeprefix(DATA_ANALYST_REL): pin
        for rel, pin in oracles.EXPECTED_FILES.items()
        if rel.startswith(DATA_ANALYST_REL)
    }
    listed = {digest.rel: digest for digest in manifest.files}
    assert set(listed) == set(pinned)
    assert [digest.rel for digest in manifest.files] == sorted(listed, key=lambda rel: rel.encode())
    for rel, (size, sha256, mode) in pinned.items():
        assert listed[rel].size == size
        assert listed[rel].sha256 == sha256
        if HAS_EXECUTE_BIT:
            assert listed[rel].executable == bool(mode & 0o111)
    assert manifest.total_bytes == sum(size for size, _sha256, _mode in pinned.values())
    assert manifest.folder_hash == HASHER.manifest(DATA_ANALYST).folder_hash
    assert manifest.folder_hash == HASHER.hash(DATA_ANALYST)


# --- canonical JSON: core and a three-line stdlib encoding against the spec golden ---------------


def _stdlib_canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def test_canonical_json_golden_holds_for_core_and_for_the_stdlib_encoding() -> None:
    value = oracles.CANONICAL_JSON_INPUT
    stdlib = _stdlib_canonical(value)
    assert hashlib.sha256(stdlib).hexdigest() == oracles.CANONICAL_JSON_GOLDEN
    assert canonical_json(value) == stdlib
    assert hashlib.sha256(canonical_json(value)).hexdigest() == oracles.CANONICAL_JSON_GOLDEN
    assert canonical_sha256(value) == oracles.CANONICAL_JSON_GOLDEN


def test_canonical_json_bytes_for_the_spec_input_are_this_literal() -> None:
    assert canonical_json({"a": 1, "b": [1, 2], "c": {"y": 1, "x": 2}}) == (
        b'{"a":1,"b":[1,2],"c":{"x":2,"y":1}}'
    )


def test_canonical_sha256_is_bare_lowercase_hex_with_no_prefix() -> None:
    digest = canonical_sha256({"k": "v"})
    assert _is_hex64(digest)
    assert not digest.startswith(oracles.HASH_PREFIX)
    assert oracles.HASH_PREFIX + digest == "sha256:" + hashlib.sha256(b'{"k":"v"}').hexdigest()


def test_canonical_json_ignores_key_order_at_every_depth() -> None:
    forward = {"a": 1, "b": [{"y": 1, "x": 2}], "c": {"q": 0, "p": 9}}
    backward = {"c": {"p": 9, "q": 0}, "b": [{"x": 2, "y": 1}], "a": 1}
    assert list(forward) != list(backward)
    assert canonical_json(forward) == canonical_json(backward) == _stdlib_canonical(forward)
    assert canonical_sha256(forward) == canonical_sha256(backward)


def test_canonical_json_keeps_non_ascii_as_utf8_and_refuses_nan() -> None:
    assert canonical_json({"k": "\u00e9\u20ac"}) == '{"k":"\u00e9\u20ac"}'.encode()
    assert canonical_json({"k": "\u00e9\u20ac"}) == _stdlib_canonical({"k": "\u00e9\u20ac"})
    with pytest.raises(ValueError):
        canonical_json({"k": math.nan})
    with pytest.raises(ValueError):
        canonical_sha256({"k": math.inf})


# --- Wilson: the spec vectors and a stdlib formula against core.stats ----------------------------

Z95: Final = NormalDist().inv_cdf(0.975)


def _stdlib_wilson(successes: int, trials: int) -> tuple[float, float]:
    if trials == 0:
        return (0.0, 1.0)
    p = successes / trials
    z2 = Z95 * Z95
    denominator = 1 + z2 / trials
    centre = p + z2 / (2 * trials)
    margin = Z95 * math.sqrt(p * (1 - p) / trials + z2 / (4 * trials * trials))
    return (max(0.0, (centre - margin) / denominator), min(1.0, (centre + margin) / denominator))


@pytest.mark.parametrize(("successes", "trials", "lower", "upper"), oracles.WILSON_VECTORS)
def test_core_wilson_matches_the_spec_vectors(
    successes: int, trials: int, lower: float | None, upper: float | None
) -> None:
    got_lower, got_upper = wilson_interval(successes, trials)
    if lower is not None:
        assert got_lower == pytest.approx(lower, abs=oracles.WILSON_TOLERANCE)
    if upper is not None:
        assert got_upper == pytest.approx(upper, abs=oracles.WILSON_TOLERANCE)


def test_core_wilson_uses_the_95_percent_level_by_default() -> None:
    assert wilson_interval(8, 12) == wilson_interval(8, 12, 0.05)
    assert abs(Z95 - 1.959964) < 1e-6


def test_core_wilson_equals_the_stdlib_formula_and_contains_the_proportion() -> None:
    for trials in range(0, 61):
        for successes in range(0, trials + 1):
            lower, upper = wilson_interval(successes, trials)
            expected_lower, expected_upper = _stdlib_wilson(successes, trials)
            assert lower == pytest.approx(expected_lower, abs=1e-9), (successes, trials)
            assert upper == pytest.approx(expected_upper, abs=1e-9), (successes, trials)
            if trials:
                assert lower <= successes / trials <= upper, (successes, trials)


def test_the_stdlib_wilson_reproduces_the_spec_vectors_too() -> None:
    for successes, trials, lower, upper in oracles.WILSON_VECTORS:
        got_lower, got_upper = _stdlib_wilson(successes, trials)
        if lower is not None:
            assert got_lower == pytest.approx(lower, abs=oracles.WILSON_TOLERANCE)
        if upper is not None:
            assert got_upper == pytest.approx(upper, abs=oracles.WILSON_TOLERANCE)


def test_smallest_clean_n_is_16_for_the_lower_bound_in_core() -> None:
    clean = oracles.WILSON_SMALLEST_CLEAN_N
    assert clean == 16
    assert wilson_interval(clean - 1, clean - 1)[0] < oracles.WILSON_CLEAN_LB_MIN
    assert wilson_interval(clean, clean)[0] >= oracles.WILSON_CLEAN_LB_MIN
    first = next(n for n in range(1, 200) if wilson_interval(n, n)[0] >= 0.80)
    assert first == clean


def test_zero_failures_need_35_invocations_for_an_upper_bound_of_at_most_a_tenth() -> None:
    # DERIVED: the spec states the 35 but gives no vector for (0, 34) or (0, 35).
    smallest = oracles.WILSON_SMALLEST_ZERO_FAILURE_N
    assert smallest == 35
    assert wilson_interval(0, 34)[1] > oracles.WILSON_ERROR_UB_MAX
    assert wilson_interval(0, 35)[1] <= oracles.WILSON_ERROR_UB_MAX
    first = next(n for n in range(1, 200) if wilson_interval(0, n)[1] <= 0.10)
    assert first == smallest


def test_two_failures_in_80_pass_the_error_gate_and_three_fail_it() -> None:
    assert wilson_interval(2, 80)[1] <= oracles.WILSON_ERROR_UB_MAX
    assert wilson_interval(3, 80)[1] > oracles.WILSON_ERROR_UB_MAX
    assert wilson_interval(0, 0)[1] > oracles.WILSON_ERROR_UB_MAX


# --- quality composite: the 4.2 weights and the section 6 components ----------------------------

SPEC_WEIGHTS: Final = {
    "lint": 0.10,
    "eval": 0.25,
    "ablation": 0.20,
    "usage": 0.10,
    "retention": 0.15,
    "error": 0.10,
    "cost": 0.05,
    "freshness": 0.05,
}
SPEC_COMPOSITES: Final = {
    "data-analyst-pass": (0.8076, False),
    "data-analyst-fail-error": (0.8058, False),
    "data-analyst-low-n": (0.7958, True),
}
SPEC_ABLATION_VALUES: Final = {
    "helps": 1.0,
    "borderline": 0.75,
    "absorbed": 0.5,
    "hurts": 0.0,
    "none": 0.25,
}
SPEC_MIN_N: Final = {"eval_runs": 5, "activated_users": 10, "invocations": 20}
SPEC_DOMAIN_BUDGET_TOKENS: Final = 10000
SPEC_HALF_LIFE_DAYS: Final = 90
STAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"
ROUNDING_HALF_STEP: Final = 5e-5  # the spec prints four decimals


def _composite(components: Mapping[str, float | None]) -> tuple[float, bool]:
    known = {name: value for name, value in components.items() if value is not None}
    total = sum(SPEC_WEIGHTS[name] * value for name, value in known.items())
    return total / sum(SPEC_WEIGHTS[name] for name in known), len(known) < len(components)


def test_the_spec_weights_sum_to_one_and_name_the_eight_components() -> None:
    assert set(SPEC_WEIGHTS) == {
        "lint",
        "eval",
        "ablation",
        "usage",
        "retention",
        "error",
        "cost",
        "freshness",
    }
    assert sum(SPEC_WEIGHTS.values()) == pytest.approx(1.0)
    assert 1.0 - SPEC_WEIGHTS["error"] == pytest.approx(0.90)


@pytest.mark.parametrize("name", sorted(SPEC_COMPOSITES))
def test_composite_recomputes_from_the_spec_weights_and_component_values(name: str) -> None:
    expected, provisional = SPEC_COMPOSITES[name]
    components = dict(oracles.COMPOSITE_ROWS[name].components)
    assert set(components) == set(SPEC_WEIGHTS)
    composite, is_provisional = _composite(components)
    assert composite == pytest.approx(expected, abs=ROUNDING_HALF_STEP)
    assert is_provisional is provisional
    assert oracles.COMPOSITE_ROWS[name].composite == expected
    assert oracles.COMPOSITE_ROWS[name].provisional is provisional


def test_the_failing_error_component_is_one_minus_the_wilson_upper_bound_of_3_in_80() -> None:
    # DERIVED: the spec gives only the composite 0.8058 and the UB 0.1045 (error = 1 - 0.1045).
    error = 1 - wilson_interval(3, 80)[1]
    assert error == pytest.approx(0.8955, abs=oracles.WILSON_TOLERANCE)
    components = {**oracles.COMPOSITE_ROWS["data-analyst-pass"].components, "error": error}
    composite, provisional = _composite(components)
    assert composite == pytest.approx(0.8058, abs=ROUNDING_HALF_STEP)
    assert provisional is False


def test_an_unknown_error_component_renormalises_over_the_weight_0_90() -> None:
    components = dict(oracles.COMPOSITE_ROWS["data-analyst-low-n"].components)
    assert components["error"] is None
    known = {name: value for name, value in components.items() if value is not None}
    assert sum(SPEC_WEIGHTS[name] for name in known) == pytest.approx(0.90)
    weighted = sum(SPEC_WEIGHTS[name] * value for name, value in known.items())
    assert weighted / 0.90 == pytest.approx(0.7958, abs=ROUNDING_HALF_STEP)
    assert weighted != pytest.approx(0.7958, abs=oracles.WILSON_TOLERANCE)  # not divided by 1.00


def test_the_ablation_aggregate_examples_of_section_6() -> None:
    def mean_of(verdicts: Mapping[str, str]) -> float:
        return sum(SPEC_ABLATION_VALUES[verdict] for verdict in verdicts.values()) / len(verdicts)

    first = mean_of({"m1": "helps", "m2": "borderline"})
    second = mean_of({"m1": "helps", "m2": "none"})
    assert (first, second) == (0.875, 0.625)
    assert (first + second) / 2 == 0.75
    assert [verdicts for verdicts, _ in oracles.ABLATION_AGGREGATES] == [
        {"m1": "helps", "m2": "borderline"},
        {"m1": "helps", "m2": "none"},
    ]


def _stamp(value: str) -> datetime:
    parsed = datetime.strptime(value, STAMP_FORMAT)
    assert parsed.strftime(STAMP_FORMAT) == value
    return parsed


def _components_from_signals(signals: Mapping[str, Any]) -> dict[str, float | None]:
    """The eight components from a signals file by the 5.6 formulas, with core's Wilson."""
    now = _stamp(oracles.NOW)
    lint = signals["lint"]
    runs = signals["eval"]
    usage = signals["usage"]
    retention = signals["retention"]
    errors = signals["errors"]
    skills = signals["ablation"]
    per_skill = [
        sum(SPEC_ABLATION_VALUES[verdict] for verdict in skill["verdicts"].values())
        / len(skill["verdicts"])
        for skill in skills
    ]
    days = (now - _stamp(runs["last_pass_at"])).days
    reach = math.log(1 + usage["users_28d"]) / math.log(1 + max(usage["p95_users_28d_in_tier"], 10))
    return {
        "lint": lint["nonblocking_passed"] / lint["nonblocking_total"],
        "eval": (
            wilson_interval(runs["runs_passed"], runs["runs_total"])[0]
            if runs["runs_total"] >= SPEC_MIN_N["eval_runs"]
            else None
        ),
        "ablation": sum(per_skill) / len(per_skill),
        "usage": min(1.0, reach),
        "retention": (
            wilson_interval(retention["retained"], retention["activated"])[0]
            if retention["activated"] >= SPEC_MIN_N["activated_users"]
            else None
        ),
        "error": (
            1 - wilson_interval(errors["failed"], errors["invocations"])[1]
            if errors["invocations"] >= SPEC_MIN_N["invocations"]
            else None
        ),
        "cost": 1 - min(1.0, signals["median_tokens_per_use"] / SPEC_DOMAIN_BUDGET_TOKENS),
        "freshness": 2 ** (-days / SPEC_HALF_LIFE_DAYS),
    }


@pytest.mark.parametrize("name", sorted(SPEC_COMPOSITES))
def test_the_signals_files_give_the_section_6_components_and_composite(name: str) -> None:
    text = (ROOT / "signals" / f"{name}.json").read_text(encoding="utf-8")
    components = _components_from_signals(json.loads(text))
    expected = oracles.COMPOSITE_ROWS[name].components
    assert set(components) == set(expected)
    for component, value in components.items():
        if expected[component] is None:
            assert value is None, component
        else:
            assert value == pytest.approx(expected[component], abs=oracles.WILSON_TOLERANCE)
    composite, provisional = _composite(components)
    assert composite == pytest.approx(SPEC_COMPOSITES[name][0], abs=oracles.WILSON_TOLERANCE)
    assert provisional is SPEC_COMPOSITES[name][1]
