"""CT-17: where the shared arithmetic of the market gates and the measures lives, and what it gives.

The Wilson bound of the market gates is `core.stats.wilson_interval`; the experiment bucket is
`core.arms`, a pure module; the percentiles of the measures are nearest rank, so each is a value
that was really seen.
"""

import ast
import dataclasses
import math
import random
from datetime import UTC, datetime
from fractions import Fraction
from pathlib import Path
from statistics import NormalDist
from typing import Final

import pytest

from tests.market import oracles
from tests.support.paths import SRC
from yakiire.core import arms, stats
from yakiire.market import demotion, gate_rows, quality
from yakiire.market.config_model import DEFAULT_CONFIG, effective_gates
from yakiire.market.gate_models import ErrorEvidence, EvalEvidence, RetentionEvidence
from yakiire.market.models import Tier
from yakiire.market.signals import parse_gate_evidence
from yakiire.telemetry import measures

PACKAGE: Final = SRC / "yakiire"
STATS_FILE: Final = PACKAGE / "core" / "stats.py"
ARMS_FILE: Final = PACKAGE / "core" / "arms.py"
VECTORS: Final = (
    (8, 10),
    (10, 10),
    (20, 20),
    (19, 20),
    (0, 0),
    (15, 15),
    (16, 16),
    (8, 12),
    (6, 12),
    (2, 80),
    (3, 80),
)
TOLERANCE: Final = 1e-4
OUTSIDE_WORLD: Final = frozenset(
    {
        "datetime",
        "io",
        "os",
        "pathlib",
        "random",
        "shutil",
        "socket",
        "sqlite3",
        "subprocess",
        "tempfile",
        "time",
        "yakiire.core.clock",
        "yakiire.core.config",
        "yakiire.core.db",
        "yakiire.core.proc",
        "yakiire.core.safeio",
        "yakiire.core.settings",
    }
)


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"))


def _imports(tree: ast.Module) -> set[str]:
    """Every module name the tree imports, `from a import b` counted as both `a` and `a.b`."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def _textbook_wilson(k: int, n: int) -> tuple[float, float]:
    """The interval written out again here, with nothing taken from the module under test."""
    if n == 0:
        return 0.0, 1.0
    z = NormalDist().inv_cdf(0.975)
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return centre - half, centre + half


@pytest.mark.parametrize(("k", "n"), VECTORS)
def test_the_wilson_vectors_agree_with_the_formula(k: int, n: int) -> None:
    assert stats.wilson_interval(k, n) == pytest.approx(_textbook_wilson(k, n), abs=TOLERANCE)


@pytest.mark.parametrize("module", [demotion, gate_rows, quality])
def test_the_market_modules_hold_the_shared_wilson_function(module: object) -> None:
    assert vars(module)["wilson_interval"] is stats.wilson_interval


def test_the_bounds_of_the_gate_rows_and_the_quality_score_are_the_shared_ones() -> None:
    now = datetime(2026, 12, 20, tzinfo=UTC)
    fixture = oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json"
    ev = dataclasses.replace(
        parse_gate_evidence(fixture.read_bytes()),
        eval=EvalEvidence(180, 200, now),
        retention=RetentionEvidence(210, 120),
        errors=ErrorEvidence(400, 7),
    )
    score = quality.compute_quality(ev, DEFAULT_CONFIG, now=now)
    gates = effective_gates(DEFAULT_CONFIG, Tier.CORE)

    rows = [row(ev, gates, score, now) for row in (gate_rows.c3_eval, gate_rows.c6_retention)]
    rows.append(gate_rows.c7_error(ev, gates, score, now))
    rows.append(demotion.d3_error_high(ev, DEFAULT_CONFIG.gates.demotion))
    observed = {row.id: row.observed["lb95" if "lb95" in row.observed else "ub95"] for row in rows}
    observed |= {name: score.components[name] for name in ("eval", "retention", "error")}

    passed = stats.wilson_interval(180, 200)[0]
    kept = stats.wilson_interval(120, 210)[0]
    failed = stats.wilson_interval(7, 400)[1]
    assert observed == {
        "C3": passed,
        "C6": kept,
        "C7": failed,
        "D3": failed,
        "eval": passed,
        "retention": kept,
        "error": 1.0 - failed,
    }


def test_no_second_wilson_implementation_exists() -> None:
    second: list[str] = []
    for path in sorted(PACKAGE.rglob("*.py")):
        if path == STATS_FILE:
            continue
        for node in ast.walk(_tree(path)):
            own_function = isinstance(node, ast.FunctionDef) and "wilson" in node.name.lower()
            own_quantile = isinstance(node, ast.Attribute) and node.attr == "inv_cdf"
            own_z = isinstance(node, ast.Constant) and node.value in (1.96, 1.959964)
            if isinstance(node, ast.expr | ast.stmt) and (own_function or own_quantile or own_z):
                second.append(f"{path.relative_to(SRC).as_posix()}:{node.lineno}")

    assert second == []


def test_the_buckets_of_the_three_users_and_the_share_below_weight_500() -> None:
    three = [arms.assign_arm("01JEXP", f"user-{index}", 500)[1] for index in (1, 2, 3)]
    many = [arms.assign_arm("01JEXP", f"u{index:04d}", 500) for index in range(10_000)]

    assert three == [2558, 6713, 4717]
    assert sum(1 for arm, _ in many if arm == "candidate") == 524
    assert sum(1 for _, bucket in many if bucket < 500) == 524


def test_the_arms_module_cannot_reach_a_file_a_clock_a_database_or_the_system() -> None:
    tree = _tree(ARMS_FILE)
    called = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }

    assert _imports(tree) & OUTSIDE_WORLD == set()
    assert called & {"open", "eval", "exec", "__import__", "input", "print"} == set()


@pytest.mark.parametrize("q", [0.01, 0.5, 0.7, 0.9, 0.95, 0.99, 1.0])
def test_a_percentile_is_the_nearest_rank_member_of_the_input(q: float) -> None:
    numbers = random.Random(16)
    for size in range(1, 61):
        values = [numbers.randrange(-1_000_000, 1_000_000) for _ in range(size)]
        rank = math.ceil(Fraction(str(q)) * size)

        found = measures.nearest_rank(values, q)

        assert found == sorted(values)[rank - 1], (size, q)


def test_the_measures_take_no_statistics_from_the_gate_module() -> None:
    wanted = {"statistics", "yakiire.core.stats"}
    files = [*(PACKAGE / "telemetry").rglob("*.py"), *(PACKAGE / "dash").rglob("*.py")]
    assert PACKAGE / "telemetry" / "measures.py" in files

    importing = {
        path.relative_to(SRC).as_posix(): sorted(found)
        for path in sorted(files)
        if (found := _imports(_tree(path)) & wanted)
    }

    assert importing == {}
