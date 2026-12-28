"""CT-09, the provenance levels that S12 computes and S02 gates on.

`provenance_level` answers 0 to 3; S02 reads each of those into `GateEvidence.provenance_level`
and row C11 compares it with `min_provenance_level`, 0 by default; no S02 module imports
`yakiire.supplychain` when it runs.
"""

import ast
import dataclasses
import itertools
import json
import os
import subprocess
import sys
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from typing import Any, Final, Literal

import pytest

from tests.market import oracles
from tests.support.paths import REPO_ROOT
from yakiire.core.errors import YakiireError
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.gates import evaluate_gates
from yakiire.market.models import Tier
from yakiire.market.signals import parse_gate_evidence
from yakiire.supplychain.policy import TrustedSigner
from yakiire.supplychain.provenance import MAX_LEVEL, ProvenanceResult, provenance_level

SIGNALS: Final = oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json"
S02_PACKAGES: Final = ("market", "marketcli")


def _signer(max_level: int, workflow: str | None) -> TrustedSigner:
    known: dict[str, Any] = {
        "id": "ci",
        "identity": "https://example.invalid/ci",
        "issuer": "https://issuer.invalid",
        "backend": "cosign",
        "max_level": max_level,
        "signer_workflow": workflow,
    }
    names = {field.name for field in dataclasses.fields(TrustedSigner)}
    extra = {
        field.name: None for field in dataclasses.fields(TrustedSigner) if field.name not in known
    }
    return TrustedSigner(
        **{key: value for key, value in {**extra, **known}.items() if key in names}
    )


def _levels() -> set[int]:
    found: set[int] = set()
    repo_checks: tuple[Literal["ok", "mismatch", "skipped"] | None, ...] = (
        "ok",
        "mismatch",
        "skipped",
        None,
    )
    cases = itertools.product(
        (True, False),
        (True, False),
        repo_checks,
        (-1, 0, 1, 2, 3, 4, 9),
        (None, "release.yml"),
        (True, False),
        (True, False),
    )
    for verified, same, repo, max_level, workflow, matches, pinned in cases:
        signer = _signer(max_level, workflow)
        result = ProvenanceResult(
            verified=verified,
            backend=signer.backend,
            subject="index.json",
            subject_sha256="a" * 64,
            checked_sha256=("a" if same else "b") * 64,
            signer_id=signer.id,
            identity=signer.identity,
            issuer=signer.issuer,
            repo_id_check=repo,
        )
        for given, by in ((result, signer), (None, None), (result, None)):
            found.add(
                provenance_level(given, hash_matches_index=matches, commit_pinned=pinned, signer=by)
            )
    return found


def _evidence(level: object) -> Any:
    data = json.loads(SIGNALS.read_text(encoding="utf-8"))
    assert "provenance_level" in data
    return parse_gate_evidence({**data, "provenance_level": level})


def _minimums(value: object) -> Iterator[int]:
    """Every `min_provenance_level` below the config value `value`."""
    if dataclasses.is_dataclass(value):
        for field in dataclasses.fields(value):
            inner = getattr(value, field.name)
            if field.name == "min_provenance_level" and inner is not None:
                yield inner
            else:
                yield from _minimums(inner)
    elif isinstance(value, Mapping):
        for inner in value.values():
            yield from _minimums(inner)


def _with_minimum(minimum: int) -> MarketConfig:
    """The default configuration with `min_provenance_level` of the core gates set, which the
    always-on gates take over when they set none."""
    gates = DEFAULT_CONFIG.gates
    core = dataclasses.replace(gates.core, min_provenance_level=minimum)
    return dataclasses.replace(DEFAULT_CONFIG, gates=dataclasses.replace(gates, core=core))


def test_s02_reads_each_level_that_s12_answers() -> None:
    assert MAX_LEVEL == 3
    levels = _levels()
    assert levels == set(range(MAX_LEVEL + 1))
    for level in sorted(levels):
        assert _evidence(level).provenance_level == level


@pytest.mark.parametrize("value", [-1, True, 1.5, "1", None])
def test_s02_refuses_the_listed_values(value: object) -> None:
    with pytest.raises(YakiireError):
        _evidence(value)


def test_c11_compares_the_level_with_the_minimum_which_is_zero_by_default() -> None:
    defaults = set(_minimums(DEFAULT_CONFIG))
    assert defaults == {0}
    now = datetime(2026, 12, 20, tzinfo=UTC)
    targets = (Tier.CORE, Tier.ALWAYS_ON)
    levels = range(MAX_LEVEL + 1)
    for target, level, minimum in itertools.product(targets, levels, levels):
        result = evaluate_gates(target, _evidence(level), _with_minimum(minimum), now=now)
        (row,) = [row for row in result.rows if row.id == "C11"]
        assert row.passed is (level >= minimum), (target, level, minimum)


def _runtime_imports(tree: ast.AST) -> Iterator[str]:
    """Module names imported by code that runs: an `if TYPE_CHECKING:` body does not."""
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, ast.If) and "TYPE_CHECKING" in ast.dump(node.test):
            for other in node.orelse:
                yield from _runtime_imports(other)
            continue
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield node.module
            yield from (f"{node.module}.{alias.name}" for alias in node.names)
        yield from _runtime_imports(node)


def test_no_s02_module_imports_the_supply_chain_when_it_runs() -> None:
    source = REPO_ROOT / "src"
    paths = [p for name in S02_PACKAGES for p in (source / "yakiire" / name).rglob("*.py")]
    assert paths
    offenders = {
        path.relative_to(source).as_posix()
        for path in paths
        for module in _runtime_imports(ast.parse(path.read_text(encoding="utf-8")))
        if module.startswith("yakiire.supplychain")
    }
    assert offenders == set()
    modules = [
        ".".join(p.relative_to(source).with_suffix("").parts).removesuffix(".__init__")
        for p in paths
    ]
    program = (
        "import importlib, sys\n"
        "for name in sys.argv[1:]:\n"
        "    importlib.import_module(name)\n"
        "print(sorted(m for m in sys.modules if m.startswith('yakiire.supplychain')))\n"
    )
    done = subprocess.run(
        [sys.executable, "-B", "-c", program, *modules],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "PYTHONPATH": str(source)},
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]"
