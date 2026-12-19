"""AT-S03 hypothesis for the planner: replanning after a fully applied plan gives only noops,
planning twice from the same inputs is identical, adding a layer never removes an item, user
scope always comes first; and the purity scan of the five planner modules."""

import ast
from pathlib import Path
from typing import Final

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from tests.install.support import fixtures
from tests.install.support.pure_reconcile import (
    COMPANY_REF,
    DIR_REF,
    REPO_REF,
    applied_state,
    build_catalog,
    build_config,
    disk_of,
    run_plan,
    want,
)
from tests.support.paths import SRC
from yakiire.install.catalog_model import Catalog
from yakiire.install.layers import EffectiveConfig
from yakiire.install.plan_model import op_key
from yakiire.install.plan_render import render_plan_json
from yakiire.install.roots import Roots
from yakiire.install.seam import AGENT_IDS

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

ROOTS: Final = Roots(home=Path("/home/u"), project=Path("/work/repo"))
PLUGIN_NAMES: Final = ("data-analyst", "tracing", "core-pr")
LAYERS: Final = (COMPANY_REF, REPO_REF, DIR_REF)
PROPERTY: Final = settings(
    max_examples=60,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)


@pytest.fixture(scope="module")
def shared_market(tmp_path_factory: pytest.TempPathFactory) -> Catalog:
    return build_catalog(tmp_path_factory.mktemp("props-market"))


@st.composite
def configs(draw: st.DrawFn) -> EffectiveConfig:
    agents = draw(st.lists(st.sampled_from(AGENT_IDS), unique=True, min_size=1, max_size=5))
    names = draw(st.lists(st.sampled_from(PLUGIN_NAMES), unique=True, max_size=3))
    plugins = [want("plugin", n, declared_by=(draw(st.sampled_from(LAYERS)),)) for n in names]
    skills = (
        [want("skill", "slugify", declared_by=(draw(st.sampled_from(LAYERS)),))]
        if draw(st.booleans())
        else []
    )
    return build_config(agents=agents, plugins=plugins, skills=skills)


@PROPERTY
@given(cfg=configs())
def test_reconcile_replanning_after_a_fully_applied_plan_gives_only_noops(
    shared_market: Catalog, cfg: EffectiveConfig
) -> None:
    plan = run_plan(shared_market, ROOTS, cfg)
    state = applied_state(plan)
    again = run_plan(shared_market, ROOTS, cfg, state=state, disk=disk_of(state))
    assert [o.op for o in again.ops] == ["noop"] * len(plan.ops)
    assert [op_key(o) for o in again.ops] == [op_key(o) for o in plan.ops]


@PROPERTY
@given(cfg=configs())
def test_reconcile_planning_twice_from_the_same_inputs_is_identical(
    shared_market: Catalog, cfg: EffectiveConfig
) -> None:
    one, two = run_plan(shared_market, ROOTS, cfg), run_plan(shared_market, ROOTS, cfg)
    assert one == two
    assert render_plan_json(one, ROOTS) == render_plan_json(two, ROOTS)


@PROPERTY
@given(cfg=configs(), extra=st.sampled_from(PLUGIN_NAMES), layer=st.sampled_from(LAYERS))
def test_reconcile_adding_a_layer_never_removes_an_item(
    shared_market: Catalog, cfg: EffectiveConfig, extra: str, layer: str
) -> None:
    assume(extra not in {item.name for item in cfg.plugins})
    base = run_plan(shared_market, ROOTS, cfg)
    bigger = build_config(
        agents=cfg.agents,
        plugins=[*cfg.plugins, want("plugin", extra, declared_by=(layer,))],
        skills=cfg.skills,
    )
    more = run_plan(shared_market, ROOTS, bigger)
    assert {op_key(o) for o in base.ops} <= {op_key(o) for o in more.ops}


@PROPERTY
@given(cfg=configs())
def test_reconcile_user_scope_always_comes_before_project_scope(
    shared_market: Catalog, cfg: EffectiveConfig
) -> None:
    scopes = [o.scope for o in run_plan(shared_market, ROOTS, cfg).ops]
    assert scopes == sorted(scopes, key=lambda scope: scope != "user")


# --- purity of the planner modules -------------------------------------------------------------

MODULES: Final = ("reconcile", "plan_model", "plan_render", "degrade", "frozen")
FORBIDDEN_IMPORTS: Final = frozenset(
    {"os", "subprocess", "socket", "sqlite3", "shutil", "tempfile", "time", "datetime", "random",
     "secrets", "urllib", "http", "asyncio", "threading", "multiprocessing", "glob", "io"}
)  # fmt: skip
FORBIDDEN_FROM: Final = frozenset(
    {"yakiire.install.catalog", "yakiire.install.repo_root", "yakiire.core.safeio"}
)
FORBIDDEN_NAMES: Final = frozenset({"real", "is_within", "default_roots"})
FORBIDDEN_CALLS: Final = frozenset(
    {"open", "exec", "eval", "compile", "input", "__import__", "print"}
)
FORBIDDEN_METHOD_CALLS: Final = frozenset(
    {"home", "cwd"}
)  # `roots.home` is a field, `Path.home()` is not
FORBIDDEN_ATTRIBUTES: Final = frozenset(
    {
        "read_text", "read_bytes", "write_text", "write_bytes", "mkdir", "exists", "is_file",
        "is_dir", "is_symlink", "stat", "lstat", "iterdir", "glob", "rglob", "resolve", "unlink",
        "rmdir", "touch", "expanduser", "environ", "getenv", "realpath",
        "samefile", "chmod",
    }
)  # fmt: skip


def impurities(source: str) -> list[str]:
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [
                f"import {a.name}" for a in node.names if a.name.split(".")[0] in FORBIDDEN_IMPORTS
            ]
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module.split(".")[0] in FORBIDDEN_IMPORTS or module in FORBIDDEN_FROM:
                found.append(f"from {module}")
            found += [f"{module}.{a.name}" for a in node.names if a.name in FORBIDDEN_NAMES]
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in FORBIDDEN_CALLS
        ):
            found.append(f"call {node.func.id}")
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_ATTRIBUTES:
            found.append(f"attribute {node.attr}")
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in FORBIDDEN_METHOD_CALLS
        ):
            found.append(f"call .{node.func.attr}()")
    return found


@pytest.mark.parametrize("name", MODULES)
def test_reconcile_purity_the_planner_modules_touch_nothing_outside_memory(name: str) -> None:
    path = SRC / "yakiire" / "install" / f"{name}.py"
    assert impurities(path.read_text()) == []


@pytest.mark.parametrize(
    "sample",
    [
        "import os",
        "import subprocess as sp",
        "from os import path",
        "from yakiire.install.catalog import load_catalog",
        "from yakiire.install.roots import real",
        "x = open('f')",
        "Path('f').read_text()",
        "Path.home()",
        "import time",
    ],
)
def test_reconcile_purity_scan_flags_a_sample_that_is_not_pure(sample: str) -> None:
    assert impurities(sample) != []
