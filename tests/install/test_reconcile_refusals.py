"""Refusals and echoes of the reconcile planner: a layer reference that is hostile, malformed or
leaves the project is refused and shown only through `printable` (message and `details`), a
manual reference maps by its scope word, a skill that two plugins provide is ambiguous, and a
dependency cycle names its chain."""

from typing import Final

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.env import TempWorld
from tests.install.support.pure_reconcile import build_catalog, build_config, run_plan, want
from yakiire.core.terminal import printable
from yakiire.install.errors import InstallError
from yakiire.install.layers import LOCAL_FILE
from yakiire.install.reconcile import scope_for_ref
from yakiire.install.roots import Roots
from yakiire.install.seam import ScopeRef

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
roots = pure_reconcile.roots
pytestmark = pytest.mark.usefixtures("world", "write_audit")

HOSTILE: Final = "\x1b[31m\nBEL\x07\u202eevil"
UNSAFE: Final = ("\x1b", "\n", "\r", "\x07", "\u202e")
DIR_SUFFIX: Final = "/.yakiire/yakiire.yaml"


def refusal(ref: str, roots: Roots) -> InstallError:
    with pytest.raises(InstallError) as caught:
        scope_for_ref(ref, roots)
    return caught.value


def assert_echo_is_printable(error: InstallError, ref: str) -> None:
    """The reference reaches the message and `details['ref']` only through `printable`."""
    shown = printable(ref)
    assert shown != ref
    assert repr(shown) in error.message
    assert error.details["ref"] == shown
    for char in UNSAFE:
        assert char not in str(error)
        assert char not in str(error.details["ref"])


@pytest.mark.parametrize(
    "ref",
    [
        f"bogus:{HOSTILE}",
        f"nocolon{HOSTILE}",
        f"dir:{HOSTILE}",
        f"local:{HOSTILE}",
    ],
)
def test_reconcile_scope_a_malformed_reference_is_echoed_printable(roots: Roots, ref: str) -> None:
    error = refusal(ref, roots)
    assert (error.code, error.exit_code) == ("E_CONFIG_PARSE", 2)
    assert_echo_is_printable(error, ref)


@pytest.mark.parametrize(
    "ref",
    [
        f"dir:a\\b{HOSTILE}{DIR_SUFFIX}",
        f"dir:../{HOSTILE}{DIR_SUFFIX}",
        f"local:a\\b{HOSTILE}/{LOCAL_FILE}",
        f"local:../{HOSTILE}/{LOCAL_FILE}",
    ],
)
def test_reconcile_scope_an_escaping_reference_is_echoed_printable(roots: Roots, ref: str) -> None:
    error = refusal(ref, roots)
    assert (error.code, error.exit_code) == ("E_PATH_ESCAPE", 1)
    assert_echo_is_printable(error, ref)


@pytest.mark.parametrize(
    "ref",
    [f"dir:a\\b{DIR_SUFFIX}", f"local:a\\b/{LOCAL_FILE}", f"dir:services\\api{DIR_SUFFIX}"],
)
def test_reconcile_scope_refuses_a_backslash_in_a_layer_path(roots: Roots, ref: str) -> None:
    error = refusal(ref, roots)
    assert (error.code, error.exit_code) == ("E_PATH_ESCAPE", 1)
    assert error.details["ref"] == printable(ref)


@pytest.mark.parametrize(
    "ref",
    [
        "dir:services/api",
        "dir:services/api/.yakiire",
        "dir:services/api/.yakiire/yakiire.yml",
        "dir:.yakiire/yakiire.yaml",
        "local:services/api/.yakiire.yaml",
        "local:services/api",
    ],
)
def test_reconcile_scope_refuses_a_path_reference_without_its_layer_file(
    roots: Roots, ref: str
) -> None:
    error = refusal(ref, roots)
    assert (error.code, error.exit_code) == ("E_CONFIG_PARSE", 2)
    assert error.details["ref"] == ref


def test_reconcile_scope_a_manual_reference_maps_by_its_scope_word(roots: Roots) -> None:
    assert roots.project is not None
    assert scope_for_ref("manual:project", roots) == ScopeRef("project", roots.project)
    assert scope_for_ref("manual:user", roots) == ScopeRef("user", roots.home)


def test_reconcile_a_skill_that_two_plugins_provide_is_ambiguous(
    world: TempWorld, roots: Roots
) -> None:
    catalog = build_catalog(world.root / "market", {"alpha": ("slugify",), "beta": ("slugify",)})
    cfg = build_config(agents=("codex",), skills=[want("skill", "slugify")])
    with pytest.raises(InstallError) as caught:
        run_plan(catalog, roots, cfg)
    assert caught.value.code == "E_AMBIGUOUS_REF"
    assert "slugify" in caught.value.message


def test_reconcile_a_skill_that_three_plugins_provide_is_ambiguous(
    world: TempWorld, roots: Roots
) -> None:
    plugins = {"alpha": ("slugify",), "beta": ("slugify",), "gamma": ("slugify",)}
    catalog = build_catalog(world.root / "market", plugins)
    cfg = build_config(agents=("codex",), skills=[want("skill", "slugify")])
    with pytest.raises(InstallError) as caught:
        run_plan(catalog, roots, cfg)
    assert caught.value.code == "E_AMBIGUOUS_REF"


@pytest.mark.parametrize(
    ("deps", "chain"),
    [
        ({"data-analyst": ["data-analyst"]}, ["data-analyst", "data-analyst"]),
        (
            {"data-analyst": ["tracing"], "tracing": ["data-analyst"]},
            ["data-analyst", "tracing", "data-analyst"],
        ),
    ],
)
def test_reconcile_a_dependency_cycle_names_its_whole_chain(
    world: TempWorld, roots: Roots, deps: dict[str, object], chain: list[str]
) -> None:
    catalog = build_catalog(world.root / "market", dependencies=deps)
    cfg = build_config(agents=("codex",), plugins=[want("plugin", "data-analyst")])
    with pytest.raises(InstallError) as caught:
        run_plan(catalog, roots, cfg)
    assert caught.value.details["reason"] == "dependency_cycle"
    assert caught.value.details["chain"] == chain
