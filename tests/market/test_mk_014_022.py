"""MK-014 evals counting and MK-022 readme.

What is pinned here:

- MK-014 counts a case only with a grader: `prompt.md` or `case.yaml` folders below the declared
  `experimental.evals` folder and `case.yaml` folders below `skills/*/yakiire-evals/`, graded by a
  `graders/*.md` file or a non-empty `graders` list of a `case.yaml`; a case without one is not
  counted and the message says how many were left out. The count is held to the tier minimum
  (0, 3 and 5 by default) of the JUDGING configuration, at the boundary on both sides.
- A declared folder that is absolute, goes up with `..`, has a backslash, goes through a symlink,
  is missing or is a file is the one error of the plugin; links inside the tree are never followed;
  the walk is capped by `max_files` and a `case.yaml` by `max_file_bytes`.
- MK-022 needs a regular `README.md` in every tier; core and always-on also need
  `maintainers_min` maintainers (equal passes) and, when configured, a `## Rollback` heading that
  is not inside a fenced code block (`###`, an indent, a longer word and a heading in a fence do
  not count). The domain tier is held to the README only.
- With the zero minimums of the fixture configuration `market-min` passes both checks, and with
  the default configuration the always-on plugin of that fixture does not (so the pass is real).

Mutants this module is written to catch: a case counted without a grader, `..` accepted in
`experimental.evals`, `## Rollback` matched inside a fence, `maintainers_min` compared with `<=`,
and the head configuration used in place of the judging one.
"""

import json
import os
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Final

import pytest

from tests.market.support import fixtures, prworld
from tests.market.support.fakechecks import make_context
from tests.market.support.fakes import FakeScanner
from tests.market.support.records import make_record
from yakiire.market.checks import registry
from yakiire.market.checks.evals import EvalsCheck
from yakiire.market.checks.readme import ReadmeCheck, has_rollback_heading
from yakiire.market.ci_model import CheckContext
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.ports import Ports
from yakiire.market.report import CheckFinding, Severity
from yakiire.market.signal_adapters import CoreSkillInspector

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

TIER_PATHS: Final = MappingProxyType(
    {
        Tier.DOMAIN: "plugins/domain/area/demo",
        Tier.CORE: "plugins/core/demo",
        Tier.ALWAYS_ON: "plugins/always-on/demo",
    }
)
CORE_PATH: Final = TIER_PATHS[Tier.CORE]
_ABSENT: Final = object()

# Three cases with a grader (c1, c4, k1) and four without (c2, c3, c5, k2); k3 is no case at all
# below yakiire-evals, where only case.yaml marks one.
MIXED_TREE: Final[Mapping[str, str]] = MappingProxyType(
    {
        "evals/c1/prompt.md": "p",
        "evals/c1/graders/g.md": "g",
        "evals/c2/prompt.md": "p",
        "evals/c3/case.yaml": "graders: []\n",
        "evals/c4/case.yaml": "graders:\n  - contains: ok\n",
        "evals/c5/case.yaml": "prompt: hi\n",
        "skills/s/yakiire-evals/k1/case.yaml": "graders:\n  - a\n",
        "skills/s/yakiire-evals/k2/case.yaml": "graders: []\n",
        "skills/s/yakiire-evals/k3/prompt.md": "p",
        "skills/s/yakiire-evals/k3/graders/x.md": "g",
    }
)
GRADED_IN_MIXED: Final = 3
UNGRADED_IN_MIXED: Final = 4


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


def _now() -> datetime:
    return datetime(2026, 12, 20, tzinfo=UTC)


def _write(root: Path, rel: str, text: str = "x\n") -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def _manifest(evals: object) -> str:
    data: dict[str, object] = {
        "name": "demo",
        "version": "1.0.0",
        "description": "Demo",
        "author": {"name": "Platform"},
        "license": "Apache-2.0",
    }
    if evals is not _ABSENT:
        data["experimental"] = {"evals": evals}
    return json.dumps(data)


def _plugin(
    root: Path,
    files: Mapping[str, str],
    *,
    evals: object = "evals",
    tier: Tier = Tier.CORE,
    maintainers: tuple[str, ...] = (),
) -> PluginRecord:
    path = TIER_PATHS[tier]
    _write(root, f"{path}/.claude-plugin/plugin.json", _manifest(evals))
    for rel, text in files.items():
        _write(root, f"{path}/{rel}", text)
    return make_record(
        path=path, tier=tier, area="area" if tier is Tier.DOMAIN else None, maintainers=maintainers
    )


def _graded(count: int, base: str = "evals") -> dict[str, str]:
    files = {f"{base}/keep.txt": "x"}
    for index in range(count):
        files[f"{base}/case{index}/prompt.md"] = "p"
        files[f"{base}/case{index}/graders/g.md"] = "g"
    return files


def _min_cases(*, domain: int = 0, core: int = 3, always_on: int = 5) -> MarketConfig:
    tiers = DEFAULT_CONFIG.tiers
    return replace(
        DEFAULT_CONFIG,
        tiers=replace(
            tiers,
            domain=replace(tiers.domain, min_eval_cases=domain),
            core=replace(tiers.core, min_eval_cases=core),
            always_on=replace(tiers.always_on, min_eval_cases=always_on),
        ),
    )


def _gates(*, core: int = 1, always_on: int = 2, rollback: bool = True) -> MarketConfig:
    gates = DEFAULT_CONFIG.gates
    return replace(
        DEFAULT_CONFIG,
        gates=replace(
            gates,
            core=replace(gates.core, maintainers_min=core, rollback_heading=rollback),
            always_on=replace(gates.always_on, maintainers_min=always_on, rollback_heading=None),
        ),
    )


def _limits(**changes: int) -> MarketConfig:
    return replace(_min_cases(core=1), limits=replace(DEFAULT_CONFIG.limits, **changes))


def _context(
    root: Path, record: PluginRecord, cfg: MarketConfig, head_cfg: MarketConfig | None = None
) -> CheckContext:
    return make_context(
        root=root,
        cfg=cfg,
        head_cfg=cfg if head_cfg is None else head_cfg,
        plugins=(record,),
        selected=(record,),
    )


def _evals(
    root: Path,
    record: PluginRecord,
    cfg: MarketConfig = DEFAULT_CONFIG,
    head_cfg: MarketConfig | None = None,
) -> tuple[CheckFinding, ...]:
    return tuple(EvalsCheck().run(_context(root, record, cfg, head_cfg)))


def _readme(
    root: Path,
    record: PluginRecord,
    cfg: MarketConfig = DEFAULT_CONFIG,
    head_cfg: MarketConfig | None = None,
) -> tuple[CheckFinding, ...]:
    return tuple(ReadmeCheck().run(_context(root, record, cfg, head_cfg)))


def _link(target: Path, link: Path) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(target, link)


# --- MK-014: counting ---------------------------------------------------------------------------


def test_a_case_counts_only_with_a_grader_and_the_message_says_what_was_left_out(
    tmp_path: Path,
) -> None:
    record = _plugin(tmp_path, MIXED_TREE)
    assert _evals(tmp_path, record, _min_cases(core=GRADED_IN_MIXED)) == ()
    (item,) = _evals(tmp_path, record, _min_cases(core=GRADED_IN_MIXED + 1))
    assert (item.id, item.severity, item.skipped) == ("MK-014", Severity.ERROR, False)
    assert f"has {GRADED_IN_MIXED} eval cases with a grader" in item.message
    assert f"needs at least {GRADED_IN_MIXED + 1}" in item.message
    assert f"{UNGRADED_IN_MIXED} eval cases without a grader not counted" in item.message
    assert (item.plugin, item.path) == ("demo", f"{record.path}/evals")
    assert item.fix


@pytest.mark.parametrize(
    ("files", "counts"),
    [
        ({"evals/c/prompt.md": "p", "evals/c/graders/g.md": "g"}, True),
        ({"evals/c/prompt.md": "p", "evals/c/graders/g.txt": "g"}, False),
        ({"evals/c/prompt.md": "p", "evals/c/graders/sub/g.md": "g"}, False),
        ({"evals/c/prompt.md": "p", "evals/c/graders": "not a folder"}, False),
        ({"evals/c/prompt.md": "p", "evals/c/graders/.md": "g"}, False),
        ({"evals/c/prompt.md": "p"}, False),
        ({"evals/c/case.yaml": "graders:\n  - a\n"}, True),
        ({"evals/c/case.yaml": "graders: [a, b]\n"}, True),
        ({"evals/c/case.yaml": "graders: []\n"}, False),
        ({"evals/c/case.yaml": "graders: text\n"}, False),
        ({"evals/c/case.yaml": "graders: {a: b}\n"}, False),
        ({"evals/c/case.yaml": "graders: [a\n"}, False),
        ({"evals/c/case.yaml": "graders: [a]\ngraders: [b]\n"}, False),
        ({"evals/c/case.yaml": ""}, False),
        ({"evals/c/case.yaml": "- a\n- b\n"}, False),
        ({"evals/a/b/c/prompt.md": "p", "evals/a/b/c/graders/g.md": "g"}, True),
        ({"evals/c/prompt.md": "p", "evals/c/case.yaml": "graders: [a]\n"}, True),
    ],
)
def test_the_shape_of_a_grader_decides_whether_a_case_counts(
    tmp_path: Path, files: Mapping[str, str], counts: bool
) -> None:
    record = _plugin(tmp_path, {"evals/keep.txt": "x", **files})
    found = _evals(tmp_path, record, _min_cases(core=1))
    assert (found == ()) is counts
    assert not counts or _evals(tmp_path, record, _min_cases(core=2)) != ()


def test_a_folder_with_both_markers_is_one_case(tmp_path: Path) -> None:
    files = {"evals/c/prompt.md": "p", "evals/c/case.yaml": "graders: [a]\n"}
    record = _plugin(tmp_path, files)
    (item,) = _evals(tmp_path, record, _min_cases(core=2))
    assert "has 1 eval case with a grader" in item.message


def test_a_declared_folder_that_is_a_skill_evals_folder_counts_each_case_once(
    tmp_path: Path,
) -> None:
    files = {"skills/s/yakiire-evals/k1/case.yaml": "graders: [a]\n"}
    record = _plugin(tmp_path, files, evals="skills/s/yakiire-evals")
    (item,) = _evals(tmp_path, record, _min_cases(core=2))
    assert "has 1 eval case with a grader" in item.message


def test_without_a_declaration_only_the_skill_evals_folders_count(tmp_path: Path) -> None:
    files = {**_graded(3), "skills/s/yakiire-evals/k1/case.yaml": "graders: [a]\n"}
    record = _plugin(tmp_path, files, evals=_ABSENT)
    (item,) = _evals(tmp_path, record, _min_cases(core=2))
    assert "has 1 eval case with a grader" in item.message
    assert _evals(tmp_path, record, _min_cases(core=1)) == ()


@pytest.mark.parametrize(
    ("tier", "minimum"), [(Tier.DOMAIN, 0), (Tier.CORE, 3), (Tier.ALWAYS_ON, 5)]
)
def test_each_tier_is_held_to_its_own_minimum(tmp_path: Path, tier: Tier, minimum: int) -> None:
    enough = _plugin(tmp_path / "enough", _graded(minimum), tier=tier)
    assert _evals(tmp_path / "enough", enough) == ()
    if minimum:
        short = _plugin(tmp_path / "short", _graded(minimum - 1), tier=tier)
        (item,) = _evals(tmp_path / "short", short)
        assert f"the {tier} tier needs at least {minimum}" in item.message


def test_the_minimum_comes_from_the_judging_configuration(tmp_path: Path) -> None:
    record = _plugin(tmp_path, _graded(2))
    strict, lax = _min_cases(core=3), _min_cases(core=0)
    assert len(_evals(tmp_path, record, cfg=strict, head_cfg=lax)) == 1
    assert _evals(tmp_path, record, cfg=lax, head_cfg=strict) == ()


def test_a_plugin_whose_manifest_cannot_be_read_is_left_to_mk_004(tmp_path: Path) -> None:
    record = make_record(path=CORE_PATH)
    assert _evals(tmp_path, record, _min_cases(core=3)) == ()


# --- MK-014: the declared folder ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("declared", "phrase"),
    [
        ("/etc", "absolute"),
        ("../shared", "'..'"),
        ("evals/../evals", "'..'"),
        ("nope", "does not exist"),
        ("a\\b", "plain relative"),
        ("", "plain relative"),
        (".", "must name a folder"),
    ],
)
def test_a_declared_path_that_is_not_a_plain_inner_folder_is_the_one_error(
    tmp_path: Path, declared: str, phrase: str
) -> None:
    for rel, text in _graded(3, "plugins/core/shared").items():
        _write(tmp_path, rel, text)
    record = _plugin(tmp_path, _graded(3), evals=declared)
    (item,) = _evals(tmp_path, record)
    assert (item.id, item.severity, item.skipped) == ("MK-014", Severity.ERROR, False)
    assert item.message.startswith("experimental.evals")
    assert phrase in item.message
    assert (item.plugin, item.path) == ("demo", f"{record.path}/.claude-plugin/plugin.json")
    assert item.fix


def test_a_dot_and_a_trailing_slash_are_accepted(tmp_path: Path) -> None:
    record = _plugin(tmp_path, _graded(3), evals="./evals/")
    assert _evals(tmp_path, record) == ()


def test_a_declaration_that_is_not_text_is_left_to_mk_004(tmp_path: Path) -> None:
    record = _plugin(tmp_path, _graded(3), evals=["evals"], tier=Tier.DOMAIN)
    assert _evals(tmp_path, record) == ()


def test_a_symlink_on_the_declared_path_is_refused(tmp_path: Path) -> None:
    record = _plugin(tmp_path, _graded(3, "real"), evals="link")
    plugin_dir = tmp_path / record.path
    _link(plugin_dir / "real", plugin_dir / "link")
    (item,) = _evals(tmp_path, record)
    assert "goes through a symlink" in item.message


def test_a_symlink_in_the_middle_of_the_declared_path_is_refused(tmp_path: Path) -> None:
    record = _plugin(tmp_path, _graded(3, "holder/real"), evals="wrap/real")
    plugin_dir = tmp_path / record.path
    _link(plugin_dir / "holder", plugin_dir / "wrap")
    (item,) = _evals(tmp_path, record)
    assert "goes through a symlink" in item.message


def test_a_declared_file_is_not_a_folder(tmp_path: Path) -> None:
    record = _plugin(tmp_path, {"evals": "x"})
    (item,) = _evals(tmp_path, record)
    assert "is not a folder" in item.message


def test_links_inside_the_eval_folder_are_never_followed(tmp_path: Path) -> None:
    files = {**_graded(1, "outside"), "pm.md": "p", "evals/c/graders/g.md": "g"}
    record = _plugin(tmp_path, files)
    plugin_dir = tmp_path / record.path
    _link(plugin_dir / "outside" / "case0", plugin_dir / "evals" / "linked-case")
    _link(plugin_dir / "pm.md", plugin_dir / "evals" / "c" / "prompt.md")
    (item,) = _evals(tmp_path, record, _min_cases(core=1))
    assert "has 0 eval cases with a grader" in item.message


def test_a_tree_past_the_max_files_limit_is_an_error_not_an_undercount(tmp_path: Path) -> None:
    record = _plugin(tmp_path, _graded(10))
    assert _evals(tmp_path, record, _limits(max_files=1000)) == ()
    (item,) = _evals(tmp_path, record, _limits(max_files=5))
    assert (item.id, item.severity) == ("MK-014", Severity.ERROR)
    assert "max_files" in item.message
    assert "(5)" in item.message


def test_a_case_yaml_over_the_byte_limit_proves_no_grader(tmp_path: Path) -> None:
    record = _plugin(tmp_path, {"evals/c/case.yaml": "graders:\n  - aaaaaaaaaaaaaaaa\n"})
    assert _evals(tmp_path, record, _limits(max_file_bytes=1024)) == ()
    (item,) = _evals(tmp_path, record, _limits(max_file_bytes=8))
    assert "has 0 eval cases with a grader" in item.message


def test_findings_name_repo_relative_paths_only(tmp_path: Path) -> None:
    record = _plugin(tmp_path, _graded(1), evals="nope")
    (item,) = _evals(tmp_path, record)
    assert item.path is not None
    assert not item.path.startswith("/")
    assert str(tmp_path) not in item.message


def test_both_checks_are_registered() -> None:
    found = {check.id: check for check in registry.all_checks()}
    assert isinstance(found["MK-014"], EvalsCheck)
    assert isinstance(found["MK-022"], ReadmeCheck)


# --- MK-022 -------------------------------------------------------------------------------------

MAINTAINERS: Final = ("@a", "@b", "@c")
NO_ROLLBACK_MESSAGE: Final = "README.md has no '## Rollback' heading outside a code block"
ALL_TIERS: Final = (Tier.DOMAIN, Tier.CORE, Tier.ALWAYS_ON)
HEADING_CASES: Final = (
    ("# Demo\n\n## Rollback\nDisable it.\n", True),
    ("## Rollback   \n", True),
    ("## Rollback", True),
    ("## Rollback\r\ntext\r\n", True),
    ("```\ncode\n```\n## Rollback\n", True),
    ("``` x`y\n## Rollback\n", True),
    ("```\n## Rollback\n```\n", False),
    ("~~~\n## Rollback\n~~~\n", False),
    ("```python\n## Rollback\n```\n", False),
    ("````\n```\n## Rollback\n````\n", False),
    ("~~~\n```\n## Rollback\n~~~\n", False),
    ("```\n## Rollback\n", False),
    ("   ```\n## Rollback\n   ```\n", False),
    ("### Rollback\n", False),
    ("# Rollback\n", False),
    ("## Rollbacks\n", False),
    ("##Rollback\n", False),
    ("## rollback\n", False),
    (" ## Rollback\n", False),
    ("text ## Rollback\n", False),
    ("", False),
)


@pytest.mark.parametrize(("text", "expected"), HEADING_CASES)
def test_the_rollback_heading_is_found_outside_code_fences_only(text: str, expected: bool) -> None:
    assert has_rollback_heading(text) is expected


@pytest.mark.parametrize("tier", ALL_TIERS)
def test_a_missing_readme_is_an_error_in_every_tier(tmp_path: Path, tier: Tier) -> None:
    record = _plugin(tmp_path, {}, evals=_ABSENT, tier=tier, maintainers=MAINTAINERS)
    (item,) = _readme(tmp_path, record, _gates())
    assert (item.id, item.severity, item.skipped) == ("MK-022", Severity.ERROR, False)
    assert item.message == "the plugin has no README.md"
    assert (item.plugin, item.path) == ("demo", f"{record.path}/README.md")
    assert item.fix


def test_a_readme_that_is_a_symlink_is_refused(tmp_path: Path) -> None:
    record = _plugin(tmp_path, {"other.md": "## Rollback\n"}, evals=_ABSENT, tier=Tier.DOMAIN)
    plugin_dir = tmp_path / record.path
    _link(plugin_dir / "other.md", plugin_dir / "README.md")
    (item,) = _readme(tmp_path, record)
    assert item.message == "README.md is not a regular file"


def test_a_readme_that_is_a_folder_is_refused(tmp_path: Path) -> None:
    files = {"README.md/inner.txt": "x"}
    record = _plugin(tmp_path, files, evals=_ABSENT, tier=Tier.DOMAIN)
    (item,) = _readme(tmp_path, record)
    assert item.message == "README.md is not a regular file"


def test_a_readme_over_the_byte_limit_is_refused(tmp_path: Path) -> None:
    record = _plugin(tmp_path, {"README.md": "x" * 100}, evals=_ABSENT, tier=Tier.DOMAIN)
    small = replace(DEFAULT_CONFIG, limits=replace(DEFAULT_CONFIG.limits, max_file_bytes=10))
    (item,) = _readme(tmp_path, record, small)
    assert "max_file_bytes" in item.message
    assert _readme(tmp_path, record) == ()


def test_the_domain_tier_is_held_to_the_readme_only(tmp_path: Path) -> None:
    record = _plugin(tmp_path, {"README.md": "# Demo\n"}, evals=_ABSENT, tier=Tier.DOMAIN)
    assert _readme(tmp_path, record, _gates(core=5, always_on=5)) == ()


@pytest.mark.parametrize(
    ("tier", "count", "reaches"),
    [
        (Tier.CORE, 0, False),
        (Tier.CORE, 1, True),
        (Tier.CORE, 2, True),
        (Tier.ALWAYS_ON, 0, False),
        (Tier.ALWAYS_ON, 1, False),
        (Tier.ALWAYS_ON, 2, True),
        (Tier.ALWAYS_ON, 3, True),
    ],
)
def test_maintainers_must_reach_the_minimum_of_the_tier(
    tmp_path: Path, tier: Tier, count: int, reaches: bool
) -> None:
    files = {"README.md": "## Rollback\n"}
    record = _plugin(tmp_path, files, evals=_ABSENT, tier=tier, maintainers=MAINTAINERS[:count])
    found = _readme(tmp_path, record, _gates(core=1, always_on=2))
    if reaches:
        assert found == ()
        return
    (item,) = found
    needed = 1 if tier is Tier.CORE else 2
    assert f"needs at least {needed} maintainer" in item.message
    assert f"found {count}" in item.message
    assert (item.id, item.severity) == ("MK-022", Severity.ERROR)
    assert item.path == f"{record.path}/.claude-plugin/plugin.json"


@pytest.mark.parametrize("tier", [Tier.CORE, Tier.ALWAYS_ON])
def test_a_heading_inside_a_fence_does_not_satisfy_the_check(tmp_path: Path, tier: Tier) -> None:
    fenced = _plugin(
        tmp_path / "fenced",
        {"README.md": "```\n## Rollback\n```\n"},
        evals=_ABSENT,
        tier=tier,
        maintainers=MAINTAINERS,
    )
    (item,) = _readme(tmp_path / "fenced", fenced, _gates())
    assert item.message == NO_ROLLBACK_MESSAGE
    assert item.path == f"{fenced.path}/README.md"
    plain = _plugin(
        tmp_path / "plain",
        {"README.md": "```\ncode\n```\n## Rollback\n"},
        evals=_ABSENT,
        tier=tier,
        maintainers=MAINTAINERS,
    )
    assert _readme(tmp_path / "plain", plain, _gates()) == ()


def test_the_heading_is_required_only_when_rollback_heading_is_true(tmp_path: Path) -> None:
    record = _plugin(tmp_path, {"README.md": "# Demo\n"}, evals=_ABSENT, maintainers=("@a",))
    assert _readme(tmp_path, record, _gates(rollback=False)) == ()
    (item,) = _readme(tmp_path, record, _gates(rollback=True))
    assert item.message == NO_ROLLBACK_MESSAGE


def test_maintainers_and_rollback_come_from_the_judging_configuration(tmp_path: Path) -> None:
    record = _plugin(tmp_path, {"README.md": "# Demo\n"}, evals=_ABSENT, maintainers=("@a",))
    strict, lax = _gates(core=2), _gates(core=0, rollback=False)
    assert len(_readme(tmp_path, record, strict, lax)) == 2
    assert _readme(tmp_path, record, lax, strict) == ()


# --- the fixture --------------------------------------------------------------------------------


def _market_min(tmp_path: Path) -> tuple[Path, tuple[PluginRecord, ...]]:
    root = prworld.copy_fixture(tmp_path / "repo", "market-min")
    ports = Ports(
        hasher=CoreFolderHasher(),
        inspector=CoreSkillInspector(),
        scanner=FakeScanner({}),
        git=None,
        clock=_now,
    )
    return root, tuple(discover_plugins(root, DEFAULT_CONFIG, ports))


def _zero_minimums() -> MarketConfig:
    return replace(
        _gates(core=0, always_on=0, rollback=False),
        tiers=_min_cases(domain=0, core=0, always_on=0).tiers,
    )


def test_market_min_passes_both_checks_with_the_zero_minimums_of_its_config(
    tmp_path: Path,
) -> None:
    root, records = _market_min(tmp_path)
    assert len(records) == 2
    cfg = _zero_minimums()
    context = make_context(root=root, cfg=cfg, head_cfg=cfg, plugins=records, selected=records)
    assert EvalsCheck().run(context) == ()
    assert ReadmeCheck().run(context) == ()


def test_the_default_minimums_hold_the_always_on_plugin_of_market_min_to_account(
    tmp_path: Path,
) -> None:
    root, records = _market_min(tmp_path)
    context = make_context(root=root, plugins=records, selected=records)
    evals = EvalsCheck().run(context)
    assert [(item.id, item.plugin) for item in evals] == [("MK-014", "pr-tools")]
    readme = ReadmeCheck().run(context)
    assert readme
    assert {(item.id, item.plugin) for item in readme} == {("MK-022", "pr-tools")}
    assert any("maintainer" in item.message for item in readme)
