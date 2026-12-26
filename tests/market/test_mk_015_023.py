"""MK-015 area schema and MK-023 retire.

What is pinned here: MK-015 turns every `AreaEntry` that carries a refusal into one error finding
whose text holds the real `parse_area` refusal (a users-only list with one user, a name that is
not kebab-case or not the folder, a wrong schema id), says nothing about a valid area or about
CRLF line endings (that is MK-003), and judges the right areas: every area with `--all` or with no
base, otherwise the areas of the selected domain plugins and the areas whose `AREA.yaml` is in the
diff, and never an area that is neither. MK-023 asks a deleted plugin for an entry in
`retired.yaml`, asks a new entry for a deleted plugin, reports a `retired.yaml` that does not
parse, accepts both together, says nothing with no base (no skipped entry either), and leaves the
head-only question "a retired name is still present" to MK-005. The rows that need a diff run the
real engine on temporary git repositories (marker `git`).

Mutants this module is written to catch: MK-023 that ignores deleted plugins, MK-023 that reports
with no base, MK-015 that skips areas whose AREA.yaml is in the diff, and MK-015 that also reports
CRLF.
"""

from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, prworld
from tests.market.support.fakechecks import make_context
from tests.market.support.fakes import FakeInspector, FakeScanner
from tests.market.support.records import make_record
from yakiire.market import ci, snapshot
from yakiire.market.area import parse_area
from yakiire.market.checks import registry
from yakiire.market.checks.area import AreaCheck
from yakiire.market.checks.names import NamesCheck
from yakiire.market.checks.retire import RetireCheck
from yakiire.market.ci_model import AreaEntry, Check, CheckContext, CiEvent, CiOptions
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher
from yakiire.market.errors import ConfigError
from yakiire.market.git_port import DiffEntry, GitRunner
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.ports import Ports
from yakiire.market.report import ChangedPlugin, ChangeKind, CiReport

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

BASE_SHA: Final = "b" * 40
DATA_ANALYST: Final = "plugins/domain/data/data-analyst"
RETIRED_FILE: Final = "retired.yaml"
RETIRED_HEADER: Final = "schema: yakiire.market.retired/1\n"


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


# --- MK-015 -------------------------------------------------------------------------------------


def _area_text(name: str = "alpha", **overrides: str) -> str:
    fields = {
        "schema": "yakiire.market.area/1",
        "name": name,
        "title": "Alpha",
        "reviewers": '["@acme/team"]',
        **overrides,
    }
    return "".join(f"{key}: {value}\n" for key, value in fields.items())


def _write_area(root: Path, name: str, content: str | bytes) -> None:
    folder = root / "plugins" / "domain" / name
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / "AREA.yaml"
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8")


def _load(root: Path) -> Mapping[str, AreaEntry]:
    return {entry.name: entry for entry in snapshot.load_areas(root, DEFAULT_CONFIG)}


def _domain_record(area: str, name: str = "tool") -> PluginRecord:
    return make_record(
        name=name,
        dir_name=name,
        tier=Tier.DOMAIN,
        area=area,
        path=f"plugins/domain/{area}/{name}",
    )


REFUSED: Final[Mapping[str, str]] = {
    "users-only list with one user": _area_text(reviewers='["@alice"]'),
    "name that is not kebab-case": _area_text(name="Not Kebab"),
    "name that is not the folder": _area_text(name="other"),
    "wrong schema": _area_text(schema="yakiire.market.area/2"),
}


@pytest.mark.parametrize("text", REFUSED.values(), ids=list(REFUSED))
def test_an_area_the_real_parser_refuses_is_one_error_with_its_refusal(
    tmp_path: Path, text: str
) -> None:
    with pytest.raises(ConfigError) as refusal:
        parse_area(text, directory_name="alpha")
    reason = " ".join(str(refusal.value).split())
    _write_area(tmp_path, "alpha", text)
    areas = _load(tmp_path)
    assert areas["alpha"].error is not None

    found = AreaCheck().run(make_context(areas=areas, options=CiOptions(all_plugins=True)))

    assert [(item.id, item.severity, item.skipped) for item in found] == [
        ("MK-015", "error", False)
    ]
    assert found[0].path == "plugins/domain/alpha/AREA.yaml"
    assert reason in found[0].message
    assert found[0].fix is not None


def test_a_valid_area_has_nothing_to_say(tmp_path: Path) -> None:
    _write_area(tmp_path, "alpha", _area_text())
    _write_area(tmp_path, "beta", _area_text("beta", reviewers='["@alice", "@bob"]'))
    ctx = make_context(areas=_load(tmp_path), options=CiOptions(all_plugins=True))
    assert AreaCheck().run(ctx) == ()


def test_crlf_in_an_area_file_is_not_an_mk_015_finding(tmp_path: Path) -> None:
    _write_area(tmp_path, "alpha", _area_text().replace("\n", "\r\n").encode())
    areas = _load(tmp_path)
    assert areas["alpha"].error is None
    # The context root is the folder that holds the file: a check that re-read the file from disk
    # and flagged its line endings would see the CRLF here (it is MK-003's finding, not MK-015's).
    assert b"\r\n" in (tmp_path / "plugins/domain/alpha/AREA.yaml").read_bytes()
    ctx = make_context(root=tmp_path, areas=areas, options=CiOptions(all_plugins=True))
    assert ctx.root == tmp_path
    assert AreaCheck().run(ctx) == ()


def _scope_context(root: Path, **changes: object) -> CheckContext:
    for name in ("alpha", "beta", "gamma"):
        _write_area(root, name, _area_text(name, reviewers='["@alice"]'))
    _write_area(root, "delta", _area_text("delta"))
    fields: dict[str, object] = {
        "base": BASE_SHA,
        "areas": _load(root),
        "selected": (_domain_record("alpha"), make_record()),
        "diff_paths": (
            DiffEntry("M", "plugins/domain/beta/AREA.yaml"),
            DiffEntry("M", "plugins/domain/gamma/tool/NOTES.md"),
            DiffEntry("M", "plugins/core/demo/NOTES.md"),
        ),
        **changes,
    }
    return make_context(**fields)


def test_only_the_areas_of_selected_plugins_and_of_the_diff_are_judged(tmp_path: Path) -> None:
    found = AreaCheck().run(_scope_context(tmp_path))
    assert [item.path for item in found] == [
        "plugins/domain/alpha/AREA.yaml",
        "plugins/domain/beta/AREA.yaml",
    ]


def test_an_area_file_in_the_diff_is_judged_without_a_selected_plugin(tmp_path: Path) -> None:
    ctx = _scope_context(tmp_path, selected=())
    assert [item.path for item in AreaCheck().run(ctx)] == ["plugins/domain/beta/AREA.yaml"]


def test_all_plugins_judges_every_area(tmp_path: Path) -> None:
    ctx = _scope_context(tmp_path, options=CiOptions(all_plugins=True))
    assert [item.path for item in AreaCheck().run(ctx)] == [
        "plugins/domain/alpha/AREA.yaml",
        "plugins/domain/beta/AREA.yaml",
        "plugins/domain/gamma/AREA.yaml",
    ]


def test_a_run_with_no_base_judges_every_area(tmp_path: Path) -> None:
    ctx = _scope_context(tmp_path, base=None, selected=(), diff_paths=())
    assert len(AreaCheck().run(ctx)) == 3


def test_the_area_check_is_a_check_and_is_registered() -> None:
    assert isinstance(AreaCheck(), Check)
    assert (AreaCheck().id, RetireCheck().id) == ("MK-015", "MK-023")
    assert isinstance(RetireCheck(), Check)
    assert {"MK-015", "MK-023"} <= {check.id for check in registry.all_checks()}


# --- MK-023 on built contexts ---------------------------------------------------------------------


def _retired_text(*names: str) -> str:
    if not names:
        return RETIRED_HEADER + "retired: []\n"
    rows = "".join(
        f"  - name: {name}\n    retired_at: 2026-12-20\n    reason: Superseded.\n" for name in names
    )
    return RETIRED_HEADER + "retired:\n" + rows


def _change(
    name: str = "old-thing", kind: ChangeKind = "deleted", path: str | None = None
) -> ChangedPlugin:
    return ChangedPlugin(
        name=name,
        path=path or f"plugins/core/{name}",
        tier=Tier.CORE,
        area=None,
        change=kind,
        version_before="1.0.0",
        version_after=None if kind == "deleted" else "1.0.1",
    )


def _retire_context(
    *, head: str, base: str | None = None, base_sha: str | None = BASE_SHA, **changes: object
) -> CheckContext:
    base_load = None if base is None else snapshot.load_retired(base)
    return make_context(
        base=base_sha, retired=snapshot.load_retired(head), base_retired=base_load, **changes
    )


def test_a_deleted_plugin_without_an_entry_is_an_error() -> None:
    ctx = _retire_context(head=_retired_text(), base=_retired_text(), changes=(_change(),))
    found = RetireCheck().run(ctx)
    assert [(item.id, item.severity, item.plugin, item.path) for item in found] == [
        ("MK-023", "error", "old-thing", "plugins/core/old-thing")
    ]
    assert "retired.yaml" in found[0].message


def test_a_deleted_plugin_with_its_entry_passes() -> None:
    ctx = _retire_context(
        head=_retired_text("old-thing"), base=_retired_text(), changes=(_change(),)
    )
    assert RetireCheck().run(ctx) == ()


def test_a_new_entry_without_a_deleted_plugin_is_an_error() -> None:
    ctx = _retire_context(head=_retired_text("ghost"), base=_retired_text(), changes=())
    found = RetireCheck().run(ctx)
    assert [(item.id, item.severity, item.plugin, item.path) for item in found] == [
        ("MK-023", "error", "ghost", "retired.yaml")
    ]


@pytest.mark.parametrize("kind", ["added", "modified", "moved"])
def test_a_plugin_that_is_not_deleted_does_not_explain_a_new_entry(kind: ChangeKind) -> None:
    ctx = _retire_context(
        head=_retired_text("old-thing"), base=_retired_text(), changes=(_change(kind=kind),)
    )
    assert [item.path for item in RetireCheck().run(ctx)] == ["retired.yaml"]


@pytest.mark.parametrize("kind", ["added", "modified", "moved"])
def test_a_plugin_that_is_not_deleted_needs_no_entry(kind: ChangeKind) -> None:
    ctx = _retire_context(head=_retired_text(), base=_retired_text(), changes=(_change(kind=kind),))
    assert RetireCheck().run(ctx) == ()


def test_an_old_entry_needs_no_deletion_in_this_change() -> None:
    both = _retired_text("old-thing")
    ctx = _retire_context(head=both, base=both, changes=())
    assert RetireCheck().run(ctx) == ()


def test_every_missing_entry_and_every_unexplained_entry_is_reported_once_sorted() -> None:
    ctx = _retire_context(
        head=_retired_text("zeta", "ghost"),
        base=_retired_text(),
        changes=(_change("old-b"), _change("old-a")),
    )
    found = RetireCheck().run(ctx)
    assert [(item.plugin, item.path) for item in found] == [
        ("old-a", "plugins/core/old-a"),
        ("old-b", "plugins/core/old-b"),
        ("ghost", "retired.yaml"),
        ("zeta", "retired.yaml"),
    ]


def test_a_retired_file_that_does_not_parse_is_the_only_finding() -> None:
    ctx = _retire_context(
        head="schema: nope\nretired: []\n", base=_retired_text(), changes=(_change(),)
    )
    found = RetireCheck().run(ctx)
    assert [(item.id, item.severity, item.path) for item in found] == [
        ("MK-023", "error", "retired.yaml")
    ]
    assert found[0].message.startswith("retired.yaml")


def test_an_unreadable_base_list_skips_only_the_new_entry_comparison() -> None:
    ctx = _retire_context(
        head=_retired_text("ghost"), base="schema: nope\n", changes=(_change("old-thing"),)
    )
    assert [item.path for item in RetireCheck().run(ctx)] == [
        "plugins/core/old-thing",
        "retired.yaml",
    ]


def test_with_no_base_nothing_is_reported_and_nothing_is_skipped() -> None:
    ctx = _retire_context(
        head=_retired_text("ghost"), base_sha=None, changes=(_change("old-thing"),)
    )
    assert RetireCheck().run(ctx) == ()
    broken = _retire_context(head="schema: nope\n", base_sha=None, changes=(_change(),))
    assert RetireCheck().run(broken) == ()


def test_a_retired_name_that_is_still_present_is_mk_005_not_mk_023() -> None:
    record = make_record(name="old-thing", dir_name="old-thing", path="plugins/core/old-thing")
    retired = _retired_text("old-thing")
    ctx = _retire_context(
        head=retired, base=retired, changes=(), plugins=(record,), selected=(record,)
    )
    assert RetireCheck().run(ctx) == ()
    assert [item.id for item in NamesCheck().run(ctx)] == ["MK-005"]


# --- MK-023 and MK-015 through the engine, on temporary git repositories ----------------------


def _now() -> datetime:
    return datetime(2026, 12, 20, tzinfo=UTC)


def _ports(git: GitRunner) -> Ports:
    return Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=git,
        clock=_now,
    )


def _run(world: prworld.PrWorld, check: Check, *, with_base: bool = True) -> CiReport:
    return ci.run_ci(
        world.root,
        DEFAULT_CONFIG,
        base=world.base if with_base else None,
        head=world.head,
        event=CiEvent.PULL_REQUEST if with_base else CiEvent.LOCAL,
        pr=None,
        ports=_ports(world.git),
        checks=[check],
    )


def _gone(*extra: prworld.Op) -> list[prworld.Op]:
    return [prworld.Remove(DATA_ANALYST), *extra]


def _entry_file(*names: str) -> prworld.Write:
    return prworld.Write(RETIRED_FILE, _retired_text(*names).encode())


@pytest.mark.git
def test_engine_deleting_a_plugin_without_an_entry_is_one_error(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, head_files=_gone())
    report = _run(world, RetireCheck())
    assert [(item.id, item.severity, item.plugin, item.path) for item in report.checks] == [
        ("MK-023", "error", "data-analyst", DATA_ANALYST)
    ]
    assert [(item.name, item.change) for item in report.changed_plugins] == [
        ("data-analyst", "deleted")
    ]


@pytest.mark.git
def test_engine_deleting_a_plugin_and_retiring_it_together_passes(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, head_files=_gone(_entry_file("data-analyst")))
    assert _run(world, RetireCheck()).checks == ()


@pytest.mark.git
def test_engine_a_new_entry_without_a_deletion_is_one_error(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, head_files=[_entry_file("ghost")])
    report = _run(world, RetireCheck())
    assert [(item.id, item.plugin, item.path) for item in report.checks] == [
        ("MK-023", "ghost", "retired.yaml")
    ]


@pytest.mark.git
def test_engine_a_retired_file_that_does_not_parse_is_an_error(tmp_path: Path) -> None:
    broken = prworld.Write(RETIRED_FILE, b"schema: nope\nretired: []\n")
    world = prworld.build_pr(tmp_path, head_files=_gone(broken))
    report = _run(world, RetireCheck())
    assert [(item.id, item.path) for item in report.checks] == [("MK-023", "retired.yaml")]


@pytest.mark.git
def test_engine_with_no_base_a_deletion_is_not_judged(tmp_path: Path) -> None:
    world = prworld.build_pr(tmp_path, head_files=_gone())
    report = _run(world, RetireCheck(), with_base=False)
    assert report.checks == ()
    assert report.summary.errors == 0


@pytest.mark.git
def test_engine_an_area_file_edited_in_the_diff_is_judged(tmp_path: Path) -> None:
    broken = prworld.Write(
        "plugins/domain/data/AREA.yaml", _area_text("data", reviewers='["@alice"]').encode()
    )
    world = prworld.build_pr(tmp_path, head_files=[broken])
    report = _run(world, AreaCheck())
    assert [(item.id, item.severity, item.path) for item in report.checks] == [
        ("MK-015", "error", "plugins/domain/data/AREA.yaml")
    ]
    assert "needs at least 1 team or 2 users" in report.checks[0].message


@pytest.mark.git
def test_engine_an_area_nobody_touches_is_not_judged_but_all_judges_it(tmp_path: Path) -> None:
    broken = prworld.Write(
        "plugins/domain/data/AREA.yaml", _area_text("data", reviewers='["@alice"]').encode()
    )
    world = prworld.build_pr(tmp_path, base_files=[broken], head_files=[_entry_file()])
    assert _run(world, AreaCheck()).checks == ()
    wide = ci.run_ci(
        world.root,
        DEFAULT_CONFIG,
        base=world.base,
        head=world.head,
        event=CiEvent.PULL_REQUEST,
        pr=None,
        ports=_ports(world.git),
        options=CiOptions(all_plugins=True),
        checks=[AreaCheck()],
    )
    assert [item.path for item in wide.checks] == ["plugins/domain/data/AREA.yaml"]


@pytest.mark.git
def test_engine_crlf_in_a_committed_area_file_is_not_an_mk_015_finding(tmp_path: Path) -> None:
    crlf = prworld.Write(
        "plugins/domain/data/AREA.yaml", _area_text("data").replace("\n", "\r\n").encode()
    )
    world = prworld.build_pr(tmp_path, head_files=[crlf])
    assert b"\r\n" in (world.root / "plugins/domain/data/AREA.yaml").read_bytes()
    assert _run(world, AreaCheck()).checks == ()
    wide = ci.run_ci(
        world.root,
        DEFAULT_CONFIG,
        base=world.base,
        head=world.head,
        event=CiEvent.PULL_REQUEST,
        pr=None,
        ports=_ports(world.git),
        options=CiOptions(all_plugins=True),
        checks=[AreaCheck()],
    )
    assert wide.checks == ()
