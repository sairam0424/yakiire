"""The model of the CI engine: options, errors, the context, and the two injected seams.

The literals below are this module's own copy of contracts D and E, not read back from the module
under test.

Mutation check: `CiOptions` that accepts `jobs=0`, a `CheckCrashed` whose exit code is 1, a
context whose optional seams do not default to None, or a model module that imports
`yakiire.core.mcpsurfaces` turns the tests named after each of them red.
"""

import dataclasses
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market.support import fakes, fixtures, scan
from yakiire.core.errors import ConfigError
from yakiire.market import area, ci_model, config_model, errors, gh_port, models, report
from yakiire.market.git_port import DiffEntry
from yakiire.market.ports import Ports

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

MARKET_EXIT: Final = 2
CONTEXT_FIELDS: Final = [
    "root",
    "cfg",
    "head_cfg",
    "base",
    "head",
    "head_sha",
    "event",
    "pr",
    "repo",
    "ports",
    "github",
    "options",
    "claude_validate",
    "claude_bin",
    "plugins",
    "selected",
    "changes",
    "diff_paths",
    "base_view",
    "areas",
    "retired",
    "base_retired",
    "mcp_finder",
    "claude_validator",
]
HEAD_SHA: Final = "9f3c1d2" + "0" * 33
REPO: Final = "acme/skills"
FORBIDDEN_STDLIB: Final = frozenset(
    {"os", "sys", "subprocess", "socket", "shutil", "tempfile", "multiprocessing", "threading"}
)
NEW_MODULES: Final = (report, ci_model, gh_port)


# --- the options and the event -----------------------------------------------------------------


def test_the_default_options_run_four_jobs_with_every_switch_off() -> None:
    options = ci_model.CiOptions()
    assert (options.jobs, options.all_plugins, options.offline, options.strict_skips) == (
        4,
        False,
        False,
        False,
    )


@pytest.mark.parametrize("jobs", [1, 4, 16])
def test_jobs_from_one_to_sixteen_are_accepted(jobs: int) -> None:
    assert ci_model.CiOptions(jobs=jobs).jobs == jobs


@pytest.mark.parametrize("jobs", [0, 17, -1, 1000])
def test_jobs_outside_one_to_sixteen_are_a_config_error(jobs: int) -> None:
    with pytest.raises(ConfigError, match="--jobs"):
        ci_model.CiOptions(jobs=jobs)


@pytest.mark.parametrize("jobs", [True, 2.0, "4", None])
def test_jobs_that_is_not_a_whole_number_is_a_config_error(jobs: Any) -> None:
    with pytest.raises(ConfigError, match="--jobs"):
        ci_model.CiOptions(jobs=jobs)


@pytest.mark.parametrize("name", ["all_plugins", "offline", "strict_skips"])
def test_a_switch_that_is_not_a_boolean_is_a_config_error(name: str) -> None:
    with pytest.raises(ConfigError, match=name):
        ci_model.CiOptions(**{name: "yes"})


def test_the_events_and_the_claude_modes_have_the_values_of_the_command_line() -> None:
    assert [event.value for event in ci_model.CiEvent] == [
        "pull_request",
        "merge_group",
        "push",
        "local",
    ]
    assert [mode.value for mode in ci_model.ClaudeMode] == ["auto", "always", "never"]
    assert ci_model.CiEvent("push") is ci_model.CiEvent.PUSH
    assert ci_model.ClaudeMode("never") is ci_model.ClaudeMode.NEVER


def _assign(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


def _set_item(target: Any, key: str, value: object) -> None:
    target[key] = value


def test_every_record_of_the_model_is_frozen() -> None:
    targets: list[tuple[object, str]] = [
        (ci_model.CiOptions(), "jobs"),
        (ci_model.PullContext(REPO, 1, HEAD_SHA, "alice"), "number"),
        (ci_model.RetiredLoad((), None), "error"),
        (_context(), "head"),
        (_review(), "state"),
    ]
    for target, name in targets:
        with pytest.raises(dataclasses.FrozenInstanceError):
            _assign(target, name, None)


# --- the two errors ----------------------------------------------------------------------------


def test_check_crashed_and_claude_unavailable_are_market_errors_that_exit_with_two() -> None:
    raised: list[Exception] = [
        ci_model.CheckCrashed("MK-007"),
        ci_model.ClaudeUnavailable(),
        ci_model.ClaudeUnavailable("claude validation was required"),
    ]
    for exc in raised:
        assert isinstance(exc, errors.MarketError)
        assert errors.exit_code_of(exc) == MARKET_EXIT


def test_check_crashed_says_which_check_and_nothing_else() -> None:
    assert str(ci_model.CheckCrashed("MK-007")) == "MK-007 crashed"
    assert str(ci_model.CheckCrashed("MK-007 crashed")) == "MK-007 crashed"
    assert ci_model.CheckCrashed("MK-007").check_id == "MK-007"


def test_claude_unavailable_always_has_a_message() -> None:
    assert str(ci_model.ClaudeUnavailable()) != ""
    assert str(ci_model.ClaudeUnavailable("")) != ""
    assert str(ci_model.ClaudeUnavailable("claude is missing")) == "claude is missing"


# --- the pull request and the GitHub port ------------------------------------------------------


@pytest.mark.parametrize("slug", ["acme/skills", "a/b", "Acme-1/x.y_z", "o/.github", "o/a..b"])
def test_an_owner_slash_name_slug_is_accepted(slug: str) -> None:
    assert gh_port.is_repo_slug(slug)


@pytest.mark.parametrize(
    "slug",
    ["", "acme", "acme/", "/skills", "a/b/c", "a/..", "a/.", "-a/b", "a-/b", "a b/c", "a/b c"]
    + ["a/b;c", "a/b\n", "a/b?x=1", "a%2Fb/c", f"{'o' * 40}/x", f"o/{'n' * 101}", "a/b\\c"],
)
def test_a_text_that_is_not_an_owner_slash_name_slug_is_refused(slug: str) -> None:
    assert not gh_port.is_repo_slug(slug)


def test_a_pull_context_holds_the_four_facts_of_the_pull_request() -> None:
    pull = ci_model.PullContext(REPO, 412, HEAD_SHA, "alice")
    assert (pull.repo, pull.number, pull.head_sha, pull.author) == (REPO, 412, HEAD_SHA, "alice")


@pytest.mark.parametrize(
    "changes",
    [
        {"repo": "acme"},
        {"repo": "acme/.."},
        {"number": 0},
        {"number": True},
        {"head_sha": ""},
        {"head_sha": "a b"},
        {"author": ""},
        {"author": "al\nice"},
    ],
)
def test_a_pull_context_with_a_bad_field_is_refused(changes: dict[str, Any]) -> None:
    fields: dict[str, Any] = {"repo": REPO, "number": 1, "head_sha": HEAD_SHA, "author": "alice"}
    with pytest.raises(ValueError, match="PullContext"):
        ci_model.PullContext(**{**fields, **changes})


def _review(**changes: Any) -> gh_port.Review:
    fields: dict[str, Any] = {
        "login": "alice",
        "state": "approved",
        "commit_id": HEAD_SHA,
        "submitted_at": datetime(2026, 12, 20, 10, 0, tzinfo=UTC),
    }
    return gh_port.Review(**{**fields, **changes})


@pytest.mark.parametrize(
    "state", ["approved", "changes_requested", "commented", "dismissed", "pending"]
)
def test_a_review_accepts_each_lower_case_state(state: str) -> None:
    assert _review(state=state).state == state


@pytest.mark.parametrize("changes", [{"state": "APPROVED"}, {"state": ""}, {"state": "merged"}])
def test_a_review_with_another_state_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="state"):
        _review(**changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"login": ""},
        {"login": "al ice"},
        {"commit_id": ""},
        {"commit_id": "ab cd"},
        {"submitted_at": datetime(2026, 12, 20, 10, 0)},
    ],
)
def test_a_review_with_an_unusable_field_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="Review"):
        _review(**changes)


def test_a_pending_review_may_have_no_submission_time() -> None:
    assert _review(state="pending", submitted_at=None).submitted_at is None


class _FakeGitHub:
    def list_reviews(self, repo: str, number: int) -> tuple[gh_port.Review, ...]:
        return (_review(),)

    def codeowners_errors(self, repo: str) -> tuple[str, ...]:
        return ()


class _OnlyReviews:
    def list_reviews(self, repo: str, number: int) -> tuple[gh_port.Review, ...]:
        return ()


def test_a_structural_fake_satisfies_the_github_port_and_a_half_one_does_not() -> None:
    port: gh_port.GitHubPort = _FakeGitHub()
    assert isinstance(port, gh_port.GitHubPort)
    assert not isinstance(_OnlyReviews(), gh_port.GitHubPort)
    assert port.list_reviews(REPO, 1)[0].login == "alice"
    assert port.codeowners_errors(REPO) == ()


# --- the two injected seams --------------------------------------------------------------------


@dataclass(frozen=True)
class _Hit:
    id: str
    kind: str
    path: str
    severity: str


@dataclass(frozen=True)
class _VFinding:
    severity: str
    message: str


@dataclass(frozen=True)
class _Outcome:
    status: str
    findings: tuple[_VFinding, ...]
    reason: str | None


def _finder(root: Path) -> Sequence[ci_model.SurfaceHit]:
    return (_Hit("MCP-1", "server", ".mcp.json", "high"),)


def _validator(
    root: Path, claude_bin: str | None, timeout_s: float
) -> ci_model.ValidatorOutcomeLike:
    return _Outcome("skipped", (), "no claude")


def test_a_plain_function_satisfies_the_mcp_finder_seam() -> None:
    finder: ci_model.McpFinder = _finder
    hits = finder(Path("."))
    assert isinstance(hits[0], ci_model.SurfaceHit)
    assert (hits[0].id, hits[0].kind, hits[0].path, hits[0].severity) == (
        "MCP-1",
        "server",
        ".mcp.json",
        "high",
    )


def test_a_plain_function_satisfies_the_claude_validator_seam() -> None:
    validator: ci_model.ClaudeValidator = _validator
    outcome = validator(Path("."), None, 30.0)
    assert isinstance(outcome, ci_model.ValidatorOutcomeLike)
    assert outcome.status == ci_model.VALIDATOR_SKIPPED
    assert outcome.reason == "no claude"
    assert outcome.findings == ()
    assert isinstance(_VFinding("warn", "m"), ci_model.ValidatorFinding)
    assert (ci_model.VALIDATOR_OK, ci_model.VALIDATOR_SKIPPED) == ("ok", "skipped")


# --- the records of the context ----------------------------------------------------------------


def _skill(name: str, chars: int) -> models.SkillRecord:
    return models.SkillRecord(
        name=name,
        qualified=f"p:{name}",
        path=f"plugins/always-on/p/skills/{name}",
        description="d",
        when_to_use=None,
        lines=10,
        has_scripts=False,
        content_hash="a" * 64,
        listing_chars=chars,
    )


def _plugin(name: str, tier: models.Tier, skills: tuple[models.SkillRecord, ...]) -> Any:
    return models.PluginRecord(
        name=name,
        dir_name=name,
        version="0.1.0",
        tier=tier,
        area=None,
        path=f"plugins/{tier.value}/{name}",
        description="d",
        license="MIT",
        maintainers=("@alice",),
        dependencies=(),
        content_hash="b" * 64,
        tag=None,
        has_scripts=False,
        code_components=(),
        listing_chars=sum(skill.listing_chars for skill in skills),
        skills=skills,
        symlinks=(),
        special=(),
        issues=(),
    )


def test_a_base_view_is_read_only_and_adds_up_the_always_on_listing() -> None:
    first = _plugin("one", models.Tier.ALWAYS_ON, (_skill("a", 30), _skill("b", 20)))
    second = _plugin("two", models.Tier.ALWAYS_ON, (_skill("c", 5),))
    source = {"one": first, "two": second}
    view = ci_model.BaseView(plugins=source, always_on=(first, second))
    assert view.always_on_skill_count == 3
    assert view.always_on_listing_chars == 55
    source["three"] = first
    assert sorted(view.plugins) == ["one", "two"]
    with pytest.raises(TypeError):
        _set_item(view.plugins, "four", first)


def test_a_base_view_refuses_a_list_for_the_always_on_plugins() -> None:
    bad_always_on: dict[str, Any] = {"always_on": []}
    with pytest.raises(TypeError, match="always_on"):
        ci_model.BaseView(plugins={}, **bad_always_on)


def _spec() -> area.AreaSpec:
    return area.AreaSpec(name="data", title="Data", reviewers=("@alice",), description=None)


def test_an_area_entry_has_exactly_one_of_a_spec_and_an_error() -> None:
    assert ci_model.AreaEntry("data", _spec(), None).error is None
    assert ci_model.AreaEntry("data", None, "AREA.yaml is missing").spec is None
    with pytest.raises(ValueError, match="exactly one"):
        ci_model.AreaEntry("data", None, None)
    with pytest.raises(ValueError, match="exactly one"):
        ci_model.AreaEntry("data", _spec(), "also an error")
    with pytest.raises(ValueError, match="name"):
        ci_model.AreaEntry("", _spec(), None)


def test_a_retired_load_holds_entries_or_an_error_and_never_both() -> None:
    entry = area.RetiredEntry(
        name="old-plugin",
        retired_at=datetime(2026, 1, 1, tzinfo=UTC).date(),
        reason="r",
        replaced_by=None,
    )
    assert ci_model.RetiredLoad((entry,), None).entries == (entry,)
    assert ci_model.RetiredLoad((), "retired.yaml is unreadable").error is not None
    with pytest.raises(ValueError, match="not both"):
        ci_model.RetiredLoad((entry,), "an error")
    bad_entries: dict[str, Any] = {"entries": [], "error": None}
    with pytest.raises(TypeError, match="entries"):
        ci_model.RetiredLoad(**bad_entries)


# --- the context -------------------------------------------------------------------------------


def _ports() -> Ports:
    return Ports(
        hasher=fakes.FakeHasher({}),
        inspector=fakes.FakeInspector({}),
        scanner=fakes.FakeScanner({}),
        git=None,
        clock=lambda: datetime(2026, 12, 20, tzinfo=UTC),
    )


def _context(**changes: Any) -> ci_model.CheckContext:
    fields: dict[str, Any] = {
        "root": Path("."),
        "cfg": config_model.DEFAULT_CONFIG,
        "head_cfg": config_model.DEFAULT_CONFIG,
        "base": "origin/main",
        "head": "HEAD",
        "head_sha": HEAD_SHA,
        "event": ci_model.CiEvent.PULL_REQUEST,
        "pr": None,
        "ports": _ports(),
        "github": None,
        "options": ci_model.CiOptions(),
        "claude_validate": ci_model.ClaudeMode.AUTO,
        "claude_bin": None,
        "plugins": (),
        "selected": (),
        "changes": (),
        "diff_paths": (),
        "base_view": None,
        "areas": {},
        "retired": ci_model.RetiredLoad((), None),
        "base_retired": None,
    }
    return ci_model.CheckContext(**{**fields, **changes})


def test_the_context_has_the_fields_of_the_contract_in_order() -> None:
    assert [field.name for field in dataclasses.fields(ci_model.CheckContext)] == CONTEXT_FIELDS


def test_the_seams_and_the_repository_default_to_none_and_nothing_else_has_a_default() -> None:
    with_default = {
        field.name
        for field in dataclasses.fields(ci_model.CheckContext)
        if field.default is not dataclasses.MISSING
    }
    assert with_default == {"repo", "mcp_finder", "claude_validator"}
    ctx = _context()
    assert (ctx.mcp_finder, ctx.claude_validator, ctx.repo) == (None, None, None)


def test_the_context_keeps_the_injected_seams_and_the_port_it_was_given() -> None:
    github = _FakeGitHub()
    ctx = _context(mcp_finder=_finder, claude_validator=_validator, github=github, repo=REPO)
    assert ctx.mcp_finder is _finder
    assert ctx.claude_validator is _validator
    assert ctx.github is github
    assert ctx.repo == REPO


def test_the_context_holds_the_diff_as_diff_entries_and_the_changes_as_changed_plugins() -> None:
    entry = DiffEntry("A", "plugins/core/x/plugin.json")
    changed = report.ChangedPlugin(
        "x", "plugins/core/x", models.Tier.CORE, None, "added", None, "0.1.0"
    )
    ctx = _context(diff_paths=(entry,), changes=(changed,))
    assert ctx.diff_paths[0].status == "A"
    assert ctx.changes[0].change == "added"


@pytest.mark.parametrize("name", ["plugins", "selected", "changes", "diff_paths"])
def test_a_list_where_a_tuple_belongs_is_refused(name: str) -> None:
    with pytest.raises(TypeError, match=name):
        _context(**{name: []})


def test_the_areas_of_the_context_are_a_read_only_copy() -> None:
    source = {"data": ci_model.AreaEntry("data", _spec(), None)}
    ctx = _context(areas=source)
    source["infra"] = ci_model.AreaEntry("infra", None, "missing")
    assert sorted(ctx.areas) == ["data"]
    with pytest.raises(TypeError):
        _set_item(ctx.areas, "infra", source["infra"])


def test_a_pull_request_of_another_repository_than_the_context_repository_is_refused() -> None:
    pull = ci_model.PullContext(REPO, 1, HEAD_SHA, "alice")
    assert _context(pr=pull, repo=REPO).pr is pull
    assert _context(pr=pull).repo is None
    with pytest.raises(ValueError, match="another repository"):
        _context(pr=pull, repo="acme/other")


@pytest.mark.parametrize("changes", [{"repo": "acme"}, {"head": ""}, {"head_sha": ""}])
def test_a_context_with_an_unusable_head_or_repository_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="CheckContext"):
        _context(**changes)


def test_a_context_without_a_base_is_allowed() -> None:
    ctx = _context(base=None, base_view=None, base_retired=None)
    assert ctx.base is None


# --- the check protocol ------------------------------------------------------------------------


class _OneCheck:
    id = "MK-001"
    name = "layout"

    def run(self, ctx: ci_model.CheckContext) -> Sequence[report.CheckFinding]:
        return [report.finding("MK-001", "info", "ok")]


class _NotACheck:
    id = "MK-002"


def test_an_object_with_an_id_a_name_and_run_is_a_check() -> None:
    check: ci_model.Check = _OneCheck()
    assert isinstance(check, ci_model.Check)
    assert not isinstance(_NotACheck(), ci_model.Check)
    assert check.run(_context())[0].id == "MK-001"
    assert (check.id, check.name) == ("MK-001", "layout")


# --- the three new modules are pure ------------------------------------------------------------

PURE_PREFIXES: Final = ("yakiire.market", "yakiire.core.errors")


def _is_stdlib(name: str) -> bool:
    return name.partition(".")[0] in sys.stdlib_module_names


def _module_path(module: Any) -> Path:
    assert module.__file__ is not None
    return Path(module.__file__)


@pytest.mark.parametrize("module", NEW_MODULES, ids=lambda module: module.__name__)
def test_a_new_module_imports_no_capability_of_the_core_and_no_io_module(module: Any) -> None:
    imported = scan.imported_modules(_module_path(module))
    assert imported
    outside = sorted(
        name
        for name in imported
        if not _is_stdlib(name)
        and not any(name == prefix or name.startswith(f"{prefix}.") for prefix in PURE_PREFIXES)
    )
    assert outside == []
    assert sorted(name for name in imported if name.partition(".")[0] in FORBIDDEN_STDLIB) == []
    assert not any(name.startswith("yakiire.core.mcpsurfaces") for name in imported)
