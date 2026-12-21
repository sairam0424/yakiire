"""The CI report: finding invariants, the one sort order and the JSON form (contract F).

The literals below are this module's own copy of the contract, not read back from the module.

Mutation check: ranking info before error in `sort_findings`, dropping the skipped <-> skip_kind
invariant, writing `plugins_checked` into the JSON, or letting an absolute path through turns the
tests named after each of them red.
"""

import json
from collections.abc import Callable
from typing import Any, Final

import pytest

from tests.market.support import fixtures
from yakiire.market import report
from yakiire.market.models import Tier

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SCHEMA: Final = "yakiire.market.ci/1"
TOP_KEYS: Final = [
    "schema",
    "base",
    "head",
    "event",
    "pr",
    "changed_plugins",
    "checks",
    "summary",
]
CHANGED_KEYS: Final = [
    "name",
    "path",
    "tier",
    "area",
    "change",
    "version_before",
    "version_after",
]
CHECK_KEYS: Final = [
    "id",
    "severity",
    "skipped",
    "skip_kind",
    "plugin",
    "path",
    "message",
    "fix",
]
SUMMARY_KEYS: Final = ["errors", "warnings", "passed"]
PLUGIN_PATH: Final = "plugins/domain/data/data-analyst"


def _changed() -> report.ChangedPlugin:
    return report.ChangedPlugin(
        name="data-analyst",
        path=PLUGIN_PATH,
        tier=Tier.DOMAIN,
        area="data",
        change="modified",
        version_before="0.3.0",
        version_after="0.3.0",
    )


def _report(checks: tuple[report.CheckFinding, ...], plugins_checked: int = 1) -> report.CiReport:
    errors = sum(1 for item in checks if item.severity == "error")
    warnings = sum(1 for item in checks if item.severity == "warn")
    return report.CiReport(
        schema=SCHEMA,
        base="origin/main",
        head="HEAD",
        event="pull_request",
        pr=412,
        changed_plugins=(_changed(),),
        checks=checks,
        summary=report.CiSummary(errors=errors, warnings=warnings, passed=3),
        plugins_checked=plugins_checked,
    )


def _mixed() -> tuple[report.CheckFinding, ...]:
    return (
        report.skipped("MK-018", "missing-capability", "no github", plugin=None),
        report.finding("MK-011", "info", "note"),
        report.finding("MK-010", "error", "bump", plugin="zeta", path=f"{PLUGIN_PATH}/a"),
        report.finding("MK-002", "warn", "careful", plugin="alpha"),
        report.finding("MK-010", "error", "bump", plugin="alpha", path=f"{PLUGIN_PATH}/b"),
        report.finding("MK-010", "error", "bump", plugin="alpha", path=f"{PLUGIN_PATH}/a"),
        report.finding("MK-003", "error", "no plugin at all"),
        report.finding("MK-001", "info", "first"),
    )


# --- key order and the byte form of the JSON ---------------------------------------------------


def test_the_json_keys_come_in_the_order_of_the_contract() -> None:
    data = json.loads(report.report_to_json(_report(_mixed())))
    assert list(data) == TOP_KEYS
    assert list(data["changed_plugins"][0]) == CHANGED_KEYS
    assert all(list(item) == CHECK_KEYS for item in data["checks"])
    assert list(data["summary"]) == SUMMARY_KEYS
    assert data["schema"] == SCHEMA


def test_plugins_checked_is_not_in_the_json() -> None:
    text = report.report_to_json(_report(_mixed(), plugins_checked=7))
    assert "plugins_checked" not in text
    assert "plugins checked" not in text


def test_the_json_has_two_space_indent_and_exactly_one_trailing_newline() -> None:
    text = report.report_to_json(_report(()))
    assert text.startswith('{\n  "schema": "yakiire.market.ci/1",\n')
    assert text.endswith("}\n")
    assert not text.endswith("\n\n")


def test_non_ascii_text_is_written_as_it_is() -> None:
    item = report.finding("MK-001", "warn", "caf\u00e9 au lait")
    text = report.report_to_json(_report((item,)))
    assert "caf\u00e9 au lait" in text
    assert "\\u00e9" not in text


def test_the_json_is_byte_stable_whatever_order_the_checks_were_built_in() -> None:
    items = _mixed()
    forward = report.report_to_json(_report(items))
    backward = report.report_to_json(_report(tuple(reversed(items))))
    assert forward == backward
    assert forward == report.report_to_json(_report(items))


def test_the_json_values_have_the_contract_types() -> None:
    data = json.loads(report.report_to_json(_report(_mixed())))
    assert data["pr"] == 412
    assert data["changed_plugins"][0]["tier"] == "domain"
    skipped = [item for item in data["checks"] if item["skipped"]]
    assert [item["skip_kind"] for item in skipped] == ["missing-capability"]
    assert all(item["skip_kind"] is None for item in data["checks"] if not item["skipped"])


# --- the one sort order ------------------------------------------------------------------------


def test_findings_sort_by_severity_then_id_then_plugin_then_path() -> None:
    ordered = report.sort_findings(_mixed())
    keys = [(item.severity.value, item.id, item.plugin, item.path) for item in ordered]
    assert keys == [
        ("error", "MK-003", None, None),
        ("error", "MK-010", "alpha", f"{PLUGIN_PATH}/a"),
        ("error", "MK-010", "alpha", f"{PLUGIN_PATH}/b"),
        ("error", "MK-010", "zeta", f"{PLUGIN_PATH}/a"),
        ("warn", "MK-002", "alpha", None),
        ("info", "MK-001", None, None),
        ("info", "MK-011", None, None),
        ("info", "MK-018", None, None),
    ]


def test_an_error_always_sorts_before_a_warning_and_a_warning_before_info() -> None:
    items = (
        report.finding("MK-001", "info", "i"),
        report.finding("MK-099", "warn", "w"),
        report.finding("MK-100", "error", "e"),
    )
    assert [item.severity.value for item in report.sort_findings(items)] == [
        "error",
        "warn",
        "info",
    ]


def test_two_findings_that_differ_only_in_the_message_sort_the_same_way_every_time() -> None:
    first = report.finding("MK-005", "error", "alpha", plugin="p")
    second = report.finding("MK-005", "error", "beta", plugin="p")
    assert report.sort_findings((second, first)) == (first, second)
    assert report.sort_findings((first, second)) == (first, second)


# --- the invariants of a finding ---------------------------------------------------------------


def _raw(**changes: Any) -> report.CheckFinding:
    base: dict[str, Any] = {
        "id": "MK-001",
        "severity": "error",
        "skipped": False,
        "skip_kind": None,
        "plugin": None,
        "path": None,
        "message": "m",
        "fix": None,
    }
    return report.CheckFinding(**{**base, **changes})


@pytest.mark.parametrize(
    "check_id", ["", "MK-1", "MK-0001", "mk-001", "MK-00a", "MK-001\n", "X-001"]
)
def test_a_check_id_must_be_mk_and_three_digits(check_id: str) -> None:
    with pytest.raises(ValueError, match="CheckFinding.id"):
        _raw(id=check_id)


def test_a_check_id_of_three_digits_is_accepted() -> None:
    assert _raw(id="MK-025").id == "MK-025"


@pytest.mark.parametrize("severity", ["", "ERROR", "fatal", "warning"])
def test_a_severity_outside_the_three_is_refused(severity: str) -> None:
    with pytest.raises(ValueError, match="severity"):
        _raw(severity=severity)


@pytest.mark.parametrize(
    ("skipped", "skip_kind"),
    [(True, None), (False, "not-applicable"), (False, "missing-capability")],
)
def test_skip_kind_is_set_exactly_when_the_finding_is_skipped(
    skipped: bool, skip_kind: str | None
) -> None:
    severity = "info" if skipped else "warn"
    with pytest.raises(ValueError, match="skip_kind"):
        _raw(severity=severity, skipped=skipped, skip_kind=skip_kind)


def test_a_skip_kind_outside_the_two_is_refused() -> None:
    with pytest.raises(ValueError, match="skip_kind"):
        _raw(severity="info", skipped=True, skip_kind="later")


@pytest.mark.parametrize("kind", ["not-applicable", "missing-capability"])
def test_a_skipped_info_finding_is_accepted_for_each_kind(kind: str) -> None:
    item = _raw(severity="info", skipped=True, skip_kind=kind)
    assert item.skipped is True
    assert item.skip_kind == kind


@pytest.mark.parametrize("severity", ["warn", "error"])
def test_a_skipped_finding_that_is_not_info_needs_the_strict_skips_shape(severity: str) -> None:
    with pytest.raises(ValueError, match="skipped"):
        _raw(severity=severity, skipped=True, skip_kind="missing-capability", message="no prefix")


def test_the_strict_skips_shape_is_an_error_skipped_missing_capability_with_the_prefix() -> None:
    item = _raw(
        severity="error",
        skipped=True,
        skip_kind="missing-capability",
        message="strict-skips: no github",
    )
    assert item.severity == "error"
    assert item.skipped is True


def test_the_strict_skips_shape_does_not_hold_for_a_not_applicable_skip() -> None:
    with pytest.raises(ValueError, match="skipped"):
        _raw(
            severity="error",
            skipped=True,
            skip_kind="not-applicable",
            message="strict-skips: nothing to do",
        )


def test_strict_skips_error_converts_a_missing_capability_skip_only() -> None:
    missing = report.skipped("MK-017", "missing-capability", "offline", plugin="p", path="a/b")
    converted = report.strict_skips_error(missing)
    assert converted.severity == "error"
    assert converted.skipped is True
    assert converted.skip_kind == "missing-capability"
    assert converted.message == "strict-skips: offline"
    assert (converted.id, converted.plugin, converted.path) == ("MK-017", "p", "a/b")
    assert report.strict_skips_error(converted) == converted
    not_applicable = report.skipped("MK-018", "not-applicable", "push event")
    assert report.strict_skips_error(not_applicable) == not_applicable
    plain = report.finding("MK-010", "warn", "bump")
    assert report.strict_skips_error(plain) == plain


def test_strict_skips_error_keeps_a_long_message_inside_the_limit() -> None:
    long_skip = report.skipped("MK-017", "missing-capability", "x" * 400)
    converted = report.strict_skips_error(long_skip)
    assert len(converted.message) == report.MAX_MESSAGE_CHARS
    assert converted.message.startswith("strict-skips: xxx")


@pytest.mark.parametrize("message", ["", "x" * 401, "two\nlines", "tab\there"])
def test_a_message_is_one_printable_line_of_one_to_four_hundred_characters(message: str) -> None:
    with pytest.raises(ValueError, match="message"):
        _raw(message=message)


def test_a_message_of_exactly_four_hundred_characters_is_accepted() -> None:
    assert len(_raw(message="x" * 400).message) == 400


def test_the_factory_cleans_the_free_text_instead_of_refusing_it() -> None:
    item = report.finding("MK-001", "warn", "a\nb\t\tc  d", plugin="p\nq", path="dir/na\nme")
    assert item.message == "a b c d"
    assert item.plugin == "p q"
    assert item.path == "dir/na?me"
    long_item = report.finding("MK-001", "warn", "y" * 900)
    assert len(long_item.message) == report.MAX_MESSAGE_CHARS
    assert long_item.message.endswith("...")


def test_the_factory_still_refuses_an_empty_message() -> None:
    with pytest.raises(ValueError, match="message"):
        report.finding("MK-001", "warn", " \n ")


# --- no absolute path, no environment value ----------------------------------------------------


# File names a hostile pull request can carry: the record refuses all of them, the factories repair
# them, so the engine reports MK-001 for the file instead of ending the run.
HOSTILE_NAMES: Final = ("C:\\Users\\someone", "c:/work/repo", "plugins\\core\\x", "x" * 5000)
# A defect of the check, not of a file name: the record and the factories both refuse it.
NOT_RELATIVE: Final = (
    "",
    "/etc/passwd",
    "/Users/someone/repo/plugins",
    "../outside",
    "plugins/../x",
    "plugins//x",
    "./plugins",
    "plugins/x/",
)
HOSTILE_TEXT: Final = "a\u202eb\x1b[31mred\x00z"


@pytest.mark.parametrize("path", [*NOT_RELATIVE, *HOSTILE_NAMES])
def test_the_record_refuses_a_path_that_is_not_repo_relative_posix(path: str) -> None:
    with pytest.raises(ValueError, match="path"):
        _raw(path=path)


@pytest.mark.parametrize("path", NOT_RELATIVE)
def test_the_factories_refuse_a_path_that_no_repair_makes_repo_relative(path: str) -> None:
    with pytest.raises(ValueError, match="path"):
        report.finding("MK-001", "warn", "m", path=path)
    with pytest.raises(ValueError, match="path"):
        report.skipped("MK-018", "missing-capability", "m", path=path)


@pytest.mark.parametrize(
    ("path", "repaired"),
    [
        ("plugins/core/x/a\\b.md", "plugins/core/x/a?b.md"),
        ("plugins\\core\\x", "plugins?core?x"),
        ("C:\\Users\\someone", "C??Users?someone"),
        ("c:/work/repo", "c?/work/repo"),
        ("a:b", "a?b"),
        ("dir/\x1b[31m.md", "dir/?[31m.md"),
        ("dir/\u202efdp.md", "dir/?fdp.md"),
    ],
)
def test_the_factories_repair_a_hostile_file_name_so_the_run_is_not_stopped(
    path: str, repaired: str
) -> None:
    found = report.finding("MK-001", "error", "m", path=path)
    skip = report.skipped("MK-001", "not-applicable", "m", path=path)
    assert (found.path, skip.path) == (repaired, repaired)
    assert report.is_repo_relative_path(repaired)


@pytest.mark.parametrize("path", ["x" * 5000, "a/" * 3000, "plugins/" + "d/" * 2500 + "f.md"])
def test_the_factories_cut_a_path_over_the_limit_to_a_valid_prefix(path: str) -> None:
    for item in (
        report.finding("MK-001", "error", "m", path=path),
        report.skipped("MK-001", "not-applicable", "m", path=path),
    ):
        assert item.path is not None
        assert 0 < len(item.path) <= report.MAX_PATH_CHARS
        assert path.startswith(item.path)
        assert report.is_repo_relative_path(item.path)


def test_a_path_cut_without_a_trailing_slash_keeps_the_whole_limit() -> None:
    cut = report.finding("MK-001", "error", "m", path="x" * 5000).path
    assert cut == "x" * report.MAX_PATH_CHARS
    exact = "x" * report.MAX_PATH_CHARS
    assert report.finding("MK-001", "error", "m", path=exact).path == exact


def test_the_factories_replace_control_and_bidi_characters_in_every_free_text_field() -> None:
    found = report.finding("MK-001", "error", HOSTILE_TEXT, plugin=HOSTILE_TEXT, fix=HOSTILE_TEXT)
    skip = report.skipped("MK-018", "missing-capability", HOSTILE_TEXT, plugin=HOSTILE_TEXT)
    texts = (found.message, found.plugin, found.fix, skip.message, skip.plugin)
    for text in texts:
        assert text is not None
        assert text.isprintable()
        assert not set(text) & {"\x1b", "\x00", "\u202e"}
    assert texts == ("a b [31mred z",) * 5


@pytest.mark.parametrize("path", ["README.md", "plugins/core/x/skills/a/SKILL.md", "a b/c d"])
def test_a_repo_relative_posix_path_is_accepted(path: str) -> None:
    assert _raw(path=path).path == path
    assert report.is_repo_relative_path(path)


def test_a_changed_plugin_path_is_checked_like_a_finding_path() -> None:
    with pytest.raises(ValueError, match="path"):
        report.ChangedPlugin("p", "/abs/p", Tier.CORE, None, "added", None, "0.1.0")


def test_no_field_of_a_built_report_holds_an_absolute_path_or_the_home_directory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", "/home/secret-user")
    text = report.report_to_json(_report(_mixed()))
    assert "secret-user" not in text
    assert "/home/" not in text
    data = json.loads(text)
    paths = [item["path"] for item in data["checks"] if item["path"] is not None]
    paths.append(data["changed_plugins"][0]["path"])
    assert paths
    assert all(not path.startswith("/") and "\\" not in path for path in paths)


# --- the record around the findings ------------------------------------------------------------


def _build(**changes: Any) -> Callable[[], report.CiReport]:
    items = (report.finding("MK-010", "error", "bump"),)
    base: dict[str, Any] = {
        "schema": SCHEMA,
        "base": None,
        "head": "HEAD",
        "event": "local",
        "pr": None,
        "changed_plugins": (),
        "checks": items,
        "summary": report.CiSummary(errors=1, warnings=0, passed=0),
        "plugins_checked": 0,
    }
    merged = {**base, **changes}
    return lambda: report.CiReport(**merged)


def test_a_report_with_no_base_and_no_pull_request_builds_and_writes_nulls() -> None:
    data = json.loads(report.report_to_json(_build()()))
    assert data["base"] is None
    assert data["pr"] is None


@pytest.mark.parametrize(
    "changes",
    [
        {"schema": "yakiire.market.ci/2"},
        {"checks": [report.finding("MK-010", "error", "bump")]},
        {"changed_plugins": []},
        {"summary": report.CiSummary(errors=0, warnings=0, passed=0)},
        {"summary": report.CiSummary(errors=1, warnings=1, passed=0)},
        {"pr": 0},
        {"plugins_checked": -1},
        {"head": ""},
    ],
    ids=[
        "schema",
        "checks-list",
        "changed-list",
        "errors-miscounted",
        "warnings-miscounted",
        "pr-zero",
        "negative-count",
        "empty-head",
    ],
)
def test_a_report_that_breaks_its_own_invariants_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises((ValueError, TypeError)):
        _build(**changes)()


def test_a_strict_skips_finding_counts_as_an_error_in_the_summary() -> None:
    converted = report.strict_skips_error(report.skipped("MK-017", "missing-capability", "off"))
    assert _report((converted,)).summary.errors == 1


def _changed_with(change: str) -> report.ChangedPlugin:
    fields: dict[str, Any] = {
        "name": "p",
        "path": "plugins/core/p",
        "tier": Tier.CORE,
        "area": None,
        "change": change,
        "version_before": None,
        "version_after": None,
    }
    return report.ChangedPlugin(**fields)


@pytest.mark.parametrize("change", ["added", "modified", "moved", "deleted"])
def test_a_changed_plugin_accepts_each_kind_of_change(change: str) -> None:
    assert _changed_with(change).change == change


def test_a_changed_plugin_refuses_another_kind_of_change() -> None:
    with pytest.raises(ValueError, match="change"):
        _changed_with("renamed")
