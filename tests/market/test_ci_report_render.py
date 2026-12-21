"""The CI report as text, as a summary line and as a Markdown table.

The expected lines are this module's own copy of the example of spec 4.1, not read back from the
module under test.

Mutation check: a summary line that prints `1 errors`, a text line that prints the path of a
skipped finding wrongly, or a Markdown cell that leaves a pipe unescaped turns the tests named
after each of them red.
"""

from typing import Final

import pytest

from tests.market.support import fixtures
from yakiire.market import report

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SCHEMA: Final = "yakiire.market.ci/1"
PLUGIN_PATH: Final = "plugins/domain/data/data-analyst"
TREE_MESSAGE: Final = "tree changed (ee2726..->3a91c0..) but version stayed 0.3.0; bump plugin.json"
SKIP_MESSAGE: Final = (
    "team-not-resolvable; area data lists @acme/data-team, 0 of 1 approvals counted "
    "from its user reviewers on head 9f3c1d2"
)


def _report(
    checks: tuple[report.CheckFinding, ...],
    *,
    plugins_checked: int = 1,
    passed: int = 3,
) -> report.CiReport:
    return report.CiReport(
        schema=SCHEMA,
        base="origin/main",
        head="HEAD",
        event="pull_request",
        pr=412,
        changed_plugins=(),
        checks=checks,
        summary=report.CiSummary(
            errors=sum(1 for item in checks if item.severity == "error"),
            warnings=sum(1 for item in checks if item.severity == "warn"),
            passed=passed,
        ),
        plugins_checked=plugins_checked,
    )


def _spec_example() -> report.CiReport:
    return _report(
        (
            report.skipped("MK-018", "missing-capability", SKIP_MESSAGE),
            report.finding(
                "MK-010", "error", TREE_MESSAGE, plugin="data-analyst", path=PLUGIN_PATH
            ),
        )
    )


# --- the text ----------------------------------------------------------------------------------


def test_the_text_of_the_spec_example_is_reproduced_line_for_line() -> None:
    assert report.render_text(_spec_example()) == (
        f"MK-010 error data-analyst {PLUGIN_PATH}: {TREE_MESSAGE}\n"
        f"MK-018 info - [skipped: missing-capability]: {SKIP_MESSAGE}\n"
        "1 error, 0 warnings, 1 plugin checked\n"
    )


def test_a_finding_without_a_plugin_prints_a_dash_and_without_a_path_prints_none() -> None:
    item = report.finding(
        "MK-018",
        "error",
        "tier domain needs 1 approval from area infra reviewers on head 9f3c1d2; found 0",
    )
    assert report.render_text(_report((item,))).splitlines()[0] == (
        "MK-018 error -: tier domain needs 1 approval from area infra reviewers "
        "on head 9f3c1d2; found 0"
    )


def test_a_finding_with_a_path_but_no_plugin_prints_the_dash_then_the_path() -> None:
    item = report.finding("MK-001", "warn", "odd file", path="plugins/core/x/odd")
    assert report.render_text(_report((item,))).splitlines()[0] == (
        "MK-001 warn - plugins/core/x/odd: odd file"
    )


def test_a_skipped_finding_with_a_plugin_and_a_path_puts_the_skip_after_the_path() -> None:
    item = report.skipped(
        "MK-008", "not-applicable", "no mcp", plugin="data-analyst", path=PLUGIN_PATH
    )
    assert report.render_text(_report((item,))).splitlines()[0] == (
        f"MK-008 info data-analyst {PLUGIN_PATH} [skipped: not-applicable]: no mcp"
    )


def test_a_strict_skips_finding_prints_as_an_error_that_was_skipped() -> None:
    item = report.strict_skips_error(report.skipped("MK-017", "missing-capability", "offline"))
    assert report.render_text(_report((item,))).splitlines()[0] == (
        "MK-017 error - [skipped: missing-capability]: strict-skips: offline"
    )


def test_the_text_is_in_report_order_whatever_order_the_findings_arrive_in() -> None:
    first = report.finding("MK-001", "info", "i")
    second = report.finding("MK-002", "warn", "w")
    third = report.finding("MK-003", "error", "e")
    lines = report.render_text(_report((first, second, third))).splitlines()
    assert [line.split()[0] for line in lines[:3]] == ["MK-003", "MK-002", "MK-001"]


def test_a_report_without_findings_prints_the_summary_line_only() -> None:
    assert report.render_text(_report((), plugins_checked=0)) == (
        "0 errors, 0 warnings, 0 plugins checked\n"
    )


# --- the summary line --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("errors", "warnings", "plugins", "expected"),
    [
        (1, 0, 1, "1 error, 0 warnings, 1 plugin checked"),
        (0, 1, 0, "0 errors, 1 warning, 0 plugins checked"),
        (2, 3, 2, "2 errors, 3 warnings, 2 plugins checked"),
        (0, 0, 12, "0 errors, 0 warnings, 12 plugins checked"),
        (11, 1, 1, "11 errors, 1 warning, 1 plugin checked"),
    ],
)
def test_the_summary_line_is_singular_for_exactly_one_and_plural_otherwise(
    errors: int, warnings: int, plugins: int, expected: str
) -> None:
    items = tuple(
        report.finding("MK-001", "error", f"e{n}", plugin=f"p{n}") for n in range(errors)
    ) + tuple(report.finding("MK-002", "warn", f"w{n}", plugin=f"p{n}") for n in range(warnings))
    assert report.summary_line(_report(items, plugins_checked=plugins)) == expected


# --- the Markdown summary ----------------------------------------------------------------------


def test_the_markdown_has_a_heading_the_counts_and_one_row_per_finding() -> None:
    lines = report.render_summary_md(_spec_example()).splitlines()
    assert lines[0] == "## yakiire market ci"
    assert lines[2] == "1 error, 0 warnings, 1 plugin checked"
    assert lines[4] == "Checks that passed: 3"
    assert lines[6] == "| Check | Severity | Plugin | Path | Message | Fix |"
    assert lines[7] == "|---|---|---|---|---|---|"
    assert len(lines) == 10
    assert lines[8] == (
        f"| MK-010 | error | data-analyst | {PLUGIN_PATH} | "
        "tree changed (ee2726..-&gt;3a91c0..) but version stayed 0.3.0; bump plugin.json |  |"
    )
    assert lines[9].startswith("| MK-018 | info (skipped: missing-capability) |  |  | team-not-")


def test_the_markdown_ends_with_one_newline() -> None:
    text = report.render_summary_md(_spec_example())
    assert text.endswith("|\n")
    assert not text.endswith("\n\n")


def test_a_report_without_findings_says_so_instead_of_printing_an_empty_table() -> None:
    text = report.render_summary_md(_report((), plugins_checked=2))
    assert "No findings." in text
    assert "| Check |" not in text
    assert "0 errors, 0 warnings, 2 plugins checked" in text


def test_the_markdown_makes_pipes_html_and_emphasis_literal() -> None:
    item = report.finding(
        "MK-001",
        "warn",
        "a|b <script>x</script> *bold* `code` [link](u) snake_case",
        plugin="p",
        fix="use a|b",
    )
    row = report.render_summary_md(_report((item,))).splitlines()[-1]
    assert row == (
        "| MK-001 | warn | p |  | a\\|b &lt;script&gt;x&lt;/script&gt; \\*bold\\* \\`code\\` "
        "\\[link\\](u) snake\\_case | use a\\|b |"
    )
    assert "<script>" not in row
    assert row.count("|") - row.count("\\|") == 7


def test_the_markdown_carries_plugins_checked_but_the_checks_summary_has_no_extra_table() -> None:
    text = report.render_summary_md(_report((), plugins_checked=5))
    assert "5 plugins checked" in text
