"""`lint_plugin`: the plugin-scope rules on a plugin root and what a rule is told of its manifest.

A plugin result has scope `plugin`, no name and no stages, the folder hash of the plugin root, and
runs the plugin rules plus the plugin side of a rule of scope `both`. A rule gets `PluginFacts`:
the root, the display path and the manifest (`.claude-plugin/plugin.json`) read through `safeio`
with the cap of `core.mcpsurfaces`. A manifest that is not usable is `None` with a reason, never an
exception: missing, too_large, unreadable, unsafe (a link or not a regular file), not_json or
not_object. A plugin has no SKILL.md body, so nothing is suppressed in its result.
"""

import json
import os
from collections.abc import Iterable
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast

import pytest

from tests.core.lint.helpers import (
    GOOD_SKILL,
    StepClock,
    both_rule,
    check_of,
    context,
    finding,
    plugin_rule,
    rule,
    statuses,
    write_files,
)
from yakiire.core.folderhash import skill_sha256
from yakiire.core.lint.engine import lint_plugin
from yakiire.core.lint.models import Finding, LintContext, PluginFacts, SkillFacts
from yakiire.core.lint.runner import make_plan
from yakiire.core.mcpsurfaces import MAX_MANIFEST_BYTES
from yakiire.core.skillfmt.constants import LINT_TIME_BUDGET_S
from yakiire.core.skillfmt.models import PluginRef

MANIFEST = ".claude-plugin/plugin.json"
NESTING_DEPTH = 20_000  # far past the recursion limit of the JSON reader, yet under the size cap


def _plugin(
    tmp_path: Path, manifest: str | bytes | None, *, extra: dict[str, str] | None = None
) -> PluginRef:
    files: dict[str, str | bytes] = {} if extra is None else dict(extra)
    if manifest is not None:
        files[MANIFEST] = manifest
    root = write_files(tmp_path / "plug", files)
    return PluginRef(path=root, display="plug")


def _facts_of(ref: PluginRef) -> PluginFacts:
    seen: list[PluginFacts] = []

    def spy(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
        seen.append(facts)
        return ()

    lint_plugin(ref, context(plugin_rule("SK-TST-001", check=spy)))
    (facts,) = seen
    return facts


# --- the result -------------------------------------------------------------------------------


def test_a_plugin_result_has_the_plugin_scope_no_name_no_stages_and_the_folder_hash(
    tmp_path: Path,
) -> None:
    ref = _plugin(tmp_path, '{"name": "plug"}')
    result = lint_plugin(ref, context(plugin_rule("SK-TST-001")))
    assert (result.path, result.scope, result.name, result.stages) == ("plug", "plugin", None, None)
    assert result.skill_sha256 == skill_sha256(ref.path)
    assert result.aliases == ()
    assert statuses(result) == {"SK-TST-001": "pass"}
    assert (result.summary.rules_applicable, result.summary.gate) == (1, "pass")


def test_a_plugin_result_counts_no_long_lines_and_no_ignore_comments(tmp_path: Path) -> None:
    ref = _plugin(tmp_path, '{"name": "plug"}')
    result = lint_plugin(ref, context(plugin_rule("SK-TST-001")))
    assert (result.long_lines, result.ignored_comments) == (0, 0)
    assert result.partial is False


def test_only_the_plugin_side_of_the_rules_runs_on_a_plugin(tmp_path: Path) -> None:
    ran: list[str] = []

    def skill_side(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        ran.append("skill")
        return ()

    def plugin_side(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
        ran.append("plugin")
        return ()

    ctx = context(
        rule("SK-TST-001"),
        plugin_rule("SK-TST-002", check=plugin_side),
        both_rule("SK-TST-003", "warn", skill=skill_side, plugin=plugin_side),
    )
    result = lint_plugin(_plugin(tmp_path, "{}"), ctx)
    assert statuses(result) == {"SK-TST-002": "pass", "SK-TST-003": "pass"}
    assert sorted(ran) == ["plugin", "plugin"]


def test_a_finding_of_a_plugin_rule_gets_the_display_path_and_blocks(tmp_path: Path) -> None:
    def broken(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
        return [finding("SK-TST-001", "error", file=MANIFEST, line=1, col=1)]

    result = lint_plugin(
        _plugin(tmp_path, "{}"), context(plugin_rule("SK-TST-001", "error", check=broken))
    )
    (found,) = result.findings
    assert (found.file, found.blocking, found.suppressed) == ("plug/" + MANIFEST, True, False)
    assert result.summary.gate == "fail"
    assert check_of(result, "SK-TST-001").findings[0] is found


def test_a_deselected_plugin_rule_is_not_applicable(tmp_path: Path) -> None:
    ctx = context(plugin_rule("SK-TST-001"), plugin_rule("SK-TST-002"), select=("SK-TST-002",))
    assert statuses(lint_plugin(_plugin(tmp_path, "{}"), ctx)) == {
        "SK-TST-001": "n/a",
        "SK-TST-002": "pass",
    }


def test_a_plugin_rule_that_raises_is_skipped_with_an_error_on_the_manifest_file(
    tmp_path: Path,
) -> None:
    def boom(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
        raise ValueError("boom")

    result = lint_plugin(_plugin(tmp_path, "{}"), context(plugin_rule("SK-TST-001", check=boom)))
    assert check_of(result, "SK-TST-001").status == "skipped"
    assert [(item.rule_id, item.file, item.exception) for item in result.internal_errors] == [
        ("SK-TST-001", "plug/" + MANIFEST, "ValueError: boom")
    ]
    assert result.partial is True


def test_a_comment_in_a_skill_of_the_plugin_does_not_suppress_a_plugin_finding(
    tmp_path: Path,
) -> None:
    ref = _plugin(
        tmp_path,
        "{}",
        extra={
            "skills/x/SKILL.md": GOOD_SKILL
            + '<!-- yakiire:ignore SK-TST-001 reason="nope nope" -->\n'
        },
    )

    def warns(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
        return [finding("SK-TST-001", file=MANIFEST)]

    result = lint_plugin(ref, context(plugin_rule("SK-TST-001", check=warns)))
    assert result.findings[0].suppressed is False


# --- the manifest -----------------------------------------------------------------------------


def test_a_manifest_is_read_as_a_frozen_mapping(tmp_path: Path) -> None:
    facts = _facts_of(_plugin(tmp_path, '{"name": "plug", "skills": ["a", {"b": 1}]}'))
    assert facts.manifest_error is None
    manifest: Any = facts.manifest
    assert isinstance(manifest, MappingProxyType)
    assert manifest["name"] == "plug"
    assert isinstance(manifest["skills"], tuple)
    assert manifest["skills"][0] == "a"
    assert isinstance(manifest["skills"][1], MappingProxyType)
    with pytest.raises(TypeError):
        cast(Any, facts.manifest)["name"] = "other"


def test_the_facts_name_the_root_and_the_display(tmp_path: Path) -> None:
    ref = _plugin(tmp_path, "{}")
    facts = _facts_of(ref)
    assert facts.root == ref.path
    assert facts.display == "plug"


def test_a_manifest_with_a_byte_order_mark_is_read(tmp_path: Path) -> None:
    facts = _facts_of(_plugin(tmp_path, b"\xef\xbb\xbf" + json.dumps({"name": "plug"}).encode()))
    assert facts.manifest_error is None
    assert facts.manifest is not None and facts.manifest["name"] == "plug"


@pytest.mark.parametrize(
    "manifest, reason",
    [
        (None, "missing"),
        ("{not json", "not_json"),
        ("", "not_json"),
        (b"\xff\xfe\x00", "not_json"),
        ("[1, 2]", "not_object"),
        ('"text"', "not_object"),
        ("null", "not_object"),
    ],
)
def test_a_manifest_that_is_not_usable_is_none_with_a_reason(
    tmp_path: Path, manifest: str | bytes | None, reason: str
) -> None:
    facts = _facts_of(_plugin(tmp_path, manifest))
    assert (facts.manifest, facts.manifest_error) == (None, reason)


def test_a_plugin_given_the_plan_of_a_run_is_held_to_the_deadline_of_that_run(
    tmp_path: Path,
) -> None:
    clock = StepClock()
    ctx = context(plugin_rule("SK-TST-001"), clock=clock)
    plan = make_plan(ctx)
    clock.advance(LINT_TIME_BUDGET_S * 1000)
    result = lint_plugin(_plugin(tmp_path, "{}"), ctx, plan=plan)
    assert statuses(result) == {"SK-TST-001": "skipped"}
    assert result.partial is True


def test_a_manifest_nested_deeper_than_the_parser_can_go_is_not_json(tmp_path: Path) -> None:
    deep = '{"a":' * NESTING_DEPTH + "1" + "}" * NESTING_DEPTH
    assert len(deep) < MAX_MANIFEST_BYTES
    facts = _facts_of(_plugin(tmp_path, deep))
    assert (facts.manifest, facts.manifest_error) == (None, "not_json")


def test_a_manifest_over_the_cap_is_too_large_and_exactly_the_cap_is_read(tmp_path: Path) -> None:
    padding = " " * (MAX_MANIFEST_BYTES - len("{}"))
    exact = _facts_of(_plugin(tmp_path, "{}" + padding))
    assert (exact.manifest_error, exact.manifest) == (None, {})
    over = _facts_of(_plugin(tmp_path / "over", "{}" + padding + " "))
    assert (over.manifest, over.manifest_error) == (None, "too_large")


def test_a_manifest_that_is_a_link_is_unsafe_and_never_followed(tmp_path: Path) -> None:
    other = tmp_path / "elsewhere.json"
    other.write_text('{"name": "outside"}')
    ref = _plugin(tmp_path, None)
    (ref.path / ".claude-plugin").mkdir()
    os.symlink(other, ref.path / MANIFEST)
    facts = _facts_of(ref)
    assert (facts.manifest, facts.manifest_error) == (None, "unsafe")


def test_a_manifest_folder_that_is_a_plain_file_means_the_manifest_is_missing(
    tmp_path: Path,
) -> None:
    ref = _plugin(tmp_path, None, extra={".claude-plugin": "not a folder"})
    facts = _facts_of(ref)
    assert (facts.manifest, facts.manifest_error) == (None, "missing")


def test_a_manifest_that_is_a_folder_is_unsafe(tmp_path: Path) -> None:
    ref = _plugin(tmp_path, None)
    (ref.path / MANIFEST).mkdir(parents=True)
    assert _facts_of(ref).manifest_error == "unsafe"


def test_an_unreadable_manifest_is_none_with_a_reason(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root reads a file whatever its mode")
    ref = _plugin(tmp_path, "{}")
    locked = ref.path / MANIFEST
    locked.chmod(0)
    try:
        facts = _facts_of(ref)
    finally:
        locked.chmod(0o644)
    assert (facts.manifest, facts.manifest_error) == (None, "unreadable")
