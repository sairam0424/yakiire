"""SK-PLG-001 and SK-EXT-001: the rules of a plugin root (S01 5.4, D-S01-14, D-S01-18).

PLG-001 reads `experimental.evals` of `.claude-plugin/plugin.json`: a folder name, or a list whose
first entry is one, with or without a leading `./`. The folder must exist below the plugin root; a
value that is not a folder name is `bad_value`, a path that leaves the plugin, by its text or
through a link, is `outside_plugin_root`, and one that leads nowhere (or to a file) is
`eval_dir_missing`. The rule is an error at every tier, anchored at the manifest. A manifest that
cannot be read gives it no verdict.

EXT-001 maps what `claude plugin validate --json` says into findings, through the adapter module
of the lane (`lint.claude_validate`, built after the rules), and only when the run asks for it.
These tests give the rule a stand-in for that module: it is the program that runs `claude`, which a
test never starts.
"""

import json
import os
import sys
import types
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.core.lint.helpers import check_of, context, finding, write_files
from yakiire.core.lint import registry
from yakiire.core.lint import rules as rules_package
from yakiire.core.lint.engine import lint_plugin
from yakiire.core.lint.models import (
    Finding,
    LintContext,
    NotApplicable,
    PluginFacts,
    RuleSkipped,
    SkillResult,
)
from yakiire.core.lint.rules.plugin import EXT_RULE, RULES, ext_001, plg_001
from yakiire.core.skillfmt.constants import Tier
from yakiire.core.skillfmt.models import PluginRef

MANIFEST = ".claude-plugin/plugin.json"
ADAPTER = "yakiire.core.lint.claude_validate"
CREATE_HINT = "create the folder, or remove experimental.evals from the manifest"
INSIDE_HINT = "keep the evals folder inside the plugin"
VALUE_HINT = 'write the folder as a path, like "evals" or ["evals"]'
FILES = {"README.md": "x"}


def _plugin(tmp_path: Path, manifest: object, files: dict[str, str | bytes] | None = None) -> Path:
    text = manifest if isinstance(manifest, str) else json.dumps(manifest)
    return write_files(tmp_path / "plug", {MANIFEST: text, **(files or {})})


def _lint(root: Path, rule: str = "SK-PLG-001", *, validate: bool = False) -> SkillResult:
    ctx = context(select=(rule,), claude_validate=validate)
    return lint_plugin(PluginRef(path=root, display="plug"), ctx)


def _evals(
    tmp_path: Path, value: object, files: dict[str, str | bytes] | None = None
) -> SkillResult:
    return _lint(_plugin(tmp_path, {"experimental": {"evals": value}}, files))


def test_the_two_rules_are_the_plugin_rules_of_the_catalog() -> None:
    assert [(item.spec.id, item.spec.scope, item.check) for item in RULES] == [
        ("SK-PLG-001", "plugin", plg_001)
    ]
    assert (EXT_RULE.spec.id, EXT_RULE.spec.scope, EXT_RULE.check) == (
        "SK-EXT-001",
        "plugin",
        ext_001,
    )
    assert EXT_RULE.spec.severity_by_target == {}


# --- SK-PLG-001: the evals folder exists -------------------------------------------------------


@pytest.mark.parametrize("value", ["evals", "./evals", "evals/", "./evals/", "tests/evals"])
def test_an_evals_folder_that_is_there_passes(tmp_path: Path, value: str) -> None:
    folder = value.removeprefix("./").rstrip("/")
    result = _evals(tmp_path, value, {f"{folder}/case.md": "x"})
    assert result.findings == ()
    assert check_of(result, "SK-PLG-001").status == "pass"


def test_a_list_is_read_by_its_first_entry_and_the_rest_is_not_looked_at(tmp_path: Path) -> None:
    files: dict[str, str | bytes] = {"evals/case.md": "x"}
    assert _evals(tmp_path, ["evals", "missing", 7], files).findings == ()
    (item,) = _evals(tmp_path / "b", ["missing", "evals"], files).findings
    assert dict(item.data) == {"reason": "eval_dir_missing", "path": "missing"}


@pytest.mark.parametrize("value", ["evals", ["evals"], "./evals", ["./evals"]])
def test_a_missing_evals_folder_is_an_error_at_the_manifest_at_every_tier(
    tmp_path: Path, value: object
) -> None:
    tiers: tuple[Tier, ...] = ("domain", "core", "always-on")
    for tier in tiers:
        root = _plugin(tmp_path / tier, {"experimental": {"evals": value}})
        ctx = context(select=("SK-PLG-001",), tier=tier)
        result = lint_plugin(PluginRef(path=root, display="plug"), ctx)
        (item,) = result.findings
        written = value[0] if isinstance(value, list) else value
        assert (item.rule_id, item.severity, item.file, item.line, item.col) == (
            "SK-PLG-001",
            "error",
            f"plug/{MANIFEST}",
            1,
            1,
        )
        assert item.message == (
            f"experimental.evals names {written}, which is not a folder in the plugin"
        )
        assert item.hint == CREATE_HINT
        assert dict(item.data) == {"reason": "eval_dir_missing", "path": written}
        assert (item.blocking, result.summary.gate) == (True, "fail")


def test_an_evals_path_that_is_a_file_is_not_a_folder(tmp_path: Path) -> None:
    (item,) = _evals(tmp_path, "evals", {"evals": "a file"}).findings
    assert dict(item.data)["reason"] == "eval_dir_missing"


def test_the_plugin_folder_itself_is_a_folder(tmp_path: Path) -> None:
    assert _evals(tmp_path, ".").findings == ()
    assert _evals(tmp_path / "b", "./").findings == ()
    assert _evals(tmp_path / "c", "skills/..").findings == ()


@pytest.mark.parametrize("value", ["../evals", "evals/../../x", "/abs/evals", "..", "/"])
def test_a_path_that_leaves_the_plugin_by_its_text_is_outside(tmp_path: Path, value: str) -> None:
    write_files(tmp_path / "evals", {"case.md": "outside"})
    (item,) = _evals(tmp_path, value).findings
    assert item.message == f"experimental.evals names {value}, which is outside the plugin folder"
    assert item.hint == INSIDE_HINT
    assert dict(item.data) == {"reason": "outside_plugin_root", "path": value}
    assert (item.severity, item.blocking) == ("error", True)


def test_an_outside_path_is_never_looked_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_files(tmp_path / "elsewhere", {"case.md": "outside"})
    root = _plugin(tmp_path / "p", {"experimental": {"evals": "../../elsewhere"}})
    asked: list[str] = []
    real_lstat, real_stat = os.lstat, os.stat

    def lstat_spy(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        asked.append(os.fspath(path))
        return real_lstat(path, *args, **kwargs)

    def stat_spy(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        asked.append(os.fspath(path))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat_spy)
    monkeypatch.setattr(os, "stat", stat_spy)
    result = _lint(root)
    assert [dict(item.data)["reason"] for item in result.findings] == ["outside_plugin_root"]
    assert not [path for path in asked if "elsewhere" in path]


def test_an_evals_link_to_a_folder_of_the_plugin_passes_and_one_that_leaves_it_does_not(
    tmp_path: Path,
) -> None:
    write_files(tmp_path / "elsewhere", {"case.md": "outside"})
    root = _plugin(tmp_path / "p", {"experimental": {"evals": "inside"}}, {"real/case.md": "x"})
    os.symlink("real", root / "inside")
    assert _lint(root).findings == ()
    other = _plugin(tmp_path / "q", {"experimental": {"evals": "escape"}})
    os.symlink(tmp_path / "elsewhere", other / "escape")
    (item,) = _lint(other).findings
    assert dict(item.data)["reason"] == "outside_plugin_root"


def test_an_evals_link_that_leads_nowhere_is_a_missing_folder(tmp_path: Path) -> None:
    root = _plugin(tmp_path, {"experimental": {"evals": "gone"}})
    os.symlink("nowhere", root / "gone")
    (item,) = _lint(root).findings
    assert dict(item.data)["reason"] == "eval_dir_missing"


@pytest.mark.parametrize(
    ("value", "found"),
    [
        (5, "a number"),
        (1.5, "a number"),
        (True, "a boolean"),
        (None, "null"),
        ({}, "a mapping"),
        ({"a": "b"}, "a mapping"),
        ([], "an empty list"),
        ([5], "a number"),
        ([None], "null"),
        ([["evals"]], "a list"),
        ([{}], "a mapping"),
        ("", '""'),
        ("   ", '"   "'),
        ("\t", '"\t"'),
        ([""], '""'),
        (["  "], '"  "'),
    ],
)
def test_a_value_that_is_not_a_folder_name_is_a_bad_value(
    tmp_path: Path, value: object, found: str
) -> None:
    (item,) = _evals(tmp_path, value).findings
    assert item.message == f"experimental.evals must name a folder, found {found}"
    assert item.hint == VALUE_HINT
    assert dict(item.data) == {"reason": "bad_value", "found": found}
    assert (item.severity, item.file, item.line, item.col) == ("error", f"plug/{MANIFEST}", 1, 1)


@pytest.mark.parametrize(
    "manifest",
    [
        {},
        {"name": "p"},
        {"experimental": {}},
        {"experimental": {"monitors": "x"}},
        {"experimental": "text"},
        {"experimental": [1, 2]},
        {"experimental": None},
        {"evals": "missing"},
    ],
)
def test_a_manifest_that_declares_no_evals_passes(tmp_path: Path, manifest: object) -> None:
    result = _lint(_plugin(tmp_path, manifest))
    assert result.findings == ()
    assert check_of(result, "SK-PLG-001").status == "pass"


def test_a_name_with_a_nul_byte_or_a_backslash_is_a_missing_folder(tmp_path: Path) -> None:
    assert [dict(item.data)["reason"] for item in _evals(tmp_path, "ev\x00als").findings] == [
        "eval_dir_missing"
    ]
    assert [dict(item.data)["reason"] for item in _evals(tmp_path / "b", "ev\\als").findings] == [
        "eval_dir_missing"
    ]


@pytest.mark.parametrize("manifest", ["", "not json", "[1, 2]", "7", '"text"', "{"])
def test_a_manifest_that_cannot_be_read_gives_no_verdict(tmp_path: Path, manifest: str) -> None:
    result = _lint(_plugin(tmp_path, manifest))
    assert check_of(result, "SK-PLG-001").status == "skipped"
    assert result.internal_errors == ()


def test_a_missing_manifest_gives_no_verdict(tmp_path: Path) -> None:
    root = write_files(tmp_path / "plug", FILES)
    assert check_of(_lint(root), "SK-PLG-001").status == "skipped"


def test_a_manifest_with_a_byte_order_mark_is_read(tmp_path: Path) -> None:
    root = _plugin(tmp_path, "")
    (root / MANIFEST).write_bytes(b'\xef\xbb\xbf{"experimental": {"evals": "missing"}}')
    assert [dict(item.data)["reason"] for item in _lint(root).findings] == ["eval_dir_missing"]


def test_the_committed_plugin_fixture_passes() -> None:
    from tests.support.paths import FIXTURES

    result = _lint(FIXTURES / "plugins" / "minimal", "SK-PLG-001")
    assert result.findings == ()


def test_a_finding_of_a_plugin_is_never_suppressed(tmp_path: Path) -> None:
    root = _plugin(tmp_path, {"experimental": {"evals": "gone"}})
    (item,) = _lint(root).findings
    assert (item.suppressed, item.blocking) == (False, True)


def test_the_rule_is_called_with_the_facts_of_the_plugin(tmp_path: Path) -> None:
    root = _plugin(tmp_path, {"experimental": {"evals": "gone"}})
    facts = PluginFacts(root, "plug", {"experimental": {"evals": "gone"}}, None)
    (item,) = plg_001(facts, context(select=("SK-PLG-001",)))
    assert (item.file, item.data["reason"]) == (MANIFEST, "eval_dir_missing")
    broken = PluginFacts(root, "plug", None, "not_json")
    with pytest.raises(RuleSkipped):
        tuple(plg_001(broken, context(select=("SK-PLG-001",))))


# --- SK-EXT-001: what claude plugin validate says ----------------------------------------------


@pytest.fixture
def ext_registered(monkeypatch: pytest.MonkeyPatch) -> None:
    """The registry of a run, with SK-EXT-001 added to it: the rule is built but not assembled
    into `ALL_RULES` yet (see `rules.plugin`), so a test that runs it through the engine adds it."""
    monkeypatch.setattr(registry, "ALL_RULES", (*rules_package.ALL_RULES, EXT_RULE))


@dataclass(frozen=True)
class _Outcome:
    status: str
    findings: tuple[Finding, ...] = ()
    reason: str = ""
    version: str | None = None


def _adapter(
    monkeypatch: pytest.MonkeyPatch, run: Callable[..., _Outcome]
) -> list[tuple[Path, str | None]]:
    calls: list[tuple[Path, str | None]] = []

    def run_validate(plugin_root: Path, *, claude_bin: str | None = None) -> _Outcome:
        calls.append((plugin_root, claude_bin))
        return run(plugin_root, claude_bin=claude_bin)

    module = types.ModuleType(ADAPTER)
    vars(module)["run_validate"] = run_validate
    monkeypatch.setitem(sys.modules, ADAPTER, module)
    return calls


def _ext_ctx() -> LintContext:
    return context(select=("SK-EXT-001",), claude_validate=True)


@pytest.mark.usefixtures("ext_registered")
def test_what_the_adapter_reports_becomes_the_findings_of_the_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reported = (
        finding("SK-EXT-001", "warn", file=MANIFEST, line=1, col=1, reason="manifest_warning"),
        finding("SK-EXT-001", "error", file=MANIFEST, line=1, col=1, reason="manifest_error"),
    )
    calls = _adapter(monkeypatch, lambda root, claude_bin: _Outcome("ok", reported))
    root = _plugin(tmp_path, {"name": "p"})
    result = _lint(root, "SK-EXT-001", validate=True)
    assert [(item.rule_id, item.severity) for item in result.findings] == [
        ("SK-EXT-001", "warn"),
        ("SK-EXT-001", "error"),
    ]
    assert calls == [(root, None)]
    assert check_of(result, "SK-EXT-001").status == "fail"


@pytest.mark.usefixtures("ext_registered")
def test_a_validation_that_reports_nothing_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _adapter(monkeypatch, lambda root, claude_bin: _Outcome("ok"))
    result = _lint(_plugin(tmp_path, {"name": "p"}), "SK-EXT-001", validate=True)
    assert result.findings == ()
    assert check_of(result, "SK-EXT-001").status == "pass"


@pytest.mark.usefixtures("ext_registered")
def test_the_binary_the_run_names_is_handed_to_the_adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _adapter(monkeypatch, lambda root, claude_bin: _Outcome("ok"))
    root = _plugin(tmp_path, {"name": "p"})
    ctx = LintContext(select=("SK-EXT-001",), claude_validate=True, claude_bin="/opt/claude")
    lint_plugin(PluginRef(path=root, display="plug"), ctx)
    assert calls == [(root, "/opt/claude")]


@pytest.mark.usefixtures("ext_registered")
def test_a_validation_that_could_not_run_is_skipped_and_never_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _adapter(monkeypatch, lambda root, claude_bin: _Outcome("skipped", reason="claude not found"))
    result = _lint(_plugin(tmp_path, {"name": "p"}), "SK-EXT-001", validate=True)
    assert result.findings == ()
    assert check_of(result, "SK-EXT-001").status == "skipped"
    assert (result.internal_errors, result.partial, result.summary.gate) == ((), False, "pass")


def test_the_reason_a_validation_was_skipped_goes_with_the_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _adapter(monkeypatch, lambda root, claude_bin: _Outcome("skipped", reason="timed out"))
    facts = PluginFacts(_plugin(tmp_path, {}), "plug", {}, None)
    with pytest.raises(RuleSkipped, match="timed out"):
        tuple(ext_001(facts, _ext_ctx()))


@pytest.mark.usefixtures("ext_registered")
def test_a_run_that_does_not_ask_for_the_validation_never_calls_the_adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _adapter(monkeypatch, lambda root, claude_bin: _Outcome("ok"))
    root = _plugin(tmp_path, {"name": "p"})
    facts = PluginFacts(root, "plug", {}, None)
    with pytest.raises(NotApplicable):
        tuple(ext_001(facts, context(select=("SK-EXT-001",))))
    assert calls == []
    result = lint_plugin(PluginRef(path=root, display="plug"), context(select=("SK-EXT-001",)))
    assert [item.spec.id for item in result.outcomes if item.status != "n/a"] == []
    assert calls == []


@pytest.mark.usefixtures("ext_registered")
def test_the_adapter_is_asked_with_the_root_and_without_a_manifest_when_there_is_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _adapter(monkeypatch, lambda root, claude_bin: _Outcome("ok"))
    root = write_files(tmp_path / "plug", FILES)
    _lint(root, "SK-EXT-001", validate=True)
    assert calls == [(root, None)]
