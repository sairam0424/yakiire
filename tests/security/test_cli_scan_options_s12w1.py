"""`scan skill` and the six options that reach the extension through the seam (step 10, unit G3a).

`scan skill` takes `--output`, `--record`, `--home`, `--baseline`, `--tier` and `--skillspector`.
They are served by the extension that the root command puts in `ctx.obj`; here a fake takes its
place through `obj={EXTENSION_KEY: fake}`, on a bare Typer that holds only the scan commands. The
tests pin: the help rows; that with every option off the extension is never entered and the bytes
are those of the real application; that a request with no extension loaded is exit 2
`extension_unavailable` with nothing written; the two usage refusals, which come before the seam
is looked up; what reaches `prepare` and `finish`; that the prepared tier, baseline and outside
verdict reach the scan and drive the exit code; the order of the notes on standard error; and that
a failing `prepare` or `finish` is exit 2.
"""

import json
import os
import shutil
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest
import typer
from typer.testing import CliRunner, Result

from tests.security.cli_helpers import F01_DIR, F02_DIR, PARTIAL_NOTE, flat, json_lines, run
from tests.support.paths import FIXTURES
from yakiire.cli_common import resolve_format
from yakiire.security.baseline import BASELINE_SCHEMA, TIERS, Baseline, Tier, parse_baseline
from yakiire.security.cli import (
    TierChoice,
    _scan_paths,
    _scan_plugin_path,
    register_scan_commands,
)
from yakiire.security.exit_policy import FailOn
from yakiire.security.extension import (
    EXTENSION_KEY,
    ExtensionUnavailable,
    ExternalVerdict,
    Finished,
    Kind,
    Prepared,
    ScanExtras,
)
from yakiire.security.external import with_external, with_external_plugin
from yakiire.security.models import (
    RULESET_VERSION,
    Finding,
    PluginScanResult,
    Recommendation,
    ScanOptions,
    ScanResult,
)
from yakiire.security.plugin import combine
from yakiire.security.report import plugin_json, report_json
from yakiire.security.scanner import scan_plugin, scan_skill

RUNNER: Final = CliRunner()
SIX: Final = ("--output", "--record", "--home", "--baseline", "--tier", "--skillspector")
FIVE: Final = tuple(each for each in SIX if each != "--home")
PLUGIN: Final = FIXTURES / "plugins" / "minimal"
NAMES: Final = ("output", "record", "baseline", "tier", "skillspector", "home-record")
HOME_NEEDS: Final = "error: --home needs --record, --baseline or --skillspector"
NEEDS_TIER: Final = "error: baseline_needs_tier: --baseline needs --tier"


@dataclass(frozen=True)
class FinishCall:
    extras: ScanExtras
    prepared: Prepared
    results: tuple[ScanResult, ...]
    folders: tuple[Path, ...]
    rendered: str
    exit_code: int
    target_kind: Kind


class FakeExtension:
    """A stand-in for the real extension that records what the command line hands it."""

    def __init__(
        self,
        prepared: Prepared | None = None,
        *,
        finish_notes: tuple[str, ...] = (),
        finish_code: int | None = None,
        prepare_error: Exception | None = None,
        finish_error: Exception | None = None,
    ) -> None:
        self.prepared = prepared if prepared is not None else make_prepared()
        self.finish_notes = finish_notes
        self.finish_code = finish_code
        self.prepare_error = prepare_error
        self.finish_error = finish_error
        self.prepare_calls: list[tuple[ScanExtras, str]] = []
        self.finish_calls: list[FinishCall] = []

    def prepare(self, extras: ScanExtras, *, ruleset_version: str) -> Prepared:
        self.prepare_calls.append((extras, ruleset_version))
        if self.prepare_error is not None:
            raise self.prepare_error
        return self.prepared

    def finish(
        self,
        extras: ScanExtras,
        prepared: Prepared,
        results: Sequence[ScanResult],
        *,
        folders: Sequence[Path],
        rendered: str,
        exit_code: int,
        target_kind: Kind,
    ) -> Finished:
        call = FinishCall(
            extras, prepared, tuple(results), tuple(folders), rendered, exit_code, target_kind
        )
        self.finish_calls.append(call)
        if self.finish_error is not None:
            raise self.finish_error
        code = exit_code if self.finish_code is None else self.finish_code
        return Finished(self.finish_notes, code)


class Outside:
    """A stand-in for the outside scanner: one fixed verdict, and the folders it was asked about."""

    def __init__(self, verdict: ExternalVerdict) -> None:
        self.verdict = verdict
        self.targets: list[Path] = []

    def __call__(self, target: Path) -> ExternalVerdict:
        self.targets.append(target)
        return self.verdict


def make_prepared(
    *,
    tier: Tier | None = None,
    baseline: Baseline | None = None,
    sha: str | None = None,
    external: Callable[[Path], ExternalVerdict] | None = None,
    notes: tuple[str, ...] = (),
) -> Prepared:
    return Prepared(tier, baseline, sha, external, notes, 0)


def verdict(recommendation: str, *, exit_code: int = 1) -> ExternalVerdict:
    return ExternalVerdict(
        name="skillspector",
        status="ok",
        recommendation=recommendation,
        reason=None,
        exit=exit_code,
    )


def bare_app() -> typer.Typer:
    scan_app = typer.Typer()
    register_scan_commands(scan_app)
    root = typer.Typer()
    root.add_typer(scan_app, name="scan")
    return root


def invoke(args: list[str], obj: object = None) -> Result:
    return RUNNER.invoke(bare_app(), ["scan", *args], obj=obj)


def holding(fake: FakeExtension) -> dict[str, object]:
    return {EXTENSION_KEY: fake}


def option_args(name: str, root: Path) -> list[str]:
    table = {
        "output": ["--output", str(root / "report.txt")],
        "record": ["--record"],
        "baseline": ["--baseline", str(root / "b.json"), "--tier", "domain"],
        "tier": ["--tier", "core"],
        "skillspector": ["--skillspector"],
        "home-record": ["--home", str(root / "h"), "--record"],
    }
    return table[name]


def expected_extras(name: str, root: Path) -> ScanExtras:
    table = {
        "output": ScanExtras(output=root / "report.txt"),
        "record": ScanExtras(record=True),
        "baseline": ScanExtras(baseline=root / "b.json", tier="domain"),
        "tier": ScanExtras(tier="core"),
        "skillspector": ScanExtras(skillspector=True),
        "home-record": ScanExtras(record=True, home=root / "h"),
    }
    return table[name]


def partial_skill(root: Path) -> Path:
    folder = root / "partial-skill"
    folder.mkdir()
    (folder / "SKILL.md").write_text("# Demo\n\nA small skill.\n", encoding="utf-8")
    (folder / "blob.bin").write_bytes(b"\x00\xff\xfe\x00\x01")
    return folder


def baseline_of(*held: Finding) -> Baseline:
    entries = [
        {
            "fingerprint": each.fingerprint,
            "rule_id": each.rule_id,
            "file": each.file,
            "reason": "reviewed by a person",
            "approved_by": "alice",
        }
        for each in held
    ]
    text = json.dumps(
        {"schema": BASELINE_SCHEMA, "ruleset_version": RULESET_VERSION, "entries": entries}
    )
    return parse_baseline(text)


def stderr_lines(result: Result) -> list[str]:
    return result.stderr.splitlines()


# --- the help and the choices ---------------------------------------------------------------------


def test_the_help_of_skill_lists_the_six_options_and_the_other_commands_none() -> None:
    shown = flat(run("skill", "--help").output)
    for option in SIX:
        assert option in shown, option
    for command in ("text", "rules", "explain", "hash"):
        other = flat(run(command, "--help").output)
        for option in FIVE:
            assert option not in other, (command, option)


def test_the_tier_choices_are_the_tiers_of_the_baseline_in_the_same_order() -> None:
    assert tuple(each.value for each in TierChoice) == TIERS


def test_an_unknown_tier_is_a_usage_error_and_prints_nothing() -> None:
    fake = FakeExtension()
    result = invoke(["skill", str(F01_DIR), "--tier", "bogus"], holding(fake))
    assert result.exit_code == 2
    assert result.stdout == ""
    assert fake.prepare_calls == []


# --- every option off: nothing changes ------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        [str(F01_DIR)],
        [str(F02_DIR)],
        [str(F01_DIR), str(F02_DIR)],
        [str(F02_DIR), "--json"],
        ["--fail-on", "caution", str(F01_DIR)],
        [str(F01_DIR), "", str(F02_DIR)],
    ],
)
def test_with_every_option_off_the_bytes_are_the_real_ones_and_the_extension_is_not_entered(
    args: list[str],
) -> None:
    real = run("skill", *args)
    fake = FakeExtension()
    for obj in (None, holding(fake)):
        bare = invoke(["skill", *args], obj)
        assert (bare.stdout, bare.stderr, bare.exit_code) == (
            real.stdout,
            real.stderr,
            real.exit_code,
        )
    assert fake.prepare_calls == []
    assert fake.finish_calls == []


# --- no extension loaded --------------------------------------------------------------------------


@pytest.mark.parametrize("name", NAMES)
def test_without_an_extension_each_option_is_exit_2_extension_unavailable(
    name: str, tmp_path: Path
) -> None:
    nothing_loaded: tuple[object, ...] = (None, {})
    for obj in nothing_loaded:
        result = invoke(["skill", str(F01_DIR), *option_args(name, tmp_path)], obj)
        assert result.exit_code == 2
        assert "extension_unavailable" in result.stderr
        assert result.stdout == ""
        assert list(tmp_path.iterdir()) == []


# --- the two refusals that come before the seam ---------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [["--home", "h"], ["--home", "h", "--tier", "core"], ["--home", "h", "--output", "o.txt"]],
)
def test_home_alone_is_exit_2_before_the_extension_is_looked_up(args: list[str]) -> None:
    fake = FakeExtension()
    for obj in (None, holding(fake)):
        result = invoke(["skill", str(F01_DIR), *args], obj)
        assert result.exit_code == 2
        assert result.stdout == ""
        assert HOME_NEEDS in stderr_lines(result)
        assert "extension_unavailable" not in result.stderr
    assert fake.prepare_calls == []


def test_a_baseline_without_a_tier_is_exit_2_baseline_needs_tier_before_the_seam() -> None:
    fake = FakeExtension()
    for obj in (None, holding(fake)):
        result = invoke(["skill", str(F01_DIR), "--baseline", "b.json"], obj)
        assert result.exit_code == 2
        assert result.stdout == ""
        assert NEEDS_TIER in stderr_lines(result)
        assert "extension_unavailable" not in result.stderr
    assert fake.prepare_calls == []


# --- what reaches the extension -------------------------------------------------------------------


@pytest.mark.parametrize("name", NAMES)
def test_each_option_reaches_the_extension_once_with_the_right_extras(
    name: str, tmp_path: Path
) -> None:
    fake = FakeExtension()
    result = invoke(["skill", str(F01_DIR), *option_args(name, tmp_path)], holding(fake))
    plain = run("skill", str(F01_DIR))
    assert result.exit_code == 0, result.stderr
    assert fake.prepare_calls == [(expected_extras(name, tmp_path), RULESET_VERSION)]
    (call,) = fake.finish_calls
    assert call.extras == expected_extras(name, tmp_path)
    assert call.prepared is fake.prepared
    assert call.target_kind == "skill"
    assert call.folders == (Path(os.path.realpath(F01_DIR)),)
    assert len(call.results) == 1
    assert call.exit_code == 0
    assert result.stdout == ("" if name == "output" else plain.stdout)
    assert call.rendered == (plain.stdout if name == "output" else "")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("extra", [[], ["--json"]], ids=["text", "json"])
def test_with_output_the_extension_gets_exactly_what_standard_output_would_hold(
    extra: list[str], tmp_path: Path
) -> None:
    paths = [str(F01_DIR), str(F02_DIR)]
    fake = FakeExtension()
    result = invoke(["skill", *paths, *extra, "--output", str(tmp_path / "r.txt")], holding(fake))
    plain = run("skill", *paths, *extra)
    assert result.stdout == ""
    assert fake.finish_calls[0].rendered == plain.stdout
    assert result.exit_code == plain.exit_code == 1
    if not extra:
        assert "\n\n" in plain.stdout


# --- the prepared values reach the scan -----------------------------------------------------------


def test_the_prepared_tier_and_baseline_reach_the_scan() -> None:
    held = next(each for each in scan_skill(F02_DIR).findings if each.rule_id == "SCAN-DOC-001")
    baseline = baseline_of(held)
    fake = FakeExtension(make_prepared(tier="domain", baseline=baseline, sha="a" * 64))
    result = invoke(["skill", str(F02_DIR), "--json", "--tier", "domain"], holding(fake))
    options = ScanOptions(tier="domain", baseline=baseline)
    assert result.stdout == f"{report_json(scan_skill(F02_DIR, options))}\n"
    assert result.stdout != run("skill", str(F02_DIR), "--json").stdout


def test_the_outside_verdict_is_added_once_for_each_folder_and_shown_in_the_report() -> None:
    outside = Outside(verdict("DO_NOT_INSTALL"))
    fake = FakeExtension(make_prepared(external=outside))
    paths = [str(F01_DIR), str(F02_DIR)]
    result = invoke(["skill", *paths, "--json", "--skillspector"], holding(fake))
    expected = [report_json(with_external(scan_skill(each), outside.verdict)) for each in paths]
    assert outside.targets == [Path(each) for each in paths]
    assert result.stdout == "".join(f"{each}\n" for each in expected)
    for document in json_lines(result):
        external = document["external"]
        assert isinstance(external, dict)
        assert external["skillspector"]["recommendation"] == "DO_NOT_INSTALL"
    assert result.exit_code == 1


def test_the_merged_recommendation_is_what_fail_on_looks_at() -> None:
    args = ["skill", str(F01_DIR), "--fail-on", "caution", "--skillspector"]
    clean = invoke(args, holding(FakeExtension()))
    cautious = Outside(verdict("CAUTION", exit_code=0))
    merged = invoke(args, holding(FakeExtension(make_prepared(external=cautious))))
    assert (clean.exit_code, merged.exit_code) == (0, 1)
    assert cautious.targets == [Path(F01_DIR)]


def test_a_plugin_gets_the_outside_verdict_once_on_its_root_and_its_skills_none() -> None:
    plugin_app = typer.Typer()

    @plugin_app.command("plugin-ext")
    def plugin_ext(ctx: typer.Context, path: str) -> None:
        _scan_paths(
            [path],
            resolve_format(None, False),
            FailOn.DO_NOT_INSTALL,
            _scan_plugin_path,
            kind="plugin",
            extras=ScanExtras(skillspector=True),
            obj=ctx.obj,
        )

    @plugin_app.command("other")
    def other() -> None:
        raise typer.Exit(0)

    outside = Outside(verdict("DO_NOT_INSTALL"))
    fake = FakeExtension(make_prepared(external=outside))
    result = RUNNER.invoke(plugin_app, ["plugin-ext", str(PLUGIN)], obj=holding(fake))
    (call,) = fake.finish_calls
    assert outside.targets == [Path(PLUGIN)]
    assert result.exit_code == 1
    assert call.target_kind == "plugin"
    assert call.results[0].external is not None
    assert all(each.external is None for each in call.results[1:])


# --- the exit code, the notes and the failures ----------------------------------------------------


def test_the_exit_code_is_the_one_the_extension_finished_with() -> None:
    lifted = invoke(
        ["skill", str(F01_DIR), "--tier", "core"], holding(FakeExtension(finish_code=3))
    )
    failed = invoke(
        ["skill", str(F01_DIR), "--tier", "core"], holding(FakeExtension(finish_code=1))
    )
    assert (lifted.exit_code, failed.exit_code) == (3, 1)
    assert PARTIAL_NOTE not in lifted.stderr


def test_the_partial_reason_is_printed_for_a_partly_read_path_and_comes_last(
    tmp_path: Path,
) -> None:
    folder = partial_skill(tmp_path)
    assert run("skill", str(folder)).exit_code == 3
    fake = FakeExtension(
        make_prepared(notes=("reason: baseline_stale",)), finish_notes=("note: recorded run r1",)
    )
    result = invoke(["skill", str(folder), "--tier", "core"], holding(fake))
    assert result.exit_code == 3
    assert stderr_lines(result) == ["reason: baseline_stale", "note: recorded run r1", PARTIAL_NOTE]


def test_the_notes_come_before_the_path_errors_and_after_them_in_the_pinned_order(
    tmp_path: Path,
) -> None:
    fake = FakeExtension(
        make_prepared(notes=("reason: baseline_stale",)), finish_notes=("note: recorded run r1",)
    )
    missing = str(tmp_path / "missing")
    result = invoke(["skill", str(F01_DIR), missing, "--tier", "core"], holding(fake))
    lines = stderr_lines(result)
    assert result.exit_code == 2
    assert lines[0] == "reason: baseline_stale"
    assert lines[1].startswith("error: ")
    assert lines[-1] == "note: recorded run r1"
    assert len(lines) == 3


@pytest.mark.parametrize(
    ("error", "line"),
    [
        (RuntimeError("boom"), "error: internal error (RuntimeError)"),
        (ExtensionUnavailable(), "extension_unavailable"),
    ],
)
def test_a_failing_prepare_is_exit_2_before_any_scan(error: Exception, line: str) -> None:
    fake = FakeExtension(prepare_error=error)
    result = invoke(["skill", str(F01_DIR), "--tier", "core"], holding(fake))
    assert result.exit_code == 2
    assert result.stdout == ""
    assert line in result.stderr
    assert fake.finish_calls == []


def test_a_failing_finish_is_exit_2_with_an_error_line() -> None:
    fake = FakeExtension(finish_error=RuntimeError("boom"))
    result = invoke(["skill", str(F01_DIR), "--tier", "core"], holding(fake))
    assert result.exit_code == 2
    assert "error: internal error (RuntimeError)" in stderr_lines(result)
    assert "boom" not in result.stderr


# --- scan plugin: the same six options (unit G3b) -------------------------------------------------

SKILL_NAMES: Final = ("alpha", "beta", "gamma")


def three_skill_plugin(root: Path, *, bad_skill: bool = False) -> Path:
    """A plugin with three skills; with `bad_skill` the last one is the curl-and-bash fixture."""
    plugin = root / "three-skills"
    (plugin / ".claude-plugin").mkdir(parents=True)
    manifest = '{"name": "three", "version": "0.1.0"}\n'
    (plugin / ".claude-plugin" / "plugin.json").write_text(manifest, encoding="utf-8")
    for name in SKILL_NAMES:
        folder = plugin / "skills" / name
        if bad_skill and name == SKILL_NAMES[-1]:
            shutil.copytree(F02_DIR, folder)
            continue
        folder.mkdir(parents=True)
        text = f"---\nname: {name}\ndescription: Use when asked for {name}.\n---\n\n# {name}\n"
        (folder / "SKILL.md").write_text(text, encoding="utf-8")
    return plugin


def asserted_dict(value: object) -> dict[str, object]:
    assert isinstance(value, dict)
    return value


def test_the_help_of_plugin_lists_the_six_options() -> None:
    shown = flat(run("plugin", "--help").output)
    for option in SIX:
        assert option in shown, option


@pytest.mark.parametrize(
    "args",
    [
        [str(PLUGIN)],
        [str(PLUGIN), "--json"],
        ["--fail-on", "caution", str(PLUGIN)],
        [str(PLUGIN), "", str(PLUGIN)],
    ],
)
def test_plugin_with_every_option_off_has_the_real_bytes_and_never_enters_the_extension(
    args: list[str],
) -> None:
    real = run("plugin", *args)
    fake = FakeExtension()
    for obj in (None, holding(fake)):
        bare = invoke(["plugin", *args], obj)
        assert (bare.stdout, bare.stderr, bare.exit_code) == (
            real.stdout,
            real.stderr,
            real.exit_code,
        )
    assert fake.prepare_calls == []
    assert fake.finish_calls == []


@pytest.mark.parametrize("name", NAMES)
def test_plugin_without_an_extension_each_option_is_exit_2_extension_unavailable(
    name: str, tmp_path: Path
) -> None:
    nothing_loaded: tuple[object, ...] = (None, {})
    for obj in nothing_loaded:
        result = invoke(["plugin", str(PLUGIN), *option_args(name, tmp_path)], obj)
        assert result.exit_code == 2
        assert "extension_unavailable" in result.stderr
        assert result.stdout == ""
        assert list(tmp_path.iterdir()) == []


def test_plugin_home_alone_and_baseline_without_tier_are_exit_2_before_the_seam() -> None:
    fake = FakeExtension()
    for args, line in ((["--home", "h"], HOME_NEEDS), (["--baseline", "b.json"], NEEDS_TIER)):
        for obj in (None, holding(fake)):
            result = invoke(["plugin", str(PLUGIN), *args], obj)
            assert result.exit_code == 2
            assert result.stdout == ""
            assert line in stderr_lines(result)
            assert "extension_unavailable" not in result.stderr
    assert fake.prepare_calls == []


@pytest.mark.parametrize("name", NAMES)
def test_plugin_each_option_reaches_the_extension_once_with_the_right_extras(
    name: str, tmp_path: Path
) -> None:
    fake = FakeExtension()
    result = invoke(["plugin", str(PLUGIN), *option_args(name, tmp_path)], holding(fake))
    plain = run("plugin", str(PLUGIN))
    assert result.exit_code == 0, result.stderr
    assert fake.prepare_calls == [(expected_extras(name, tmp_path), RULESET_VERSION)]
    (call,) = fake.finish_calls
    assert call.extras == expected_extras(name, tmp_path)
    assert call.prepared is fake.prepared
    assert call.target_kind == "plugin"
    assert call.folders == (Path(os.path.realpath(PLUGIN)),)
    assert len(call.results) == 2
    assert call.exit_code == 0
    assert result.stdout == ("" if name == "output" else plain.stdout)
    assert call.rendered == (plain.stdout if name == "output" else "")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("extra", [[], ["--json"]], ids=["text", "json"])
def test_plugin_with_output_the_extension_gets_what_standard_output_would_hold(
    extra: list[str], tmp_path: Path
) -> None:
    paths = [str(PLUGIN), str(three_skill_plugin(tmp_path, bad_skill=True))]
    fake = FakeExtension()
    result = invoke(["plugin", *paths, *extra, "--output", str(tmp_path / "r.txt")], holding(fake))
    plain = run("plugin", *paths, *extra)
    assert result.stdout == ""
    assert fake.finish_calls[0].rendered == plain.stdout
    assert result.exit_code == plain.exit_code == 1
    assert fake.finish_calls[0].folders == tuple(Path(os.path.realpath(each)) for each in paths)


def test_plugin_the_prepared_tier_and_baseline_reach_the_scan(tmp_path: Path) -> None:
    folder = three_skill_plugin(tmp_path, bad_skill=True)
    held = [each for each in scan_plugin(folder).plugin.findings if each.rule_id == "SCAN-DOC-001"]
    baseline = baseline_of(*held)
    fake = FakeExtension(make_prepared(tier="domain", baseline=baseline, sha="a" * 64))
    result = invoke(["plugin", str(folder), "--json", "--tier", "domain"], holding(fake))
    expected = plugin_json(scan_plugin(folder, ScanOptions(tier="domain", baseline=baseline)))
    assert held
    assert result.stdout == f"{expected}\n"
    assert result.stdout != run("plugin", str(folder), "--json").stdout


def test_plugin_the_outside_verdict_is_asked_once_and_only_the_tree_result_carries_it(
    tmp_path: Path,
) -> None:
    folder = three_skill_plugin(tmp_path)
    outside = Outside(verdict("DO_NOT_INSTALL"))
    fake = FakeExtension(make_prepared(external=outside))
    result = invoke(["plugin", str(folder), "--json", "--skillspector"], holding(fake))
    expected = with_external_plugin(scan_plugin(folder), outside.verdict)
    (call,) = fake.finish_calls
    assert outside.targets == [Path(folder)]
    assert result.stdout == f"{plugin_json(expected)}\n"
    assert result.exit_code == 1
    assert len(call.results) == 1 + len(SKILL_NAMES)
    assert [each.to_dict() for each in call.results] == [
        each.to_dict() for each in (expected.plugin, *expected.skills)
    ]
    assert call.results[0].external is not None
    assert all(each.external is None for each in call.results[1:])
    (document,) = json_lines(result)
    tree = asserted_dict(asserted_dict(document["plugin"])["external"])
    assert asserted_dict(tree["skillspector"])["recommendation"] == "DO_NOT_INSTALL"
    skills = document["skills"]
    assert isinstance(skills, list)
    assert [asserted_dict(each)["external"] for each in skills] == [{"skillspector": None}] * 3


def test_plugin_the_outside_verdict_is_asked_once_for_each_distinct_plugin(
    tmp_path: Path,
) -> None:
    folder = three_skill_plugin(tmp_path)
    outside = Outside(verdict("CAUTION", exit_code=0))
    fake = FakeExtension(make_prepared(external=outside))
    args = ["plugin", str(PLUGIN), str(folder), str(PLUGIN), "--skillspector"]
    invoke(args, holding(fake))
    (call,) = fake.finish_calls
    assert outside.targets == [Path(PLUGIN), Path(folder)]
    assert len(call.results) == 2 + 1 + len(SKILL_NAMES)
    assert call.folders == (Path(os.path.realpath(PLUGIN)), Path(os.path.realpath(folder)))


@pytest.mark.parametrize(
    ("outside_says", "bad_skill", "fail_on", "merged"),
    [
        ("CAUTION", False, "caution", "CAUTION"),
        ("SAFE", True, "do-not-install", "DO_NOT_INSTALL"),
        ("CAUTION", True, "do-not-install", "DO_NOT_INSTALL"),
        ("DO_NOT_INSTALL", False, "do-not-install", "DO_NOT_INSTALL"),
    ],
)
def test_plugin_the_merged_recommendation_is_the_worst_of_all_and_decides_the_exit(
    outside_says: str, bad_skill: bool, fail_on: str, merged: str, tmp_path: Path
) -> None:
    folder = three_skill_plugin(tmp_path, bad_skill=bad_skill)
    outside = Outside(verdict(outside_says, exit_code=0))
    fake = FakeExtension(make_prepared(external=outside))
    args = ["plugin", str(folder), "--json", "--fail-on", fail_on, "--skillspector"]
    result = invoke(args, holding(fake))
    (document,) = json_lines(result)
    assert document["recommendation"] == merged
    assert result.exit_code == 1
    assert run("plugin", str(folder), "--fail-on", fail_on).exit_code == (1 if bad_skill else 0)


def test_plugin_the_recommendation_of_the_whole_plugin_counts_not_that_of_its_tree(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mixed = combine(scan_plugin(PLUGIN).plugin, [scan_skill(F02_DIR)])
    assert mixed.plugin.risk.recommendation is Recommendation.SAFE
    assert mixed.recommendation is Recommendation.DO_NOT_INSTALL
    seen: list[ScanOptions] = []

    def stand_in(root: str | Path, opts: ScanOptions) -> PluginScanResult:
        seen.append(opts)
        return mixed

    monkeypatch.setattr("yakiire.security.scanner.scan_plugin", stand_in)
    fake = FakeExtension(make_prepared(tier="core", external=Outside(verdict("SAFE", exit_code=0))))
    result = invoke(["plugin", str(PLUGIN), "--tier", "core", "--skillspector"], holding(fake))
    assert result.exit_code == 1
    assert [(each.tier, each.baseline) for each in seen] == [("core", None)]


def test_plugin_the_exit_code_and_the_notes_are_those_of_the_extension(tmp_path: Path) -> None:
    folder = partial_skill(tmp_path)
    assert run("plugin", str(folder)).exit_code == 3
    fake = FakeExtension(
        make_prepared(notes=("reason: baseline_stale",)), finish_notes=("note: recorded run r1",)
    )
    result = invoke(["plugin", str(folder), "--tier", "core"], holding(fake))
    assert result.exit_code == 3
    assert stderr_lines(result) == ["reason: baseline_stale", "note: recorded run r1", PARTIAL_NOTE]
    lifted = invoke(
        ["plugin", str(PLUGIN), "--tier", "core"], holding(FakeExtension(finish_code=3))
    )
    failed = invoke(
        ["plugin", str(PLUGIN), "--tier", "core"], holding(FakeExtension(finish_code=1))
    )
    assert (lifted.exit_code, failed.exit_code) == (3, 1)
    assert PARTIAL_NOTE not in lifted.stderr


@pytest.mark.parametrize(
    ("error", "line"),
    [
        (RuntimeError("boom"), "error: internal error (RuntimeError)"),
        (ExtensionUnavailable(), "extension_unavailable"),
    ],
)
def test_plugin_a_failing_prepare_is_exit_2_before_any_scan(error: Exception, line: str) -> None:
    fake = FakeExtension(prepare_error=error)
    result = invoke(["plugin", str(PLUGIN), "--tier", "core"], holding(fake))
    assert result.exit_code == 2
    assert result.stdout == ""
    assert line in result.stderr
    assert fake.finish_calls == []


def test_plugin_a_failing_finish_is_exit_2_with_an_error_line() -> None:
    fake = FakeExtension(finish_error=RuntimeError("boom"))
    result = invoke(["plugin", str(PLUGIN), "--tier", "core"], holding(fake))
    assert result.exit_code == 2
    assert "error: internal error (RuntimeError)" in stderr_lines(result)
    assert "boom" not in result.stderr
