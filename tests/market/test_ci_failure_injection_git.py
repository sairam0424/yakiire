"""Failure injection through the whole engine, rows that need a real git repository or GitHub.

Each row is a pull-request world (a bare repository with a base commit and a head commit, both
trees on disk, from `injections.clean_world` or `injections.inject`) run with the full registry,
the real adapters and the real `SubprocessGit`; the GitHub side is the scripted `FakeGitHub`:

- MK-016: an `AREA.yaml` reviewer edited with no regenerated CODEOWNERS is an error; the
  regenerated file passes (and MK-024 says that CODEOWNERS changed, as info);
- MK-019 through the engine: a pure move with fresh evidence is silent; an extra edit (V3), no
  evidence (V1), a lowered echoed threshold (V5), evidence older than seven days (V7) and evidence
  of another version (V3) are errors; a config weakened in the same pull request is judged with
  the BASE config (V5) and MK-024 says so as info;
- MK-018: area `data` (a team and a user) with 0 approvals is `team-not-resolvable`, never an
  error, and passes after `alice` approves on the head commit (not after a stale approval); area
  `infra` (users only) is `found 0`, passes after `bob` approves, and is `found 0` again after a
  later changes-requested review; a team-only platform list needing 2 is `team-not-resolvable`;
  `push`, `merge_group` and `local` are not applicable;
- MK-017: an empty answer passes, an error list fails, no port and `--offline` are skips and the
  offline skip is the one entry `--strict-skips` turns into an error;
- a GitHub 429 with `retry-after: 120` is `GitHubRateLimited`, exit 2, and no report.

Mutants this module is written to catch: MK-017 dropped from the offline path, MK-018 that errors on
a mixed list, a stale approval that counts, the head AREA.yaml read for the reviewers, the head
config used to judge the evidence, `not-applicable` counted under strict skips, and a rate limit
that is swallowed into a report.
"""

import copy
import dataclasses
import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures, injections, prworld
from tests.market.support.fakegh import FakeGitHub
from yakiire.market import ci
from yakiire.market.area import AreaSpec
from yakiire.market.ci_model import CiEvent, CiOptions
from yakiire.market.codeowners import CODEOWNERS_PATH, render_codeowners
from yakiire.market.config import parse_config
from yakiire.market.config_hash import config_sha256
from yakiire.market.config_model import MarketConfig
from yakiire.market.errors import GitHubRateLimited, exit_code_of
from yakiire.market.gate_evidence import build_graduation_payload, evidence_sha256_of
from yakiire.market.gate_models import GateEvidence
from yakiire.market.gates import evaluate_gates
from yakiire.market.gh_port import Review, ReviewState
from yakiire.market.models import Tier
from yakiire.market.report import CheckFinding, CiReport, Severity, SkipKind
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
ONE_DAY: Final = timedelta(days=1)
STAMP: Final = "%Y-%m-%dT%H:%M:%SZ"
PREFIX: Final = "sha256:"
REPO: Final = "acme/skills"
CONFIG_FILE: Final = "yakiire.market.yaml"
MANIFEST: Final = ".claude-plugin/plugin.json"
DATA: Final = "plugins/domain/data/data-analyst"
CORE: Final = "plugins/core/data-analyst"
PR_TOOLS: Final = "plugins/always-on/pr-tools"
INFRA_AREA: Final = "plugins/domain/infra"
INFRA_PLUGIN: Final = f"{INFRA_AREA}/ops"
AREA_FILE: Final = "plugins/domain/data/AREA.yaml"
EVIDENCE: Final = "graduations/data-analyst/2026-12-20.json"
DATA_READERS: Final = ("@acme/data-team", "@alice")
INFRA_READERS: Final = ("@bob", "@carol")


def _swap(text: str, old: str, new: str) -> str:
    """`text` with the first `old` replaced; an `old` that is not there is a mistake in the test."""
    assert old in text
    return text.replace(old, new, 1)


MIN_CONFIG: Final = (oracles.FIXTURE_ROOT / CONFIG_FILE).read_text(encoding="utf-8")
CONFIG_TEXT: Final = _swap(MIN_CONFIG, "graduation_authors: []", 'graduation_authors: ["@alice"]')
WEAKENED_TEXT: Final = _swap(CONFIG_TEXT, "min_wilson_lb95: 0.80", "min_wilson_lb95: 0.50")
CFG: Final = parse_config(CONFIG_TEXT)
CLEAN_CFG: Final = parse_config((injections.CLEAN_ROOT / CONFIG_FILE).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


# --- helpers ------------------------------------------------------------------------------------


def _pinned(relative: str) -> bytes:
    return (injections.CLEAN_ROOT / relative).read_bytes()


def _manifest(plugin: str, version: str) -> prworld.Write:
    body = json.loads(_pinned(f"{plugin}/{MANIFEST}"))
    body["version"] = version
    return prworld.Write(f"{plugin}/{MANIFEST}", json.dumps(body).encode("utf-8"))


def _area_file(name: str, readers: Sequence[str]) -> bytes:
    lines = ["schema: yakiire.market.area/1", f"name: {name}", f"title: {name.title()}"]
    lines.append("reviewers: [" + ", ".join(f'"{token}"' for token in readers) + "]")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _codeowners(*areas: tuple[str, Sequence[str]]) -> prworld.Write:
    specs = [AreaSpec(name, name.title(), tuple(readers), None) for name, readers in areas]
    return prworld.Write(CODEOWNERS_PATH, render_codeowners(specs, CLEAN_CFG).encode("utf-8"))


def _of(report: CiReport, check_id: str) -> list[CheckFinding]:
    return injections.of_check(report, check_id)


def _errors(report: CiReport, check_id: str) -> list[CheckFinding]:
    return [item for item in _of(report, check_id) if item.severity is Severity.ERROR]


def _touch_data() -> list[prworld.Op]:
    """An edit of the data-analyst README with its version bumped: a clean change in area data."""
    readme = f"{DATA}/README.md"
    return [prworld.Write(readme, _pinned(readme) + b"\nMore.\n"), _manifest(DATA, "0.3.1")]


def _review(login: str, state: ReviewState, commit: str, minute: int = 0) -> Review:
    return Review(login, state, commit, datetime(2026, 1, 2, 3, minute, tzinfo=UTC))


def _pr_run(
    world: prworld.PrWorld,
    github: FakeGitHub | None,
    *,
    author: str = injections.DEFAULT_AUTHOR,
    event: CiEvent = CiEvent.PULL_REQUEST,
    options: CiOptions | None = None,
) -> CiReport:
    return injections.run_world(
        world,
        pr=injections.pull_of(world, author=author),
        event=event,
        github=github,
        options=options,
    )


# --- MK-016 and MK-024 --------------------------------------------------------------------------


def test_the_rendered_codeowners_of_the_pinned_areas_is_the_pinned_file() -> None:
    rendered = _codeowners(("data", DATA_READERS))

    assert rendered.data == (injections.MIN_ROOT / CODEOWNERS_PATH).read_bytes()


def test_an_area_reviewer_edited_without_regenerating_codeowners_is_an_mk_016_error(
    tmp_path: Path,
) -> None:
    edited = _swap(_pinned(AREA_FILE).decode("utf-8"), '"@alice"]', '"@alice", "@bob"]').encode(
        "utf-8"
    )
    world = injections.clean_world(tmp_path, {AREA_FILE: edited})

    report = _pr_run(world, FakeGitHub())

    (error,) = _errors(report, "MK-016")
    assert (error.skipped, error.path) == (False, CODEOWNERS_PATH)
    assert ci.ci_exit_code(report) == 1


def test_the_regenerated_codeowners_passes_and_mk_024_says_it_changed(tmp_path: Path) -> None:
    readers = (*DATA_READERS, "@bob")
    edited = _swap(_pinned(AREA_FILE).decode("utf-8"), '"@alice"]', '"@alice", "@bob"]').encode(
        "utf-8"
    )
    ops = [prworld.Write(AREA_FILE, edited), _codeowners(("data", readers))]
    world = injections.clean_world(tmp_path, ops)

    report = _pr_run(world, FakeGitHub())

    assert _of(report, "MK-016") == []
    (note,) = _of(report, "MK-024")
    assert (note.severity, note.skipped) == (Severity.INFO, False)
    assert ci.ci_exit_code(report) == 0


def test_a_config_edit_alone_is_an_mk_024_info_and_exit_0(tmp_path: Path) -> None:
    text = (injections.CLEAN_ROOT / CONFIG_FILE).read_text(encoding="utf-8")
    edited = _swap(text, "Acme agent skills", "Acme agent skills, edited")
    world = injections.clean_world(tmp_path, {CONFIG_FILE: edited.encode("utf-8")})

    report = _pr_run(world, FakeGitHub())

    (note,) = _of(report, "MK-024")
    assert (note.severity, note.skipped) == (Severity.INFO, False)
    assert ci.ci_exit_code(report) == 0


# --- MK-019 through the engine ------------------------------------------------------------------


def _signals() -> GateEvidence:
    return parse_gate_evidence(
        (oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json").read_bytes()
    )


def _sealed(payload: Mapping[str, Any]) -> dict[str, Any]:
    body = {key: value for key, value in payload.items() if key != "evidence_sha256"}
    return {**body, "evidence_sha256": PREFIX + evidence_sha256_of(body)}


def _graduation(
    ev: GateEvidence, cfg: MarketConfig = CFG, *, when: datetime = NOW
) -> dict[str, Any]:
    result = evaluate_gates(Tier.CORE, ev, cfg, now=when)
    payload = build_graduation_payload(
        result, ev, config_sha256=PREFIX + config_sha256(cfg), evaluated_at=when.strftime(STAMP)
    )
    return _sealed(payload)


def _move_ops(payload: Mapping[str, Any] | None = None) -> list[prworld.Op]:
    body = _graduation(_signals()) if payload is None else payload
    return [prworld.Move(DATA, CORE), prworld.Write(EVIDENCE, json.dumps(body).encode("utf-8"))]


def _graduate(tmp_path: Path, ops: Sequence[prworld.Op]) -> CiReport:
    """A pull request by `alice` (a listed graduation author) on market-min with the base config."""
    config = prworld.Write(CONFIG_FILE, CONFIG_TEXT.encode("utf-8"))
    world = injections.inject(tmp_path, ops, base_ops=[config])
    return _pr_run(world, FakeGitHub(), author="alice")


def _tags(items: Sequence[CheckFinding]) -> list[str]:
    tags: list[str] = []
    for item in items:
        match = re.search(r"\((V[0-9])\)$", item.message)
        assert match is not None, item.message
        tags.append(match.group(1))
    return tags


def test_a_pure_move_with_fresh_evidence_has_no_mk_019_finding(tmp_path: Path) -> None:
    report = _graduate(tmp_path, _move_ops())

    assert [(item.name, item.change) for item in report.changed_plugins] == [
        ("data-analyst", "moved")
    ]
    assert _of(report, "MK-019") == []


def test_a_move_with_an_extra_edit_is_not_a_pure_move(tmp_path: Path) -> None:
    ops = [*_move_ops(), prworld.Write(f"{CORE}/NOTES.md", b"one more file\n")]

    (error,) = _of(_graduate(tmp_path, ops), "MK-019")

    assert error.severity is Severity.ERROR
    assert _tags([error]) == ["V3"]
    assert "at head" in error.message


def test_a_move_with_no_evidence_is_an_mk_019_error_and_exit_1(tmp_path: Path) -> None:
    report = _graduate(tmp_path, [prworld.Move(DATA, CORE)])

    (error,) = _of(report, "MK-019")
    assert (error.severity, error.plugin) == (Severity.ERROR, "data-analyst")
    assert "exactly one new evidence file" in error.message
    assert _tags([error]) == ["V1"]
    assert ci.ci_exit_code(report) == 1


def test_a_lowered_echoed_threshold_fails_v5(tmp_path: Path) -> None:
    payload = copy.deepcopy(_graduation(_signals()))
    (row,) = [item for item in payload["gates"] if item["id"] == "C3"]
    assert row["threshold"]["min_lb95"] == 0.8
    row["threshold"]["min_lb95"] = 0.5

    found = _of(_graduate(tmp_path, _move_ops(_sealed(payload))), "MK-019")

    assert _tags(found) == ["V5"]
    assert "differs from the base config" in found[0].message


def test_evidence_older_than_seven_days_fails_v7(tmp_path: Path) -> None:
    old = _graduation(_signals(), when=NOW - 8 * ONE_DAY)

    found = _of(_graduate(tmp_path, _move_ops(old)), "MK-019")

    assert "V7" in _tags(found)
    assert any("older than gates.evidence_max_age_days" in item.message for item in found)


def test_evidence_of_another_version_fails_v3_on_both_hashes(tmp_path: Path) -> None:
    other = dataclasses.replace(_signals(), content_hash=PREFIX + "ab" * 32)

    found = _of(_graduate(tmp_path, _move_ops(_graduation(other))), "MK-019")

    assert sorted(_tags(found)).count("V3") == 2
    assert {item.severity for item in found} == {Severity.ERROR}


def test_a_config_weakened_in_the_same_pull_request_is_judged_with_the_base(
    tmp_path: Path,
) -> None:
    weakened = parse_config(WEAKENED_TEXT)
    assert config_sha256(weakened) != config_sha256(CFG)
    ops = [
        *_move_ops(_graduation(_signals(), weakened)),
        prworld.Write(CONFIG_FILE, WEAKENED_TEXT.encode("utf-8")),
    ]

    report = _graduate(tmp_path, ops)

    found = _of(report, "MK-019")
    assert "V5" in _tags(found)
    assert any("config_sha256 differs from the base config" in item.message for item in found)
    (note,) = _of(report, "MK-024")
    assert (note.severity, note.skipped) == (Severity.INFO, False)
    assert ci.ci_exit_code(report) == 1


# --- MK-018 and MK-017 --------------------------------------------------------------------------


def _sha7(world: prworld.PrWorld) -> str:
    return world.head[:7]


def _data_skip(world: prworld.PrWorld) -> str:
    return (
        "team-not-resolvable; area data lists @acme/data-team, "
        f"0 of 1 approvals counted from its user reviewers on head {_sha7(world)}"
    )


def _only_mk_018(report: CiReport) -> CheckFinding:
    (item,) = _of(report, "MK-018")
    return item


def test_area_data_with_no_approval_is_team_not_resolvable_and_never_an_error(
    tmp_path: Path,
) -> None:
    world = injections.clean_world(tmp_path, _touch_data())

    report = _pr_run(world, FakeGitHub())

    item = _only_mk_018(report)
    assert (item.severity, item.skipped, item.skip_kind) == (
        Severity.INFO,
        True,
        SkipKind.MISSING_CAPABILITY,
    )
    assert item.message == _data_skip(world)
    assert ci.ci_exit_code(report) == 0


def test_area_data_passes_after_alice_approves_on_the_head_commit(tmp_path: Path) -> None:
    world = injections.clean_world(tmp_path, _touch_data())
    github = FakeGitHub(reviews=[_review("alice", "approved", world.head)])

    report = _pr_run(world, github)

    assert _of(report, "MK-018") == []
    assert github.review_calls == [(REPO, 7)]
    assert ci.ci_exit_code(report) == 0


def test_area_data_with_a_stale_approval_is_still_team_not_resolvable(tmp_path: Path) -> None:
    world = injections.clean_world(tmp_path, _touch_data())
    github = FakeGitHub(reviews=[_review("alice", "approved", "1" * 40)])

    report = _pr_run(world, github)

    assert _only_mk_018(report).message == _data_skip(world)
    assert ci.ci_exit_code(report) == 0


def _infra_world(tmp_path: Path) -> prworld.PrWorld:
    """Area `infra` (users only) exists at the base with one plugin, and the head edits it."""
    base = [
        prworld.Write(f"{INFRA_AREA}/AREA.yaml", _area_file("infra", INFRA_READERS)),
        *injections.plugin_files(INFRA_PLUGIN, "ops"),
        _codeowners(("data", DATA_READERS), ("infra", INFRA_READERS)),
    ]
    head = [
        prworld.Write(f"{INFRA_PLUGIN}/README.md", b"# ops\n\nMore.\n"),
        injections.plugin_files(INFRA_PLUGIN, "ops", version="0.1.1")[0],
    ]
    return injections.clean_world(tmp_path, head, base_ops=base)


def _infra_error(world: prworld.PrWorld) -> str:
    return f"tier domain needs 1 approval from area infra reviewers on head {_sha7(world)}; found 0"


def test_area_infra_users_only_is_found_0_then_passes_then_is_found_0_again(
    tmp_path: Path,
) -> None:
    world = _infra_world(tmp_path)
    approved = _review("bob", "approved", world.head, 0)
    withdrawn = _review("bob", "changes_requested", world.head, 1)

    none = _pr_run(world, FakeGitHub())
    passed = _pr_run(world, FakeGitHub(reviews=[approved]))
    again = _pr_run(world, FakeGitHub(reviews=[approved, withdrawn]))

    error = _only_mk_018(none)
    assert (error.severity, error.skipped, error.message) == (
        Severity.ERROR,
        False,
        _infra_error(world),
    )
    assert ci.ci_exit_code(none) == 1
    assert _of(passed, "MK-018") == []
    assert ci.ci_exit_code(passed) == 0
    assert _only_mk_018(again).message == _infra_error(world)
    assert ci.ci_exit_code(again) == 1


def test_a_team_only_platform_list_needing_two_is_team_not_resolvable(tmp_path: Path) -> None:
    readme = f"{PR_TOOLS}/README.md"
    ops = [prworld.Write(readme, _pinned(readme) + b"\nMore.\n"), _manifest(PR_TOOLS, "1.0.1")]
    world = injections.clean_world(tmp_path, ops)
    github = FakeGitHub(reviews=[_review("dave", "approved", world.head)])

    report = _pr_run(world, github)

    item = _only_mk_018(report)
    assert (item.severity, item.skipped, item.skip_kind) == (
        Severity.INFO,
        True,
        SkipKind.MISSING_CAPABILITY,
    )
    assert item.message == (
        "team-not-resolvable; platform owners list @acme/platform, "
        f"0 of 2 approvals counted from its user reviewers on head {_sha7(world)}"
    )
    assert ci.ci_exit_code(report) == 0


@pytest.mark.parametrize("event", [CiEvent.PUSH, CiEvent.MERGE_GROUP, CiEvent.LOCAL])
def test_with_no_pull_request_to_count_mk_018_is_not_applicable(
    tmp_path: Path, event: CiEvent
) -> None:
    world = injections.clean_world(tmp_path, _touch_data())
    github = FakeGitHub()

    report = _pr_run(world, github, event=event)

    item = _only_mk_018(report)
    assert (item.severity, item.skipped, item.skip_kind) == (
        Severity.INFO,
        True,
        SkipKind.NOT_APPLICABLE,
    )
    assert github.review_calls == []


def test_push_with_a_clean_codeowners_api_and_strict_skips_exits_0(tmp_path: Path) -> None:
    github = FakeGitHub()
    strict = CiOptions(all_plugins=True, strict_skips=True)

    report = injections.run_full(
        injections.clean_tree(tmp_path / "tree"),
        event=CiEvent.PUSH,
        pr=injections.PULL,
        github=github,
        options=strict,
    )

    assert ci.ci_exit_code(report) == 0
    assert github.codeowners_calls == [REPO]
    assert injections.skipped_pairs(report) == [
        ("MK-018", SkipKind.NOT_APPLICABLE.value),
        ("MK-021", SkipKind.NOT_APPLICABLE.value),
    ]


def test_the_same_push_offline_has_exactly_one_error_mk_017(tmp_path: Path) -> None:
    github = FakeGitHub()
    options = CiOptions(all_plugins=True, strict_skips=True, offline=True)

    report = injections.run_full(
        injections.clean_tree(tmp_path / "tree"),
        event=CiEvent.PUSH,
        pr=injections.PULL,
        github=github,
        options=options,
    )

    (error,) = injections.errors_of(report)
    assert (error.id, error.skipped, error.skip_kind) == (
        "MK-017",
        True,
        SkipKind.MISSING_CAPABILITY,
    )
    assert error.message.startswith("strict-skips: ")
    assert "offline" in error.message
    assert ci.ci_exit_code(report) == 1
    assert github.codeowners_calls == []
    kept = [item for item in report.checks if item.skipped and item.severity is Severity.INFO]
    assert [(item.id, item.skip_kind) for item in kept] == [
        ("MK-018", SkipKind.NOT_APPLICABLE),
        ("MK-021", SkipKind.NOT_APPLICABLE),
    ]


def test_a_codeowners_error_list_is_an_mk_017_error(tmp_path: Path) -> None:
    github = FakeGitHub(codeowners=["Unknown owner on line 3"])

    report = injections.run_full(
        injections.clean_tree(tmp_path / "tree"),
        event=CiEvent.PUSH,
        pr=injections.PULL,
        github=github,
        options=CiOptions(all_plugins=True),
    )

    (error,) = _errors(report, "MK-017")
    assert (error.skipped, error.path) == (False, CODEOWNERS_PATH)
    assert "Unknown owner on line 3" in error.message
    assert ci.ci_exit_code(report) == 1


def test_a_pull_request_with_no_github_port_skips_mk_017_and_mk_018(tmp_path: Path) -> None:
    world = injections.clean_world(tmp_path, _touch_data())

    report = _pr_run(world, None)

    (api,) = _of(report, "MK-017")
    assert (api.severity, api.skipped, api.skip_kind) == (
        Severity.INFO,
        True,
        SkipKind.MISSING_CAPABILITY,
    )
    assert "no-github-access" in api.message
    assert _only_mk_018(report).skipped
    assert ci.ci_exit_code(report) == 0


# --- GitHub 429 ---------------------------------------------------------------------------------


@pytest.mark.parametrize("jobs", [1, 4])
def test_a_github_429_with_retry_after_120_is_exit_2_and_no_report(
    tmp_path: Path, jobs: int
) -> None:
    world = injections.clean_world(tmp_path, _touch_data())
    github = FakeGitHub(raises=GitHubRateLimited(120))

    with pytest.raises(GitHubRateLimited) as caught:
        _pr_run(world, github, options=CiOptions(jobs=jobs))

    assert caught.value.retry_after_s == 120
    assert exit_code_of(caught.value) == 2
