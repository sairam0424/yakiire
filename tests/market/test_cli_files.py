"""`market codeowners`, `market ruleset print` and `market index`, run on `market_app`.

The checkout of the index tests is the head tree of a clean pull-request world with its repository
as `.git`, so git, the hasher, the skill reader and the scanner are the real ones. Only the clock
of the command ports is replaced. What is pinned:

- `codeowners --write` then `--check` is clean, a missing or edited file is exit 1, and both flags
  or none is exit 2 with nothing written;
- `ruleset print` prints JSON, with the merge queue only when it is asked for;
- `index` writes both files, with the head commit, the clock, the graduation files and the renames
  of the retired list;
- `index --check` rebuilds with the commit and the time of the existing index, writes nothing, and
  is exit 1 for a missing or unreadable file and for any difference in either file;
- a `--ref` other than HEAD is refused before anything is written or read from git;
- no link of the checkout takes a written file, or the graduation files, somewhere else.

Mutation check: a `--check` that exits 0 on a difference, that compares only one of the two files
or that reads the clock, a dropped `--merge-queue` and an accepted `--ref` each turn a test red.
"""

import json
import shutil
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Final

import pytest
from typer.testing import CliRunner, Result

from tests.market import oracles
from tests.market.support import fixtures, injections, prworld
from tests.market.support.prworld import PrWorld
from yakiire.market.area import RetiredEntry
from yakiire.market.config_hash import config_sha256
from yakiire.market.config_load import load_config
from yakiire.market.evidence_write import evidence_path, render_evidence_file
from yakiire.market.gate_evidence import build_graduation_payload
from yakiire.market.gates import evaluate_gates
from yakiire.market.models import Tier
from yakiire.market.retire import render_retired
from yakiire.market.signals import parse_gate_evidence
from yakiire.marketcli import ports
from yakiire.marketcli.app import market_app

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

runner = CliRunner()

CI_VARIABLES: Final = (
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_REPOSITORY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_CONFIG_GLOBAL",
)
CODEOWNERS: Final = ".github/CODEOWNERS"
INDEX: Final = "dist/.yakiire/index.json"
MARKETPLACE: Final = "dist/.claude-plugin/marketplace.json"
DATA_PLUGIN: Final = "plugins/domain/data/data-analyst"
LINKED_FOLDER: Final = "graduations/data-analyst"
FIRST: Final = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
LATER: Final = datetime(2026, 6, 7, 8, 9, 10, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)


def _market(*args: str) -> Result:
    return runner.invoke(market_app, list(args))


def _checkout(world: PrWorld, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The head tree of a world as a checkout: its repository as `.git`, HEAD on the head."""
    git_dir = world.root / ".git"
    shutil.copytree(world.repo.git_dir, git_dir)
    (git_dir / "HEAD").write_text("ref: refs/heads/head\n", encoding="ascii")
    monkeypatch.setenv("HOME", world.repo.env["HOME"])
    return world.root


def _clock(monkeypatch: pytest.MonkeyPatch, now: datetime) -> None:
    monkeypatch.setattr(ports, "_now", lambda: now)


def _built(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A clean checkout whose `dist` was just generated at `FIRST`; the clock then moves on."""
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    _clock(monkeypatch, FIRST)
    result = _market("index", "--root", str(root))
    assert result.exit_code == 0, result.output
    _clock(monkeypatch, LATER)
    return root


def _tree(folder: Path) -> dict[str, tuple[bytes, int]]:
    return {
        path.relative_to(folder).as_posix(): (path.read_bytes(), path.stat().st_mtime_ns)
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


def _append(path: Path, text: str) -> None:
    path.write_bytes(path.read_bytes() + text.encode())


# --- codeowners ---------------------------------------------------------------------------------


def test_codeowners_write_then_check_is_clean_and_a_hand_edit_is_drift(tmp_path: Path) -> None:
    root = prworld.copy_fixture(tmp_path / "market", injections.CLEAN_FIXTURE)
    target = root / CODEOWNERS
    target.unlink(missing_ok=True)

    missing = _market("codeowners", "--root", str(root), "--check")
    assert missing.exit_code == 1
    assert CODEOWNERS in missing.stderr
    assert not target.exists()

    written = _market("codeowners", "--root", str(root), "--write")
    assert (written.exit_code, written.stdout) == (0, f"wrote {CODEOWNERS}\n"), written.output
    assert target.read_bytes() == (injections.MIN_ROOT / CODEOWNERS).read_bytes()
    assert _market("codeowners", "--root", str(root), "--check").exit_code == 0

    _append(target, "* @intruder\n")
    edited = target.read_bytes()
    assert _market("codeowners", "--root", str(root), "--check").exit_code == 1
    assert target.read_bytes() == edited

    target.write_bytes(b"\xff\n")
    assert _market("codeowners", "--root", str(root), "--check").exit_code == 1


@pytest.mark.parametrize("flags", [(), ("--write", "--check")])
def test_codeowners_wants_exactly_one_of_write_and_check(
    tmp_path: Path, flags: tuple[str, ...]
) -> None:
    root = prworld.copy_fixture(tmp_path / "market", injections.CLEAN_FIXTURE)
    (root / CODEOWNERS).unlink(missing_ok=True)

    result = _market("codeowners", "--root", str(root), *flags)

    assert result.exit_code == 2
    assert "exactly one of --write and --check" in result.stderr
    assert not (root / CODEOWNERS).exists()


# --- ruleset print ------------------------------------------------------------------------------


def _ruleset(*args: str) -> tuple[Result, Any]:
    result = _market("ruleset", "print", "--root", str(injections.MIN_ROOT), *args)
    return result, json.loads(result.stdout) if result.exit_code == 0 else None


def _rule_types(body: Any) -> list[str]:
    return [rule["type"] for rule in body["rules"]]


def test_ruleset_print_is_json_with_a_merge_queue_only_when_it_is_asked_for() -> None:
    plain_result, plain = _ruleset()
    queued_result, queued = _ruleset("--merge-queue")

    assert (plain_result.exit_code, queued_result.exit_code) == (0, 0), plain_result.output
    assert "merge_queue" not in _rule_types(plain)
    assert _rule_types(queued) == [*_rule_types(plain), "merge_queue"]


def test_ruleset_print_takes_the_owner_type_and_the_integration_id() -> None:
    _, org = _ruleset("--integration-id", "4242")
    user_result, user = _ruleset("--owner-type", "user")

    assert "4242" in json.dumps(org)
    assert user_result.exit_code == 0, user_result.output
    assert user != _ruleset()[1]
    refused, _ = _ruleset("--owner-type", "user", "--merge-queue")
    assert refused.exit_code == 2
    assert refused.stderr.startswith("error: ")


# --- index --------------------------------------------------------------------------------------


def test_index_writes_both_files_from_the_head_commit_and_the_clock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = injections.clean_world(tmp_path)
    root = _checkout(world, monkeypatch)
    _clock(monkeypatch, FIRST)

    result = _market("index", "--root", str(root))

    assert result.exit_code == 0, result.output
    assert result.stdout == f"wrote {INDEX}\nwrote {MARKETPLACE}\n"
    document = json.loads((root / INDEX).read_bytes())
    assert (document["source_commit"], document["generated_at"]) == (
        world.head,
        "2026-01-02T03:04:05Z",
    )
    listed = json.loads((root / MARKETPLACE).read_bytes())["plugins"]
    assert [item["name"] for item in listed] == [item["name"] for item in document["plugins"]]
    assert "data-analyst" in [item["name"] for item in listed]
    assert document["evidence"] == []


def test_index_lists_the_graduation_files_and_the_renames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    cfg = load_config(oracles.FIXTURE_ROOT)
    signals = parse_gate_evidence(
        (oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json").read_bytes()
    )
    now = datetime(2026, 12, 20, tzinfo=UTC)
    stamp = "2026-12-20T00:00:00Z"
    rendered = render_evidence_file(
        build_graduation_payload(
            evaluate_gates(Tier.CORE, signals, cfg, now=now),
            signals,
            config_sha256=config_sha256(cfg),
            evaluated_at=stamp,
        )
    )
    rel = evidence_path("data-analyst", Tier.DOMAIN, Tier.CORE, stamp)
    (root / rel).parent.mkdir(parents=True)
    (root / rel).write_bytes(rendered.data)
    retired = RetiredEntry("old-tool", date(2026, 12, 1), "replaced", "data-analyst")
    (root / "retired.yaml").write_text(render_retired([retired]), encoding="utf-8")

    result = _market("index", "--root", str(root), "--out", str(tmp_path / "elsewhere"))

    assert result.exit_code == 0, result.output
    written = tmp_path / "elsewhere"
    document = json.loads((written / ".yakiire/index.json").read_bytes())
    assert document["evidence"] == [
        {
            "plugin": "data-analyst",
            "path": rel,
            "evidence_sha256": f"sha256:{rendered.sha256}",
        }
    ]
    marketplace = json.loads((written / ".claude-plugin/marketplace.json").read_bytes())
    assert marketplace["renames"] == {"old-tool": "data-analyst"}
    assert not (root / "dist").exists()


def test_index_check_passes_at_a_later_clock_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _built(tmp_path, monkeypatch)
    before = _tree(root / "dist")

    result = _market("index", "--root", str(root), "--check")

    assert (result.exit_code, result.stderr) == (0, ""), result.output
    assert _tree(root / "dist") == before


def test_index_check_fails_after_a_plugin_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _built(tmp_path, monkeypatch)
    skill = sorted((root / DATA_PLUGIN).glob("skills/*/SKILL.md"))[0]
    _append(skill, "\nOne more line.\n")
    before = _tree(root / "dist")

    result = _market("index", "--root", str(root), "--check")

    assert result.exit_code == 1, result.output
    assert INDEX in result.stderr
    assert _tree(root / "dist") == before


@pytest.mark.parametrize("edited", [INDEX, MARKETPLACE])
def test_index_check_fails_when_only_one_file_was_edited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, edited: str
) -> None:
    root = _built(tmp_path, monkeypatch)
    _append(root / edited, "\n")
    before = _tree(root / "dist")

    result = _market("index", "--root", str(root), "--check")

    assert result.exit_code == 1, result.output
    assert edited in result.stderr
    assert _tree(root / "dist") == before


@pytest.mark.parametrize("broken", [INDEX, MARKETPLACE])
@pytest.mark.parametrize("content", [None, b"not json"])
def test_index_check_fails_on_a_missing_or_unreadable_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, broken: str, content: bytes | None
) -> None:
    root = _built(tmp_path, monkeypatch)
    if content is None:
        (root / broken).unlink()
    else:
        (root / broken).write_bytes(content)

    result = _market("index", "--root", str(root), "--check")

    assert result.exit_code == 1, result.output
    assert broken in result.stderr
    assert (root / broken).exists() is (content is not None)


@pytest.mark.parametrize("flags", [(), ("--check",)])
def test_index_refuses_another_ref_before_anything(tmp_path: Path, flags: tuple[str, ...]) -> None:
    result = _market("index", "--root", str(tmp_path), "--ref", "main", *flags)

    assert result.exit_code == 2
    assert result.stderr == "error: not available in this build: --ref other than HEAD\n"
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("linked", ["dist", "graduations"])
def test_index_follows_no_link_of_the_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, linked: str
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / linked).symlink_to(outside)

    result = _market("index", "--root", str(root))

    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize(
    "linked", [LINKED_FOLDER, f"{LINKED_FOLDER}/2026-12-20-domain-to-core.json"]
)
def test_index_reads_no_graduation_file_through_a_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, linked: str
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "move.json").write_text("{}", encoding="utf-8")
    (root / linked).parent.mkdir(parents=True)
    (root / linked).symlink_to(outside if linked.endswith("analyst") else outside / "move.json")

    result = _market("index", "--root", str(root))

    assert result.exit_code == 2, result.output
    assert "is a link" in result.stderr or "cannot be read" in result.stderr
    assert not (root / "dist").exists()
