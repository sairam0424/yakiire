"""The real install gate (`install/gate_s12`) over plugins: the plugin as a whole, each of its
member skills, and the lock verifier of a locked plugin.

The temp world, the homes and the helpers are those of `test_gate_s12`.
"""

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.test_gate_s12 import (
    DOMAIN_OPT_IN,
    NAME,
    ORIGIN,
    answer,
    checked,
    deps_for,
    gate_over,
    locked,
    make_home,
    make_skill,
    revoke,
)
from yakiire.install import gate_s12
from yakiire.install.gate import GateCandidate
from yakiire.install.member_gate import MemberCandidate
from yakiire.install.skillstore.hashroles import strict_folder_hash
from yakiire.security import scanner
from yakiire.security.models import PluginScanResult, Recommendation

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

MEMBER: Final = "zz-other"
KIT_KEY: Final = f"plugin:kit@{ORIGIN}"
# How a member skill is refused by its name: what the policy adds, and the word the gate reports.
BY_NAME: Final[dict[str, tuple[dict[str, object], str]]] = {
    "revocation": ({}, "local:name"),
    "forbidden-id": ({"forbidden": [f"{MEMBER}@{ORIGIN}"]}, "policy:forbidden"),
    "forbidden-name": (
        {"forbidden_indicators": [{"kind": "name", "asset_kind": "skill", "name": MEMBER}]},
        "policy:forbidden",
    ),
}


# --- the plugin as a whole ------------------------------------------------------------------------


def make_plugin(folder: Path) -> Path:
    make_skill(folder / "skills" / NAME)
    (folder / ".claude-plugin").mkdir()
    (folder / ".claude-plugin" / "plugin.json").write_text(
        json.dumps({"name": "kit", "version": "1.0.0", "description": "Note tools."}),
        encoding="utf-8",
    )
    return folder


def test_a_plugin_is_scanned_as_a_whole(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path / "release" / "kit")
    candidate = GateCandidate("plugin", "kit", ORIGIN, "domain", plugin, "1.0.0")
    with gate_over(tmp_path, DOMAIN_OPT_IN) as gate:
        outcome = gate.decide(candidate)
    assert answer(outcome) == ("allow", "evidence_sufficient")


@pytest.mark.parametrize(
    ("worse", "reason"),
    [
        ("incomplete", "scan_incomplete"),
        ("caution", "scan_caution"),
        ("r3-member", "risk_class_r3"),
    ],
)
def test_the_default_scanner_judges_a_plugin_by_all_of_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, worse: str, reason: str
) -> None:
    """The whole-tree scan stays SAFE; what the plugin result says beside it still decides."""
    plugin = make_plugin(tmp_path / "release" / "kit")
    real = scanner.scan_plugin

    def scan_plugin(folder: Path) -> PluginScanResult:
        found = real(folder)
        if worse == "incomplete":
            return replace(found, is_complete=False)
        if worse == "caution":
            return replace(found, recommendation=Recommendation.CAUTION)
        member = found.skills[0]
        high = replace(member, features=replace(member.features, risk_class="R3"))
        return replace(found, skills=(high,))

    monkeypatch.setattr(scanner, "scan_plugin", scan_plugin)
    candidate = GateCandidate("plugin", "kit", ORIGIN, "domain", plugin, "1.0.0")
    with gate_over(tmp_path, DOMAIN_OPT_IN) as gate:
        outcome = gate.decide(candidate)
    assert answer(outcome) == ("deny", reason)


def test_a_member_the_policy_forbids_refuses_the_plugin(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path / "release" / "kit")
    member = strict_folder_hash(plugin / "skills" / NAME)
    listed = [{"kind": "skill_sha256", "sha256": member}]
    candidate = MemberCandidate("plugin", "kit", ORIGIN, "domain", plugin, "1.0.0", (member,))
    with gate_over(tmp_path, {**DOMAIN_OPT_IN, "forbidden_indicators": listed}) as gate:
        assert answer(gate.decide(candidate)) == ("deny", "revoked")


# --- the lock verifier of a locked plugin ---------------------------------------------------------


def test_a_locked_plugin_is_judged_over_its_whole_tree(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path / "release" / "kit")
    source = strict_folder_hash(plugin)
    members = {NAME: strict_folder_hash(plugin / "skills" / NAME)}
    lock_file = locked(tmp_path / "skills.lock", plugin, kind="plugin", name="kit", skills=members)
    key = f"plugin:kit@{ORIGIN}"
    assert checked(tmp_path, lock_file, plugin, source, key) == "match"
    manifest = plugin / ".claude-plugin" / "plugin.json"
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    revoke(tmp_path / "home", deps_for(tmp_path / "cwd"), "file_sha256", digest)
    assert checked(tmp_path, lock_file, plugin, source, key) == "mismatch"


@pytest.mark.parametrize("stated", [None, {NAME: "f" * 64}], ids=["omitted", "wrong-hash"])
@pytest.mark.parametrize("by", ["revocation", "policy"])
def test_every_folder_under_skills_of_a_locked_plugin_is_judged(
    tmp_path: Path, stated: dict[str, str] | None, by: str
) -> None:
    plugin = make_plugin(tmp_path / "release" / "kit")
    other = make_skill(plugin / "skills" / "zz-other", "zz-other")
    source = strict_folder_hash(plugin)
    lock_file = locked(tmp_path / "skills.lock", plugin, kind="plugin", name="kit", skills=stated)
    key = f"plugin:kit@{ORIGIN}"
    assert checked(tmp_path, lock_file, plugin, source, key) == "match"
    member = strict_folder_hash(other)
    if by == "revocation":
        revoke(tmp_path / "home", deps_for(tmp_path / "cwd"), "skill_sha256", member)
    else:
        listed = [{"kind": "skill_sha256", "sha256": member}]
        make_home(tmp_path / "home", {"forbidden_indicators": listed})
    assert checked(tmp_path, lock_file, plugin, source, key) == "mismatch"


def test_a_skill_hash_the_lock_lists_is_judged_too(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path / "release" / "kit")
    source = strict_folder_hash(plugin)
    listed = "f" * 64
    lock_file = locked(
        tmp_path / "skills.lock", plugin, kind="plugin", name="kit", skills={NAME: listed}
    )
    home = make_home(tmp_path / "home")
    revoke(home, deps_for(tmp_path / "cwd"), "skill_sha256", listed)
    assert checked(tmp_path, lock_file, plugin, source, f"plugin:kit@{ORIGIN}") == "mismatch"


def test_a_locked_plugin_with_a_skill_that_cannot_be_read_is_a_mismatch(tmp_path: Path) -> None:
    plugin = make_plugin(tmp_path / "release" / "kit")
    source = strict_folder_hash(plugin)
    lock_file = locked(tmp_path / "skills.lock", plugin, kind="plugin", name="kit")
    (plugin / "skills" / NAME / "SKILL.md").chmod(0)
    assert checked(tmp_path, lock_file, plugin, source, f"plugin:kit@{ORIGIN}") == "mismatch"


# --- member skills by name ------------------------------------------------------------------------


def two_skill_plugin(tmp_path: Path) -> Path:
    plugin = make_plugin(tmp_path / "release" / "kit")
    make_skill(plugin / "skills" / MEMBER, MEMBER)
    return plugin


def plugin_item(plugin: Path, shape: str) -> GateCandidate | MemberCandidate:
    if shape == "plain":
        return GateCandidate("plugin", "kit", ORIGIN, "domain", plugin, "1.0.0")
    members = tuple(strict_folder_hash(each) for each in sorted((plugin / "skills").iterdir()))
    return MemberCandidate("plugin", "kit", ORIGIN, "domain", plugin, "1.0.0", members)


def refuse_member_name(tmp_path: Path, by: str) -> str:
    extra, word = BY_NAME[by]
    home = make_home(tmp_path / "home", {**DOMAIN_OPT_IN, **extra})
    if by == "revocation":
        revoke(home, deps_for(tmp_path / "cwd"), "name", MEMBER)
    return word


@pytest.mark.parametrize("no_scan", [False, True])
@pytest.mark.parametrize("shape", ["plain", "with-member-hashes"])
@pytest.mark.parametrize("by", list(BY_NAME))
def test_a_member_refused_by_name_refuses_the_plugin(
    tmp_path: Path, by: str, shape: str, no_scan: bool
) -> None:
    plugin = two_skill_plugin(tmp_path)
    word = refuse_member_name(tmp_path, by)
    home, deps = tmp_path / "home", deps_for(tmp_path / "cwd")
    with gate_s12.open_gate(home, deps, no_scan=no_scan) as gate:
        outcome = gate.decide(plugin_item(plugin, shape))
    assert answer(outcome) == ("deny", "revoked")
    assert outcome.observed["revoked"] == word
    assert outcome.scanned_hash == strict_folder_hash(plugin)


@pytest.mark.parametrize("stated", [False, True], ids=["omitted", "listed"])
@pytest.mark.parametrize("by", list(BY_NAME))
def test_a_locked_plugin_with_a_member_refused_by_name_is_a_mismatch(
    tmp_path: Path, by: str, stated: bool
) -> None:
    plugin = two_skill_plugin(tmp_path)
    source = strict_folder_hash(plugin)
    member = strict_folder_hash(plugin / "skills" / MEMBER)
    skills = {MEMBER: member} if stated else None
    lock_file = locked(tmp_path / "skills.lock", plugin, kind="plugin", name="kit", skills=skills)
    assert checked(tmp_path, lock_file, plugin, source, KIT_KEY) == "match"
    refuse_member_name(tmp_path, by)
    assert checked(tmp_path, lock_file, plugin, source, KIT_KEY) == "mismatch"


def test_a_plugin_with_only_unrelated_names_listed_is_allowed(tmp_path: Path) -> None:
    plugin = two_skill_plugin(tmp_path)
    source = strict_folder_hash(plugin)
    lock_file = locked(tmp_path / "skills.lock", plugin, kind="plugin", name="kit")
    policy = {**DOMAIN_OPT_IN, "forbidden": [f"{MEMBER}@elsewhere"]}
    home = make_home(tmp_path / "home", policy)
    revoke(home, deps_for(tmp_path / "cwd"), "name", "another-skill")
    with gate_over(tmp_path, policy) as gate:
        outcome = gate.decide(plugin_item(plugin, "plain"))
    assert answer(outcome) == ("allow", "evidence_sufficient")
    assert checked(tmp_path, lock_file, plugin, source, KIT_KEY) == "match"


def test_a_plugin_whose_skill_folders_cannot_be_listed_is_refused(tmp_path: Path) -> None:
    plugin = two_skill_plugin(tmp_path)
    folder = plugin / "skills"
    folder.chmod(0)
    try:
        with gate_over(tmp_path, DOMAIN_OPT_IN) as gate:
            outcome = gate.decide(plugin_item(plugin, "plain"))
    finally:
        folder.chmod(0o755)
    assert answer(outcome) == ("deny", "tree_unhashable")


@pytest.mark.parametrize("shape", ["plain", "with-member-hashes"])
@pytest.mark.parametrize("by", ["revocation", "policy"])
def test_a_member_refused_by_hash_refuses_the_plugin(tmp_path: Path, by: str, shape: str) -> None:
    plugin = two_skill_plugin(tmp_path)
    member = strict_folder_hash(plugin / "skills" / MEMBER)
    listed = [{"kind": "skill_sha256", "sha256": member}]
    extra: dict[str, object] = {"forbidden_indicators": listed} if by == "policy" else {}
    home = make_home(tmp_path / "home", {**DOMAIN_OPT_IN, **extra})
    if by == "revocation":
        revoke(home, deps_for(tmp_path / "cwd"), "skill_sha256", member)
    with gate_s12.open_gate(home, deps_for(tmp_path / "cwd")) as gate:
        outcome = gate.decide(plugin_item(plugin, shape))
    assert answer(outcome) == ("deny", "revoked")
    assert outcome.scanned_hash == strict_folder_hash(plugin)


def test_a_plugin_with_a_skill_that_cannot_be_read_is_refused(tmp_path: Path) -> None:
    plugin = two_skill_plugin(tmp_path)
    (plugin / "skills" / MEMBER / "SKILL.md").chmod(0)
    with gate_over(tmp_path, DOMAIN_OPT_IN) as gate:
        outcome = gate.decide(plugin_item(plugin, "plain"))
    assert answer(outcome) == ("deny", "tree_unhashable")
