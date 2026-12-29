"""The real install gate and lock verifier (`install/gate_s12`) and the names a tree is known by:
what plugin.json states, the skill at the root of a plugin, the plugin that holds a lone skill and
the name a SKILL.md declares.

The temp world, the homes and the helpers are those of `test_gate_s12`.
"""

import json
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
)
from yakiire.install.gate import GateCandidate, GateOutcome
from yakiire.install.skillstore.hashroles import strict_folder_hash
from yakiire.supplychain.baseline_event import ledger_for
from yakiire.supplychain.lockfile import Kind
from yakiire.supplychain.revocation import add_local_revocation
from yakiire.supplychain.views import RevocationKind

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

FOLDER: Final = "kit-folder"  # the plugin folder
STATED: Final = "kit-stated"  # the name plugin.json states
PLUGIN: Final = "kit"  # the name of the plugin candidate
DECLARED: Final = "zz-declared"  # a name a SKILL.md declares that is not its folder's


def write_manifest(plugin: Path, **fields: object) -> Path:
    (plugin / ".claude-plugin").mkdir(parents=True, exist_ok=True)
    path = plugin / ".claude-plugin" / "plugin.json"
    stated = {"name": STATED, "version": "1.0.0", "description": "Note tools.", **fields}
    path.write_text(json.dumps(stated), encoding="utf-8")
    return path


def member_plugin(tmp_path: Path, declared: str = NAME, **fields: object) -> Path:
    plugin = tmp_path / "release" / FOLDER
    make_skill(plugin / "skills" / NAME, declared)
    write_manifest(plugin, **fields)
    return plugin


def root_plugin(tmp_path: Path, declared: str = DECLARED) -> Path:
    """A plugin whose one skill is the SKILL.md at its root: it has no skills/ folder."""
    plugin = make_skill(tmp_path / "release" / FOLDER, declared)
    write_manifest(plugin)
    return plugin


def item_of(tree: Path, kind: Kind) -> tuple[str, GateCandidate]:
    name = PLUGIN if kind == "plugin" else NAME
    return name, GateCandidate(kind, name, ORIGIN, "domain", tree, "1.0.0")


def decided(tmp_path: Path, tree: Path, kind: Kind) -> GateOutcome:
    with gate_over(tmp_path, DOMAIN_OPT_IN) as gate:
        return gate.decide(item_of(tree, kind)[1])


def lock_of_tree(tmp_path: Path, tree: Path, kind: Kind) -> tuple[Path, str]:
    """A lock entry for `tree` as it is now, and its planned source hash."""
    name = item_of(tree, kind)[0]
    lock_file = locked(tmp_path / "skills.lock", tree, kind=kind, name=name)
    return lock_file, strict_folder_hash(tree)


def verified(tmp_path: Path, tree: Path, kind: Kind, lock: tuple[Path, str]) -> str:
    key = f"{kind}:{item_of(tree, kind)[0]}@{ORIGIN}"
    return checked(tmp_path, lock[0], tree, lock[1], key)


def revoke_as(tmp_path: Path, kind: RevocationKind, value: str, asset_kind: str | None) -> None:
    home = make_home(tmp_path / "home")
    deps = deps_for(tmp_path / "cwd")
    handle = ledger_for(home, deps.clock, deps.ids, write=True)
    assert handle is not None
    try:
        add_local_revocation(
            handle.conn,
            kind=kind,
            value=value,
            asset_kind=asset_kind,
            reason="withdrawn",
            reference=None,
            now_ms=deps.clock.now_ms(),
        )
    finally:
        handle.close()


def forbid(tmp_path: Path, extra: dict[str, object]) -> None:
    make_home(tmp_path / "home", {**DOMAIN_OPT_IN, **extra})


def list_skill(tmp_path: Path, name: str, way: str) -> str:
    """Refuse the skill name `name` one way, and give the word the gate reports for it."""
    if way == "revocation":
        revoke_as(tmp_path, "name", name, "skill")
        return "local:name"
    if way == "forbidden-id":
        forbid(tmp_path, {"forbidden": [f"{name}@{ORIGIN}"]})
    else:
        indicator = {"kind": "name", "asset_kind": "skill", "name": name}
        forbid(tmp_path, {"forbidden_indicators": [indicator]})
    return "policy:forbidden"


SKILL_WAYS: Final = ("revocation", "forbidden-id", "forbidden-name")


def refused_and_mismatched(
    tmp_path: Path, tree: Path, kind: Kind, name: str, way: str
) -> GateOutcome:
    """The item is allowed and matches its lock; once the skill name `name` is listed it is
    neither."""
    lock = lock_of_tree(tmp_path, tree, kind)
    assert verified(tmp_path, tree, kind, lock) == "match"
    assert answer(decided(tmp_path, tree, kind)) == ("allow", "evidence_sufficient")
    word = list_skill(tmp_path, name, way)
    with gate_over(tmp_path, None) as gate:
        outcome = gate.decide(item_of(tree, kind)[1])
    assert answer(outcome) == ("deny", "revoked")
    assert outcome.observed["revoked"] == word
    assert outcome.scanned_hash == strict_folder_hash(tree)
    assert verified(tmp_path, tree, kind, lock) == "mismatch"
    return outcome


def assert_unchecked(tmp_path: Path, tree: Path, kind: Kind, what: str) -> None:
    outcome = decided(tmp_path, tree, kind)
    assert answer(outcome) == ("deny", "scan_incomplete")
    assert outcome.observed["unchecked"] == what


# --- ordinary plugins and skills ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("shape", "kind"),
    [
        ("plugin", "plugin"),
        ("member-alone", "skill"),
        ("commands-only", "plugin"),
        ("root-skill", "plugin"),
        ("no-manifest", "plugin"),
        ("another-name", "skill"),
    ],
)
def test_an_ordinary_item_is_allowed_and_matches_its_lock(
    tmp_path: Path, shape: str, kind: Kind
) -> None:
    if shape == "root-skill":
        tree = root_plugin(tmp_path)
    elif shape == "commands-only":
        tree = member_plugin(tmp_path, commands="./more-commands")
    elif shape == "another-name":
        tree = member_plugin(tmp_path, DECLARED) / "skills" / NAME
    else:
        tree = member_plugin(tmp_path)
    if shape == "member-alone":
        tree = tree / "skills" / NAME
    if shape == "no-manifest":
        (tree / ".claude-plugin" / "plugin.json").unlink()
    revoke_as(tmp_path, "name", "another-skill", "skill")
    revoke_as(tmp_path, "name", "another-plugin", "plugin")
    assert answer(decided(tmp_path, tree, kind)) == ("allow", "evidence_sufficient")
    assert verified(tmp_path, tree, kind, lock_of_tree(tmp_path, tree, kind)) == "match"


# --- plugin.json ----------------------------------------------------------------------------------


@pytest.mark.parametrize("stated", ["./more-skills", ["./more-skills"], None])
def test_a_plugin_that_sets_a_skills_path_is_refused(tmp_path: Path, stated: object) -> None:
    plugin = member_plugin(tmp_path, skills=stated)
    make_skill(plugin / "more-skills" / "zz-more", "zz-more")
    assert_unchecked(tmp_path, plugin, "plugin", "custom_skills_path")
    lock = lock_of_tree(tmp_path, plugin, "plugin")
    assert verified(tmp_path, plugin, "plugin", lock) == "mismatch"


def break_manifest(tmp_path: Path, plugin: Path, how: str) -> None:
    path = plugin / ".claude-plugin" / "plugin.json"
    content = {
        "not-json": b"{",
        "not-object": b"[]",
        "not-utf-8": b'{"name": "\xff"}',
        "name-not-text": b'{"name": 5}',
        "too-large": b"{}" + b" " * (1024 * 1024),
        "too-deep": b"[" * 100_000,
    }
    if how in content:
        path.write_bytes(content[how])
    elif how == "linked":
        path.rename(tmp_path / "elsewhere.json")
        path.symlink_to(tmp_path / "elsewhere.json")
    else:
        path.parent.rename(tmp_path / "elsewhere")
        path.parent.symlink_to(tmp_path / "elsewhere")


BROKEN: Final = (
    "not-json",
    "not-object",
    "not-utf-8",
    "name-not-text",
    "too-large",
    "too-deep",
    "linked",
    "linked-folder",
)


@pytest.mark.parametrize("alone", [False, True], ids=["plugin", "lone-skill"])
@pytest.mark.parametrize("how", BROKEN)
def test_a_manifest_that_cannot_be_read_is_refused(tmp_path: Path, how: str, alone: bool) -> None:
    plugin = member_plugin(tmp_path)
    tree = plugin / "skills" / NAME if alone else plugin
    kind: Kind = "skill" if alone else "plugin"
    source = strict_folder_hash(tree)
    lock_file = locked(tmp_path / "skills.lock", tree, kind=kind, name=item_of(tree, kind)[0])
    break_manifest(tmp_path, plugin, how)
    assert_unchecked(tmp_path, tree, kind, "plugin_manifest")
    assert verified(tmp_path, tree, kind, (lock_file, source)) == "mismatch"


def test_a_manifest_folder_that_cannot_be_opened_refuses_a_lone_skill(tmp_path: Path) -> None:
    plugin = member_plugin(tmp_path)
    tree = plugin / "skills" / NAME
    lock = lock_of_tree(tmp_path, tree, "skill")
    (plugin / ".claude-plugin").chmod(0)
    try:
        outcome = decided(tmp_path, tree, "skill")
        found = verified(tmp_path, tree, "skill", lock)
    finally:
        (plugin / ".claude-plugin").chmod(0o755)
    assert answer(outcome) == ("deny", "tree_unhashable")
    assert found == "mismatch"


# --- the skill at the root of a plugin ------------------------------------------------------------


@pytest.mark.parametrize("name", [DECLARED, FOLDER, STATED, PLUGIN])
@pytest.mark.parametrize("way", SKILL_WAYS)
def test_the_root_skill_of_a_plugin_is_asked_by_name(tmp_path: Path, way: str, name: str) -> None:
    refused_and_mismatched(tmp_path, root_plugin(tmp_path), "plugin", name, way)


# --- the name a SKILL.md declares -----------------------------------------------------------------


@pytest.mark.parametrize("way", SKILL_WAYS)
def test_a_member_is_asked_under_the_name_it_declares(tmp_path: Path, way: str) -> None:
    refused_and_mismatched(tmp_path, member_plugin(tmp_path, DECLARED), "plugin", DECLARED, way)


@pytest.mark.parametrize("way", SKILL_WAYS)
def test_a_lone_skill_is_asked_under_the_name_it_declares(tmp_path: Path, way: str) -> None:
    tree = make_skill(tmp_path / "release" / NAME, DECLARED)
    refused_and_mismatched(tmp_path, tree, "skill", DECLARED, way)


@pytest.mark.parametrize("way", SKILL_WAYS)
def test_a_lone_skill_is_asked_under_its_folder_name(tmp_path: Path, way: str) -> None:
    """The folder is not named as the candidate is, and SKILL.md declares a third name."""
    tree = make_skill(tmp_path / "release" / "zz-folder", DECLARED)
    refused_and_mismatched(tmp_path, tree, "skill", "zz-folder", way)


UNPARSED: Final = {
    "bad-yaml": "---\nname: [\n---\n\nBody.\n",
    "no-frontmatter": "# Tidy notes\n\nBody.\n",
    "unclosed": "---\nname: tidy-notes\n",
    "repeated-key": "---\nname: tidy-notes\nname: zz-declared\n---\n\nBody.\n",
    "name-not-text": "---\nname: [tidy-notes]\ndescription: Tidies notes.\n---\n\nBody.\n",
}


@pytest.mark.parametrize("shape", ["lone", "member", "root"])
@pytest.mark.parametrize("how", list(UNPARSED))
def test_a_skill_md_that_cannot_be_parsed_is_refused(tmp_path: Path, how: str, shape: str) -> None:
    kind: Kind = "skill" if shape == "lone" else "plugin"
    if shape == "root":
        tree = root_plugin(tmp_path)
        skill = tree
    else:
        plugin = member_plugin(tmp_path)
        skill = plugin / "skills" / NAME
        tree = skill if shape == "lone" else plugin
    (skill / "SKILL.md").write_text(UNPARSED[how], encoding="utf-8")
    assert_unchecked(tmp_path, tree, kind, "skill_md")
    lock = lock_of_tree(tmp_path, tree, kind)
    assert verified(tmp_path, tree, kind, lock) == "mismatch"


# --- the plugin that holds a lone skill -----------------------------------------------------------

PARENT_WAYS: Final = (
    "revoked-stated-name",
    "revoked-folder-name",
    "revoked-id",
    "revoked-hash",
    "forbidden-stated-id",
    "forbidden-folder-id",
    "forbidden-name",
    "forbidden-hash",
)


def list_parent(tmp_path: Path, plugin: Path, way: str) -> str:
    """Refuse the plugin at `plugin` one way, and give the word the gate reports for it."""
    named = {
        "revoked-stated-name": STATED,
        "revoked-folder-name": FOLDER,
        "revoked-id": f"{STATED}@{ORIGIN}",
    }
    if way in named:
        revoke_as(tmp_path, "name", named[way], "plugin")
        return "local:name"
    if way == "revoked-hash":
        revoke_as(tmp_path, "skill_sha256", strict_folder_hash(plugin), None)
        return "local:skill_sha256"
    indicators = {
        "forbidden-name": {"kind": "name", "asset_kind": "plugin", "name": FOLDER},
        "forbidden-hash": {"kind": "skill_sha256", "sha256": strict_folder_hash(plugin)},
    }
    if way in indicators:
        forbid(tmp_path, {"forbidden_indicators": [indicators[way]]})
    else:
        name = STATED if way == "forbidden-stated-id" else FOLDER
        forbid(tmp_path, {"forbidden": [f"{name}@{ORIGIN}"]})
    return "policy:forbidden"


@pytest.mark.parametrize("way", PARENT_WAYS)
def test_a_lone_skill_of_a_refused_plugin_is_refused(tmp_path: Path, way: str) -> None:
    plugin = member_plugin(tmp_path)
    tree = plugin / "skills" / NAME
    lock = lock_of_tree(tmp_path, tree, "skill")
    assert verified(tmp_path, tree, "skill", lock) == "match"
    word = list_parent(tmp_path, plugin, way)
    with gate_over(tmp_path, None if way.startswith("forbidden") else DOMAIN_OPT_IN) as gate:
        outcome = gate.decide(item_of(tree, "skill")[1])
    assert answer(outcome) == ("deny", "revoked")
    assert outcome.observed["revoked"] == word
    assert verified(tmp_path, tree, "skill", lock) == "mismatch"


def test_a_lone_skill_of_a_plugin_that_cannot_be_hashed_is_refused(tmp_path: Path) -> None:
    plugin = member_plugin(tmp_path)
    tree = plugin / "skills" / NAME
    lock = lock_of_tree(tmp_path, tree, "skill")
    notes = plugin / "notes.txt"
    notes.write_text("Notes.", encoding="utf-8")
    notes.chmod(0)
    assert answer(decided(tmp_path, tree, "skill")) == ("deny", "tree_unhashable")
    assert verified(tmp_path, tree, "skill", lock) == "mismatch"


def test_a_tree_that_is_not_there_is_still_a_failed_scan(tmp_path: Path) -> None:
    """Reading the names of a tree does not change what a missing tree is answered with."""
    gone = tmp_path / "release" / "gone"
    assert answer(decided(tmp_path, gone, "skill")) == ("deny", "scan_failed")


@pytest.mark.parametrize("way", SKILL_WAYS)
def test_a_folder_without_a_skill_md_is_asked_by_name(tmp_path: Path, way: str) -> None:
    plugin = member_plugin(tmp_path)
    (plugin / "skills" / "zz-bare").mkdir()
    (plugin / "skills" / "zz-bare" / "notes.md").write_text("Notes.\n", encoding="utf-8")
    refused_and_mismatched(tmp_path, plugin, "plugin", "zz-bare", way)
