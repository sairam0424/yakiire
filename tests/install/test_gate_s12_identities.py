"""Every name and hash an item can be refused as (`install/gate_identity`), asked by all three
paths: `S12Gate.decide`, `S12Gate.revoked` and `S12LockVerifier.check`.

The temp world, the homes and the helpers are those of `test_gate_s12` and `test_gate_s12_names`.
"""

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.test_gate_s12 import (
    DOMAIN_OPT_IN,
    NAME,
    ORIGIN,
    answer,
    deps_for,
    locked,
    make_home,
    make_skill,
)
from tests.install.test_gate_s12_names import (
    DECLARED,
    FOLDER,
    PLUGIN,
    STATED,
    revoke_as,
    write_manifest,
)
from yakiire.install import gate_s12
from yakiire.install.catalog_model import Catalog, CatalogPlugin, CatalogSkill
from yakiire.install.gate import GateCandidate, GateOutcome
from yakiire.install.skillstore.hashroles import strict_folder_hash
from yakiire.supplychain.lockfile import Kind
from yakiire.supplychain.views import RevocationKind

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

ENTRY: Final = "kit-entry"  # the name the catalog has for the plugin folder
LONE: Final = "tidy-lock"  # the name of the lone skill candidate, not its folder's
DIRECT: Final = "zz-direct"  # declared by skills/SKILL.md
ROOT: Final = "zz-root"  # declared by the SKILL.md at the root of the plugin
SHAPES: Final = ("plugin", "root", "lone", "lone-without-manifest")


@dataclass(frozen=True)
class Item:
    kind: Kind
    name: str
    tree: Path
    plugin: Path
    catalog: Catalog | None

    def candidate(self) -> GateCandidate:
        return GateCandidate(self.kind, self.name, ORIGIN, "domain", self.tree, "1.0.0")


def write_skill_md(folder: Path, name: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: Tidies meeting notes.\n---\n\nWrite a short list.\n",
        encoding="utf-8",
    )


def catalog_of(release: Path, plugin: Path, skills_dir: str = "skills") -> Catalog:
    skill = CatalogSkill(NAME, ENTRY, f"{FOLDER}/{skills_dir}/{NAME}", plugin / skills_dir / NAME)
    entry = CatalogPlugin(
        name=ENTRY,
        source=f"./{FOLDER}",
        rel_path=FOLDER,
        path=plugin,
        version="1.0.0",
        skills=(skill,) if skill.path.is_dir() else (),
    )
    return Catalog(name=ORIGIN, owner="o", root=release, release_id="r" * 12, plugins=(entry,))


def make_item(tmp_path: Path, shape: str, skills_dir: str = "skills") -> Item:
    release = tmp_path.resolve() / "release"
    plugin = release / FOLDER
    plugin.mkdir(parents=True)
    if shape != "lone-without-manifest":
        write_manifest(plugin)
    if shape == "root":
        write_skill_md(plugin, ROOT)
    else:
        make_skill(plugin / skills_dir / NAME, DECLARED)
    if shape == "plugin":
        write_skill_md(plugin / skills_dir, DIRECT)
        write_skill_md(plugin, ROOT)
    catalog = catalog_of(release, plugin, skills_dir)
    if shape.startswith("lone"):
        return Item("skill", LONE, plugin / skills_dir / NAME, plugin, catalog)
    return Item("plugin", PLUGIN, plugin, plugin, catalog)


@dataclass(frozen=True)
class Answers:
    decided: GateOutcome
    hooked: str | None
    locked: str


def lock_of(tmp_path: Path, item: Item) -> tuple[Path, str]:
    lock_file = locked(tmp_path / "skills.lock", item.tree, kind=item.kind, name=item.name)
    return lock_file, strict_folder_hash(item.tree)


def ask_all(tmp_path: Path, item: Item, lock: tuple[Path, str]) -> Answers:
    """What the three paths answer for `item` with the home as it is now."""
    home = tmp_path / "home"
    if not (home / "security" / "policy.json").exists():
        make_home(home, DOMAIN_OPT_IN)
    deps = deps_for(tmp_path / "cwd")
    with gate_s12.open_gate(home, deps, catalog=item.catalog) as gate:
        decided = gate.decide(item.candidate())
        hooked = gate.revoked(item.candidate(), strict_folder_hash(item.tree))
    lock_file, source = lock
    with gate_s12.open_lock_verifier(
        lock_file, home, deps, trees=lambda key, digest: item.tree, catalog=item.catalog
    ) as verifier:
        found = verifier.check(f"{item.kind}:{item.name}@{ORIGIN}", source)
    return Answers(decided, hooked, found)


def assert_refused(tmp_path: Path, item: Item, lock: tuple[Path, str], word: str) -> None:
    found = ask_all(tmp_path, item, lock)
    assert answer(found.decided) == ("deny", "revoked")
    assert found.decided.observed["revoked"] == word
    assert found.hooked == word
    assert found.locked == "mismatch"


@pytest.mark.parametrize("shape", SHAPES)
def test_with_nothing_listed_all_three_paths_accept_the_item(tmp_path: Path, shape: str) -> None:
    item = make_item(tmp_path, shape)
    revoke_as(tmp_path, "name", "another-skill", "skill")
    revoke_as(tmp_path, "name", f"another-plugin@{ORIGIN}", "plugin")
    found = ask_all(tmp_path, item, lock_of(tmp_path, item))
    assert answer(found.decided) == ("allow", "evidence_sufficient")
    assert found.hooked is None
    assert found.locked == "match"


# --- each name, bare and as name@origin -----------------------------------------------------------

NAMES: Final = (
    ("plugin", "plugin", PLUGIN),
    ("plugin", "plugin", FOLDER),
    ("plugin", "plugin", STATED),
    ("plugin", "plugin", ENTRY),
    ("plugin", "skill", NAME),
    ("plugin", "skill", DECLARED),
    ("plugin", "skill", "skills"),
    ("plugin", "skill", DIRECT),
    ("plugin", "skill", ROOT),
    ("root", "plugin", PLUGIN),
    ("root", "plugin", FOLDER),
    ("root", "plugin", STATED),
    ("root", "plugin", ENTRY),
    ("root", "skill", ROOT),
    ("root", "skill", PLUGIN),
    ("root", "skill", FOLDER),
    ("root", "skill", STATED),
    ("root", "skill", ENTRY),
    ("lone", "skill", LONE),
    ("lone", "skill", NAME),
    ("lone", "skill", DECLARED),
    ("lone", "plugin", FOLDER),
    ("lone", "plugin", STATED),
    ("lone", "plugin", ENTRY),
    ("lone-without-manifest", "plugin", FOLDER),
    ("lone-without-manifest", "plugin", ENTRY),
)


@pytest.mark.parametrize("suffix", ["", f"@{ORIGIN}"], ids=["bare", "at-origin"])
@pytest.mark.parametrize(("shape", "asset_kind", "name"), NAMES)
def test_each_revoked_name_refuses_the_item(
    tmp_path: Path, shape: str, asset_kind: str, name: str, suffix: str
) -> None:
    item = make_item(tmp_path, shape)
    lock = lock_of(tmp_path, item)
    revoke_as(tmp_path, "name", f"{name}{suffix}", asset_kind)
    assert_refused(tmp_path, item, lock, "local:name")


@pytest.mark.parametrize("way", ["forbidden-id", "forbidden-name"])
@pytest.mark.parametrize("shape", SHAPES)
def test_a_name_the_policy_forbids_refuses_the_item(tmp_path: Path, shape: str, way: str) -> None:
    item = make_item(tmp_path, shape)
    lock = lock_of(tmp_path, item)
    listed: dict[str, object] = {"forbidden": [f"{item.name}@{ORIGIN}"]}
    if way == "forbidden-name":
        indicator = {"kind": "name", "asset_kind": item.kind, "name": item.name}
        listed = {"forbidden_indicators": [indicator]}
    make_home(tmp_path / "home", {**DOMAIN_OPT_IN, **listed})
    found = ask_all(tmp_path, item, lock)
    assert answer(found.decided) == ("deny", "revoked")
    assert found.decided.observed["revoked"] == "policy:forbidden"
    assert found.hooked == "policy:forbidden"
    assert found.locked == "mismatch"


# --- each hash ------------------------------------------------------------------------------------

HASHES: Final = (
    ("plugin", "tree"),
    ("plugin", "file"),
    ("plugin", "member"),
    ("plugin", "skills-folder"),
    ("root", "tree"),
    ("root", "file"),
    ("lone", "tree"),
    ("lone", "file"),
    ("lone", "holder"),
    ("lone-without-manifest", "holder"),
)


def hash_of(item: Item, which: str) -> tuple[RevocationKind, str]:
    if which == "file":
        return "file_sha256", hashlib.sha256((item.tree / "SKILL.md").read_bytes()).hexdigest()
    folder = {
        "tree": item.tree,
        "member": item.plugin / "skills" / NAME,
        "skills-folder": item.plugin / "skills",
        "holder": item.plugin,
    }[which]
    return "skill_sha256", strict_folder_hash(folder)


@pytest.mark.parametrize(("shape", "which"), HASHES)
def test_each_revoked_hash_refuses_the_item(tmp_path: Path, shape: str, which: str) -> None:
    item = make_item(tmp_path, shape)
    lock = lock_of(tmp_path, item)
    kind, value = hash_of(item, which)
    revoke_as(tmp_path, kind, value, None)
    assert_refused(tmp_path, item, lock, f"local:{kind}")


@pytest.mark.parametrize("shape", SHAPES)
def test_a_revoked_publisher_refuses_the_item(tmp_path: Path, shape: str) -> None:
    item = make_item(tmp_path, shape)
    lock = lock_of(tmp_path, item)
    revoke_as(tmp_path, "publisher", ORIGIN, None)
    assert_refused(tmp_path, item, lock, "local:publisher")


# --- the letter case of the skills folder ---------------------------------------------------------


@pytest.mark.parametrize(
    ("shape", "asset_kind", "name"),
    [
        ("plugin", "skill", DECLARED),
        ("plugin", "skill", DIRECT),
        ("lone", "plugin", FOLDER),
        ("lone", "plugin", STATED),
    ],
)
def test_the_skills_folder_is_matched_in_any_letter_case(
    tmp_path: Path, shape: str, asset_kind: str, name: str
) -> None:
    item = make_item(tmp_path, shape, skills_dir="Skills")
    lock = lock_of(tmp_path, item)
    revoke_as(tmp_path, "name", name, asset_kind)
    assert_refused(tmp_path, item, lock, "local:name")


# --- a SKILL.md that cannot be parsed -------------------------------------------------------------


@pytest.mark.parametrize("where", ["skills-folder", "root"])
def test_an_unparsable_skill_md_of_a_plugin_is_refused(tmp_path: Path, where: str) -> None:
    item = make_item(tmp_path, "plugin")
    folder = item.plugin / "skills" if where == "skills-folder" else item.plugin
    (folder / "SKILL.md").write_text("---\nname: [\n---\n", encoding="utf-8")
    found = ask_all(tmp_path, item, lock_of(tmp_path, item))
    assert answer(found.decided) == ("deny", "scan_incomplete")
    assert found.decided.observed["unchecked"] == "skill_md"
    assert found.hooked == "unchecked:skill_md"
    assert found.locked == "mismatch"


def test_the_hook_refuses_a_lone_skill_whose_plugin_cannot_be_hashed(tmp_path: Path) -> None:
    item = make_item(tmp_path, "lone")
    lock = lock_of(tmp_path, item)
    notes = item.plugin / "notes.txt"
    notes.write_text("Notes.", encoding="utf-8")
    notes.chmod(0)
    found = ask_all(tmp_path, item, lock)
    assert answer(found.decided) == ("deny", "tree_unhashable")
    assert found.hooked == "unchecked:tree_unhashable"
    assert found.locked == "mismatch"


@pytest.mark.parametrize("shape", ["plugin", "root", "lone"])
def test_a_file_hash_the_policy_forbids_refuses_the_item(tmp_path: Path, shape: str) -> None:
    item = make_item(tmp_path, shape)
    lock = lock_of(tmp_path, item)
    kind, value = hash_of(item, "file")
    indicator = {"kind": kind, "sha256": value}
    make_home(tmp_path / "home", {**DOMAIN_OPT_IN, "forbidden_indicators": [indicator]})
    found = ask_all(tmp_path, item, lock)
    assert answer(found.decided) == ("deny", "revoked")
    assert found.decided.observed["revoked"] == "policy:forbidden"
    assert found.hooked == "policy:forbidden"
    assert found.locked == "mismatch"


def test_a_locked_skill_that_two_plugins_hold_is_judged_over_both(tmp_path: Path) -> None:
    release = tmp_path.resolve() / "release"
    plugins: list[CatalogPlugin] = []
    for folder in ("kit-first", "kit-second"):
        make_skill(release / folder / "skills" / NAME, NAME)
        path = release / folder
        skill = CatalogSkill(NAME, folder, f"{folder}/skills/{NAME}", path / "skills" / NAME)
        entry = CatalogPlugin(folder, f"./{folder}", folder, path, "1.0.0", skills=(skill,))
        plugins.append(entry)
    catalog = Catalog(
        name=ORIGIN, owner="o", root=release, release_id="r" * 12, plugins=tuple(plugins)
    )
    tree = plugins[0].path / "skills" / NAME
    lock_file = locked(tmp_path / "skills.lock", tree, kind="skill", name=NAME)
    home = make_home(tmp_path / "home", DOMAIN_OPT_IN)
    deps = deps_for(tmp_path / "cwd")

    def check() -> str:
        trees = gate_s12.catalog_trees(catalog)
        with gate_s12.open_lock_verifier(
            lock_file, home, deps, trees=trees, catalog=catalog
        ) as verifier:
            return verifier.check(f"skill:{NAME}@{ORIGIN}", strict_folder_hash(tree))

    assert check() == "match"
    revoke_as(tmp_path, "name", "kit-second", "plugin")
    assert check() == "mismatch"
