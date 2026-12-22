"""Native Claude plugin: the registered folder is hashed after the install and must be the gated
tree (S03 D-2 option 1, fail closed).

The registry is parsed from a fixture `installed_plugins.json` by the real `read_installed_plugins`
and the copies are real folders under the temp tree; nothing here starts claude (AT-S03-21 and
K-S03-1/2 stay human-run). The gate is a recording double that allows a tree at its own hash, so
the token carries exactly the hash the copy is compared to.
"""

import json
import shutil
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.skills import write_tree
from yakiire.core.folderhash import folder_hash
from yakiire.install import exitmap
from yakiire.install.adapters.claude import (
    RegisteredPlugin,
    RegistryRead,
    RegistryStatus,
    read_installed_plugins,
)
from yakiire.install.errors import InstallError, install_error
from yakiire.install.gate import CandidateLike, GateOutcome
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.member_gate import MemberCandidate
from yakiire.install.native_gate import (
    NATIVE_REASONS,
    NativePolicy,
    NativeVerdict,
    verify_native,
)
from yakiire.install.roots import Scope
from yakiire.install.seam import OpKind, PlannedOp

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN: Final = "plug"
MARKET: Final = "market"
KEY: Final = f"{PLUGIN}@{MARKET}"
VERSION: Final = "1.0.0"
OTHER_KEY: Final = "other@market"
PLUGIN_FILES: Final = {
    ".claude-plugin/plugin.json": '{"name": "plug"}\n',
    "skills/alpha/SKILL.md": helpers.skill_md("alpha"),
    "skills/beta/SKILL.md": helpers.skill_md("beta"),
}

type Install = tuple[str, Path, str | None]


class AllowGate:
    """An InstallGate that allows every candidate at the hash of its tree."""

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        return GateOutcome("allow", "scanned", scanned_hash=folder_hash(candidate.tree))


def make_token(source: Path) -> GateToken:
    candidate = MemberCandidate("plugin", PLUGIN, MARKET, "domain", source, VERSION, ())
    (token,) = gate_to_tokens(AllowGate(), [candidate])
    return token


def source_tree(tmp_path: Path) -> Path:
    return write_tree(tmp_path / "market" / PLUGIN, PLUGIN_FILES)


def cached_copy(tmp_path: Path, source: Path, version: str = VERSION) -> Path:
    target = tmp_path / "cache" / PLUGIN / version
    shutil.copytree(source, target)
    return target


def native_op(
    tmp_path: Path,
    *,
    op: OpKind = "install",
    scope: Scope = "user",
    version: str | None = VERSION,
    notes: tuple[str, ...] = (),
) -> PlannedOp:
    return PlannedOp(
        op,
        "claude-code",
        "plugin",
        PLUGIN,
        MARKET,
        version,
        "native",
        scope,
        tmp_path,
        plugin=PLUGIN,
        notes=notes,
    )


def registry_of(
    tmp_path: Path,
    installs: list[Install],
    *,
    version: object = 2,
    others: Mapping[str, list[dict[str, str]]] | None = None,
) -> RegistryRead:
    entries = [
        {"scope": scope, "installPath": str(path), "version": found}
        for scope, path, found in installs
    ]
    document = {"version": version, "plugins": {KEY: entries, **(others or {})}}
    path = tmp_path / "claude" / "plugins" / "installed_plugins.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document))
    return read_installed_plugins(path)


def refusal_of(run: Callable[[], object]) -> InstallError:
    with pytest.raises(InstallError) as caught:
        run()
    return caught.value


def assert_refused(error: InstallError, reason: str) -> None:
    assert error.code == "E_SECURITY_GATE"
    assert error.exit_code == exitmap.EXIT_POLICY
    assert error.details["reason"] == reason
    assert reason in NATIVE_REASONS
    assert error.details["plugin"] == PLUGIN


def tree_state(root: Path) -> tuple[tuple[str, int, int], ...]:
    rows = []
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        rows.append((str(path.relative_to(root)), info.st_size, info.st_mtime_ns))
    return tuple(rows)


def tamper(copy: Path) -> None:
    (copy / "skills" / "alpha" / "SKILL.md").write_text(helpers.skill_md("alpha") + "x")


# --- the equal copy is the only way through ----------------------------------------------------


@pytest.mark.parametrize("kind", ["install", "update", "repair"])
def test_an_equal_copy_gives_the_verdict(tmp_path: Path, kind: OpKind) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    registry = registry_of(tmp_path, [("user", copy, VERSION)])
    token = make_token(source)
    verdict = verify_native(native_op(tmp_path, op=kind), token, registry)
    assert verdict == NativeVerdict(copy, folder_hash(copy))
    assert verdict.installed_sha256 == token.source_sha256


@pytest.mark.parametrize(
    "mutate",
    [
        lambda copy: tamper(copy),
        lambda copy: (copy / "skills" / "evil.sh").write_text("echo hi\n"),
        lambda copy: (copy / "skills" / "beta" / "SKILL.md").unlink(),
        lambda copy: (copy / "skills" / "alpha" / "SKILL.md").chmod(0o755),
    ],
    ids=["byte-changed", "file-added", "file-removed", "exec-bit"],
)
def test_a_copy_that_differs_is_a_copy_mismatch(
    tmp_path: Path, mutate: Callable[[Path], object]
) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    token = make_token(source)
    mutate(copy)
    registry = registry_of(tmp_path, [("user", copy, VERSION)])
    error = refusal_of(lambda: verify_native(native_op(tmp_path), token, registry))
    assert_refused(error, "native_copy_mismatch")
    assert error.details["expected"] == token.source_sha256
    assert error.details["observed"] == folder_hash(copy)
    assert error.details["observed"] != error.details["expected"]


def test_the_registry_path_is_used_and_the_installpath_note_is_ignored(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    registry = registry_of(tmp_path, [("user", copy, VERSION)])
    op = native_op(tmp_path, notes=("installPath:/does/not/exist/at/all",))
    verdict = verify_native(op, make_token(source), registry)
    assert verdict.install_path == copy


# --- nothing to check against: unverifiable ------------------------------------------------------


def test_no_entry_for_the_plugin_is_unverifiable(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    elsewhere = [{"scope": "user", "installPath": str(copy), "version": VERSION}]
    registry = registry_of(tmp_path, [], others={OTHER_KEY: elsewhere})
    error = refusal_of(lambda: verify_native(native_op(tmp_path), make_token(source), registry))
    assert_refused(error, "native_unverifiable")


@pytest.mark.parametrize("status", ["absent", "unknown_version", "unreadable"])
def test_a_registry_that_is_not_ok_is_unverifiable_even_with_a_good_entry(
    tmp_path: Path, status: RegistryStatus
) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    entry = RegisteredPlugin(KEY, PLUGIN, MARKET, "user", copy, VERSION)
    registry = RegistryRead((entry,), status)
    error = refusal_of(lambda: verify_native(native_op(tmp_path), make_token(source), registry))
    assert_refused(error, "native_unverifiable")
    assert error.details["observed"] == f"registry:{status}"


@pytest.mark.parametrize("case", ["newer", "broken", "absent"])
def test_a_registry_file_that_is_newer_or_broken_or_missing_is_unverifiable(
    tmp_path: Path, case: str
) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    if case == "newer":
        registry = registry_of(tmp_path, [("user", copy, VERSION)], version=3)
    elif case == "broken":
        broken = tmp_path / "broken" / "installed_plugins.json"
        broken.parent.mkdir()
        broken.write_text("{not json")
        registry = read_installed_plugins(broken)
    else:
        registry = read_installed_plugins(tmp_path / "absent" / "installed_plugins.json")
    assert registry.status != "ok"
    error = refusal_of(lambda: verify_native(native_op(tmp_path), make_token(source), registry))
    assert_refused(error, "native_unverifiable")


def test_a_missing_registered_folder_is_unverifiable(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    registry = registry_of(tmp_path, [("user", tmp_path / "cache" / "gone", VERSION)])
    error = refusal_of(lambda: verify_native(native_op(tmp_path), make_token(source), registry))
    assert_refused(error, "native_unverifiable")
    assert error.details["observed"] == "path:unreadable"


def test_a_symlink_as_the_registered_folder_is_unverifiable(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    link = tmp_path / "cache" / "link"
    link.symlink_to(copy, target_is_directory=True)
    registry = registry_of(tmp_path, [("user", link, VERSION)])
    error = refusal_of(lambda: verify_native(native_op(tmp_path), make_token(source), registry))
    assert_refused(error, "native_unverifiable")
    assert error.details["observed"] == "path:symlink"


def test_a_file_as_the_registered_folder_is_unverifiable(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    plain = tmp_path / "cache" / "plain-file"
    plain.parent.mkdir(parents=True)
    plain.write_text("not a folder\n")
    registry = registry_of(tmp_path, [("user", plain, VERSION)])
    error = refusal_of(lambda: verify_native(native_op(tmp_path), make_token(source), registry))
    assert_refused(error, "native_unverifiable")
    assert error.details["observed"] == "path:not_a_directory"


def test_an_oversize_registered_folder_is_unverifiable(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    helpers.sparse_file(copy / "payload.bin", helpers.MAX_FILE + 1)
    registry = registry_of(tmp_path, [("user", copy, VERSION)])
    error = refusal_of(lambda: verify_native(native_op(tmp_path), make_token(source), registry))
    assert_refused(error, "native_unverifiable")
    assert error.details["observed"] == "path:unhashable"


@pytest.mark.parametrize(
    "failure",
    [OSError("disk gone"), install_error("E_SYMLINK_IN_SKILL", "a link in the copy")],
    ids=["os-error", "install-error"],
)
def test_a_hasher_that_fails_is_unverifiable(tmp_path: Path, failure: Exception) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    registry = registry_of(tmp_path, [("user", copy, VERSION)])

    def failing(_: Path) -> str:
        raise failure

    error = refusal_of(
        lambda: verify_native(native_op(tmp_path), make_token(source), registry, failing)
    )
    assert_refused(error, "native_unverifiable")


def test_a_hostile_install_path_is_shown_without_terminal_escapes(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    registry = registry_of(tmp_path, [("user", tmp_path / "cache" / "bad\x1b[31m", VERSION)])
    error = refusal_of(lambda: verify_native(native_op(tmp_path), make_token(source), registry))
    assert "\x1b" not in str(error)
    assert_refused(error, "native_unverifiable")


# --- the scope of the op picks the entry ---------------------------------------------------------


def test_the_entry_of_the_scope_of_the_op_is_the_one_hashed(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    user_copy = cached_copy(tmp_path, source, "user")
    project_copy = cached_copy(tmp_path, source, "project")
    tamper(user_copy)
    registry = registry_of(
        tmp_path, [("user", user_copy, VERSION), ("local", project_copy, VERSION)]
    )
    token = make_token(source)
    verdict = verify_native(native_op(tmp_path, scope="project"), token, registry)
    assert verdict.install_path == project_copy
    error = refusal_of(lambda: verify_native(native_op(tmp_path, scope="user"), token, registry))
    assert_refused(error, "native_copy_mismatch")


def test_a_user_scope_copy_never_verifies_a_project_install(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    registry = registry_of(tmp_path, [("user", copy, VERSION)])
    error = refusal_of(
        lambda: verify_native(native_op(tmp_path, scope="project"), make_token(source), registry)
    )
    assert_refused(error, "native_unverifiable")
    assert error.details["observed"] == "registry:no_entry"


# --- several entries of one scope -----------------------------------------------------------------


@pytest.mark.parametrize("version", ["1.0.0", None])
def test_two_entries_in_different_folders_are_ambiguous(
    tmp_path: Path, version: str | None
) -> None:
    source = source_tree(tmp_path)
    older = cached_copy(tmp_path, source, "0.9.0")
    newer = cached_copy(tmp_path, source, "1.1.0")
    registry = registry_of(tmp_path, [("local", older, "0.9.0"), ("local", newer, "1.1.0")])
    op = native_op(tmp_path, scope="project", version=version)
    error = refusal_of(lambda: verify_native(op, make_token(source), registry))
    assert_refused(error, "native_ambiguous")


def test_two_entries_of_the_op_version_in_different_folders_stay_ambiguous(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    first = cached_copy(tmp_path, source, "a")
    second = cached_copy(tmp_path, source, "b")
    registry = registry_of(tmp_path, [("local", first, VERSION), ("local", second, VERSION)])
    op = native_op(tmp_path, scope="project")
    error = refusal_of(lambda: verify_native(op, make_token(source), registry))
    assert_refused(error, "native_ambiguous")


def test_the_version_of_the_op_picks_one_of_several_entries(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    older = cached_copy(tmp_path, source, "0.9.0")
    tamper(older)
    wanted = cached_copy(tmp_path, source, VERSION)
    registry = registry_of(tmp_path, [("local", older, "0.9.0"), ("local", wanted, VERSION)])
    verdict = verify_native(native_op(tmp_path, scope="project"), make_token(source), registry)
    assert verdict.install_path == wanted


def test_entries_in_one_folder_collapse_to_one(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    registry = registry_of(tmp_path, [("user", copy, VERSION), ("user", copy, "0.9.0")])
    verdict = verify_native(native_op(tmp_path), make_token(source), registry)
    assert verdict.install_path == copy


# --- policy and wrong use ---


def test_policy_refuse_refuses_a_perfect_copy_before_any_hash(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    registry = registry_of(tmp_path, [("user", copy, VERSION)])
    hashed: list[Path] = []

    def counting(path: Path) -> str:
        hashed.append(path)
        return folder_hash(path)

    policy: NativePolicy = "refuse"
    error = refusal_of(
        lambda: verify_native(
            native_op(tmp_path), make_token(source), registry, counting, policy=policy
        )
    )
    assert_refused(error, "native_installs_refused")
    assert hashed == []


@pytest.mark.parametrize("kind", ["remove", "noop", "skip"])
def test_an_op_that_installs_nothing_is_a_caller_bug(tmp_path: Path, kind: OpKind) -> None:
    source = source_tree(tmp_path)
    registry = registry_of(tmp_path, [])
    with pytest.raises(ValueError, match="native install, update or repair"):
        verify_native(native_op(tmp_path, op=kind), make_token(source), registry)


def test_a_skills_dir_op_is_a_caller_bug(tmp_path: Path) -> None:
    source = source_tree(tmp_path)
    registry = registry_of(tmp_path, [])
    flattened = PlannedOp(
        "install", "claude-code", "plugin", PLUGIN, MARKET, VERSION, "skills-dir", "user", tmp_path
    )
    with pytest.raises(ValueError, match="native install, update or repair"):
        verify_native(flattened, make_token(source), registry)


def test_the_reasons_are_the_four_of_the_spec() -> None:
    assert set(NATIVE_REASONS) == {
        "native_unverifiable",
        "native_copy_mismatch",
        "native_installs_refused",
        "native_ambiguous",
    }
    assert len(NATIVE_REASONS) == len(set(NATIVE_REASONS))


# --- read-only ---


def test_verifying_writes_nothing_on_success_or_refusal(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    source = source_tree(tmp_path)
    copy = cached_copy(tmp_path, source)
    registry = registry_of(tmp_path, [("user", copy, VERSION)])
    token = make_token(source)
    before, audited = tree_state(tmp_path), write_audit.writes()
    verify_native(native_op(tmp_path), token, registry)
    refusal_of(lambda: verify_native(native_op(tmp_path, scope="project"), token, registry))
    refusal_of(
        lambda: verify_native(native_op(tmp_path), token, registry, policy="refuse"),
    )
    assert tree_state(tmp_path) == before
    assert write_audit.writes() == audited
