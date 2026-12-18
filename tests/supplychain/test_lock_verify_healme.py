"""S12 step 6: the `healme` golden of S12 6.4, with the verified pins of OD-W2-7.

The fixture is built here from its parts (S03 AT-S03-24). The lock holds the hash of the tree as
published (`source_sha256`), the directory an agent reads (the overlay `agents/openai.yaml` added,
`yakiire-evals/` dropped) hashes to another value, and a verifier that compared the disk with the
lock's `folder_hash` would call this clean install drift. The pins come from
`tests/contracts/w2_pins.py`; the spec literals that do not reproduce are not used.
"""

from pathlib import Path
from typing import TYPE_CHECKING, Any

from tests.contracts.w2_pins import (
    HEALME_EDITED_SHA256,
    HEALME_INSTALLED_SHA256,
    HEALME_SOURCE_SHA256,
)
from tests.supplychain.lock_support import HEX_A, FakeRevocations, basic_entry, lock_of, make_tree

if TYPE_CHECKING:
    from yakiire.supplychain.lockfile import Lockfile
    from yakiire.supplychain.resolver import FixtureResolver
    from yakiire.supplychain.verify import VerifyReport

KEY = "skill:healme@acme"
SKILL_MD = "---\nname: healme\ndescription: d\ndisable-model-invocation: true\n---\nhello\n"
EDITED_SKILL_MD = "---\nname: healme\ndescription: d\n---\nedited\n"
OVERLAY = "policy:\n  allow_implicit_invocation: false\n"


def _build(tmp_path: Path) -> tuple[Path, Path]:
    source = make_tree(
        tmp_path / "source", {"SKILL.md": SKILL_MD, "yakiire-evals/c1/case.yaml": "x\n"}
    )
    installed = make_tree(
        tmp_path / "installed", {"SKILL.md": SKILL_MD, "agents/openai.yaml": OVERLAY}
    )
    return source, installed


def _lock(folder_hash: str) -> "Lockfile":
    return lock_of(basic_entry(name="healme", origin="acme", folder_hash=folder_hash))


def _resolver(installed: Path) -> "FixtureResolver":
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    row = ResolvedTree(
        path=installed,
        skill=None,
        source_sha256=HEALME_SOURCE_SHA256,
        installed_sha256=HEALME_INSTALLED_SHA256,
    )
    return FixtureResolver({KEY: [row]})


def _verify(lock: "Lockfile", resolver: "FixtureResolver") -> "VerifyReport":
    from yakiire.supplychain.policy import Policy
    from yakiire.supplychain.verify import verify_lock

    arguments: dict[str, Any] = {"revocations": FakeRevocations(), "ruleset_version": "1.0.0"}
    return verify_lock(lock, resolver, Policy(), **arguments)


def _seen(report: "VerifyReport") -> list[tuple[str, str | None]]:
    return [(f.status, f.reason) for f in report.findings]


def test_the_fixture_hashes_to_the_pins(tmp_path: Path) -> None:
    from yakiire.core.folderhash import folder_hash

    source, installed = _build(tmp_path)
    assert folder_hash(source) == HEALME_SOURCE_SHA256
    assert folder_hash(installed) == HEALME_INSTALLED_SHA256
    assert len({HEALME_SOURCE_SHA256, HEALME_INSTALLED_SHA256, HEALME_EDITED_SHA256}) == 3


def test_a_clean_install_is_ok_although_the_disk_differs_from_the_lock_hash(
    tmp_path: Path,
) -> None:
    _source, installed = _build(tmp_path)
    report = _verify(_lock(HEALME_SOURCE_SHA256), _resolver(installed))
    assert _seen(report) == [("ok", None)]
    assert report.exit_code(frozen=True) == 0


def test_an_edited_skill_md_is_drift_installed_modified_and_hashes_to_the_pin(
    tmp_path: Path,
) -> None:
    from yakiire.core.folderhash import folder_hash

    _source, installed = _build(tmp_path)
    (installed / "SKILL.md").write_text(EDITED_SKILL_MD, encoding="utf-8")
    assert folder_hash(installed) == HEALME_EDITED_SHA256
    report = _verify(_lock(HEALME_SOURCE_SHA256), _resolver(installed))
    assert _seen(report) == [("drift", "installed_modified")]
    assert report.exit_code(frozen=True) == 1


def test_a_lock_holding_the_installed_hash_is_drift_source_changed(tmp_path: Path) -> None:
    _source, installed = _build(tmp_path)
    report = _verify(_lock(HEALME_INSTALLED_SHA256), _resolver(installed))
    assert _seen(report) == [("drift", "source_changed")]


def test_a_lock_holding_any_other_value_is_drift_source_changed(tmp_path: Path) -> None:
    _source, installed = _build(tmp_path)
    report = _verify(_lock(HEX_A), _resolver(installed))
    assert _seen(report) == [("drift", "source_changed")]
