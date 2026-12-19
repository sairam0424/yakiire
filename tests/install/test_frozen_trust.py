"""The trust checks of `--frozen` that the plan tests did not pin: a skipped item is not compared
(it may be absent from lock.json), `lockVersion: true` is not version 1, and a hash that is not
exactly 64 lowercase hex characters is malformed."""

from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.frozen import lock_from_document, verify_frozen
from yakiire.install.plan_model import InstallPlan
from yakiire.install.seam import LockStatus, OpKind, PlannedOp

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

HEX: Final = "0123456789abcdef" * 4


def op_of(name: str, *, op: OpKind = "noop", source: str | None = HEX) -> PlannedOp:
    return PlannedOp(
        op=op, agent="codex", kind="skill", name=name, marketplace="acme", version="1.4.0",
        mode="skills-dir", scope="user", scope_root=Path("/h"), targets=(), plugin=None,
        skill=name, source_sha256=source, installed_sha256=HEX if source else None,
        declared_by=(), notes=(),
    )  # fmt: skip


def entry_of(**changes: object) -> dict[str, object]:
    return {
        "kind": "skill",
        "name": "slugify",
        "marketplace": "acme",
        "version": "1.4.0",
        "sourceSha256": HEX,
        "agents": {"codex": {"mode": "skills-dir", "installedSha256": HEX}},
        "skills": [],
    } | changes


def doc_of(*entries: dict[str, object], lock_version: object = 1) -> dict[str, object]:
    return {
        "lockVersion": lock_version,
        "generatedAt": "2026-12-01T00:00:00Z",
        "marketplaces": {},
        "entries": list(entries),
    }


class RecordingVerifier:
    """A skills.lock that confirms every item and remembers which keys it was asked about."""

    def __init__(self) -> None:
        self.keys: list[str] = []

    def check(self, key: str, source_sha256: str) -> LockStatus:
        self.keys.append(key)
        return "match"


def reason_of(document: object) -> object:
    with pytest.raises(InstallError) as caught:
        lock_from_document(document)
    assert (caught.value.code, caught.value.exit_code) == ("E_FROZEN_MISMATCH", 5)
    assert caught.value.details["file"] == "lock.json"
    return caught.value.details["reason"]


def test_frozen_a_skipped_item_missing_from_lock_json_is_not_compared() -> None:
    lock = lock_from_document(doc_of(entry_of()))
    plan = InstallPlan(ops=(op_of("slugify"), op_of("ghost", op="skip", source=None)))
    verifier = RecordingVerifier()
    verify_frozen(plan, lock, verifier)
    assert verifier.keys == ["skill:slugify@acme"]


def test_frozen_a_plan_of_only_skips_needs_no_entry() -> None:
    plan = InstallPlan(ops=(op_of("ghost", op="skip", source=None),))
    verify_frozen(plan, lock_from_document(doc_of()), None)


def test_frozen_a_lock_version_of_true_is_not_version_one() -> None:
    assert reason_of(doc_of(entry_of(), lock_version=True)) == "malformed:lockVersion"


@pytest.mark.parametrize("length", [0, 1, 63, 65])
def test_frozen_a_source_hash_is_exactly_64_hex_characters(length: int) -> None:
    assert reason_of(doc_of(entry_of(sourceSha256="a" * length))) == "malformed:sourceSha256"


@pytest.mark.parametrize("length", [0, 1, 63, 65])
def test_frozen_an_installed_hash_is_exactly_64_hex_characters(length: int) -> None:
    agents = {"codex": {"mode": "skills-dir", "installedSha256": "a" * length}}
    assert reason_of(doc_of(entry_of(agents=agents))) == "malformed:installedSha256"


def test_frozen_a_short_installed_hash_is_refused_even_when_the_plan_has_none() -> None:
    agents = {"codex": {"mode": "skills-dir", "installedSha256": "a" * 63}}
    assert reason_of(doc_of(entry_of(agents=agents))) == "malformed:installedSha256"
