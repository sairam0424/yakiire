"""A `remove` row withdraws the approvals of that name at the same folder hash.

`Ledger.approvals_for` leaves out an approval that a later removal of its name and hash follows,
whatever kind, origin or tier the removal names, and it verifies a removal row as it verifies an
approving row. An approval is keyed by hash and tier, so another name approved with the same hash
keeps its own.
"""

import errno
import json
from pathlib import Path
from typing import TYPE_CHECKING, Final

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    Store,
    edit_column,
    make_store,
    mirror_lines,
    open_ledger,
)
from tests.supplychain.lock_write_support import Session, skill_entry

if TYPE_CHECKING:
    from yakiire.supplychain.ledger import Ledger, LedgerEvent

SUBJECT: Final = "skill:basic@local"
OTHER: Final = "skill:other@local"
OTHER_HASH: Final = "c" * 64
MARKET: Final = "skill:basic@yakiire-marketplace"
PLUGIN_MARKET: Final = "plugin:basic@yakiire-marketplace"
GIT_PORT: Final = "skill:basic@git:github.com:443/acme/skills"


def approve(
    ledger: "Ledger", subject: str = SUBJECT, folder_hash: str = BASIC, tier: str = "domain"
) -> "LedgerEvent":
    return ledger.append(
        "approve", subject, folder_hash=folder_hash, tier=tier, actor="alice", detail={}
    )


def remove(
    ledger: "Ledger", subject: str = SUBJECT, folder_hash: str = BASIC, tier: str | None = None
) -> "LedgerEvent":
    return ledger.append(
        "remove", subject, folder_hash=folder_hash, tier=tier, actor="alice", detail={}
    )


def approved(ledger: "Ledger", folder_hash: str = BASIC) -> "tuple[LedgerEvent, ...]":
    return ledger.approvals_for(folder_hash, "domain")


def approved_then_removed(tmp_path: Path) -> "tuple[Store, Ledger, LedgerEvent]":
    store = make_store(tmp_path)
    ledger = open_ledger(store)
    approve(ledger)
    return store, ledger, remove(ledger)


@pytest.mark.parametrize("tier", [None, "domain", "external"])
def test_a_later_removal_withdraws_the_approval_whatever_tier_it_names(
    tmp_path: Path, tier: str | None
) -> None:
    ledger = open_ledger(make_store(tmp_path))
    approve(ledger)
    remove(ledger, tier=tier)
    assert approved(ledger) == ()


def test_an_approval_written_after_the_removal_stands(tmp_path: Path) -> None:
    _store, ledger, _removal = approved_then_removed(tmp_path)
    again = approve(ledger)
    assert approved(ledger) == (again,)


def test_another_subject_with_the_same_hash_keeps_its_approval(tmp_path: Path) -> None:
    ledger = open_ledger(make_store(tmp_path))
    first = approve(ledger)
    approve(ledger, OTHER)
    remove(ledger, OTHER)
    assert approved(ledger) == (first,)


@pytest.mark.parametrize(
    ("approval", "removal"),
    [
        (SUBJECT, MARKET),
        (MARKET, SUBJECT),
        (GIT_PORT, SUBJECT),
        (SUBJECT, GIT_PORT),
        (SUBJECT, "plugin:basic@local"),
        (SUBJECT, PLUGIN_MARKET),
        (PLUGIN_MARKET, SUBJECT),
    ],
)
def test_a_removal_withdraws_the_approval_of_that_name_from_any_kind_and_origin(
    tmp_path: Path, approval: str, removal: str
) -> None:
    ledger = open_ledger(make_store(tmp_path))
    approve(ledger, approval)
    remove(ledger, removal)
    assert approved(ledger) == ()


def test_one_removal_withdraws_the_approvals_of_every_origin_of_the_name(tmp_path: Path) -> None:
    ledger = open_ledger(make_store(tmp_path))
    approve(ledger)
    approve(ledger, GIT_PORT)
    other = approve(ledger, OTHER)
    remove(ledger, MARKET)
    assert approved(ledger) == (other,)


@pytest.mark.parametrize(
    "removal",
    [
        "plugin:basicx@local",
        "skill:basicx@local",
        "skill:basic:x@local",
        "skill:basic@x@local",
        "skill:basic",
        "basic@local",
        "basic",
        "skill:other@git:github.com/basic/basic",
    ],
)
def test_a_removal_of_another_subject_leaves_the_approval(tmp_path: Path, removal: str) -> None:
    ledger = open_ledger(make_store(tmp_path))
    first = approve(ledger)
    remove(ledger, removal)
    assert approved(ledger) == (first,)


@pytest.mark.parametrize(
    "key", ["skill:basic@x@local", "skill:basic:x@local", "skill:basic", "basic"]
)
def test_a_key_outside_the_lock_grammar_is_withdrawn_by_that_exact_key_only(
    tmp_path: Path, key: str
) -> None:
    ledger = open_ledger(make_store(tmp_path))
    first = approve(ledger, key)
    remove(ledger)
    assert approved(ledger) == (first,)
    remove(ledger, key)
    assert approved(ledger) == ()


def test_a_removal_at_one_hash_leaves_the_approval_of_another_hash(tmp_path: Path) -> None:
    ledger = open_ledger(make_store(tmp_path))
    approve(ledger)
    other = approve(ledger, folder_hash=OTHER_HASH)
    remove(ledger)
    assert approved(ledger) == ()
    assert approved(ledger, OTHER_HASH) == (other,)


@pytest.mark.parametrize(
    ("column", "value"),
    [("event", "verify"), ("folder_hash", OTHER_HASH), ("subject_key", OTHER), ("actor", "eve")],
)
def test_an_edited_removal_row_is_refused(tmp_path: Path, column: str, value: str) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store, ledger, removal = approved_then_removed(tmp_path)
    edit_column(store.conn, removal.id, column, value)
    with pytest.raises(LedgerTampered, match=f"hash_mismatch at {removal.id}"):
        approved(ledger)


def test_a_dropped_removal_row_is_refused_while_the_mirror_names_it(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store, ledger, removal = approved_then_removed(tmp_path)
    store.conn.execute("DELETE FROM sec_ledger WHERE id = ?", (removal.id,))
    store.conn.commit()
    assert json.loads(mirror_lines(store.mirror)[-1])["id"] == removal.id
    with pytest.raises(LedgerTampered, match=f"mirror_extra at {removal.id}"):
        approved(ledger)


def test_a_removal_with_no_mirror_line_is_refused_until_the_next_append_writes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain import ledger as module
    from yakiire.supplychain.errors import LedgerTampered, StoreError

    ledger = open_ledger(make_store(tmp_path))
    approve(ledger)

    def failing(fd: int, data: bytes) -> None:
        raise OSError(errno.ENOSPC, "disk full")

    with monkeypatch.context() as patch:
        patch.setattr(module, "_write_mirror", failing)
        with pytest.raises(StoreError):
            remove(ledger)
    with pytest.raises(LedgerTampered, match="mirror_truncated"):
        approved(ledger)
    ledger.append("scan", OTHER, folder_hash=None, tier=None, actor="alice", detail={})
    assert approved(ledger) == ()


def test_lock_remove_withdraws_the_approval_that_lock_approve_wrote(tmp_path: Path) -> None:
    skill, entry = skill_entry(tmp_path, "external")
    session = Session(tmp_path, entries=(entry,))
    assert session.approve(key=entry.key, hash_hex=entry.folder_hash).exit_code == 0
    before = json.loads(session.invoke("check", str(skill), "--json").stdout)
    assert (before["decision"], before["reason"]) == ("allow", "approved_exact_hash")
    assert session.invoke("remove", entry.key).exit_code == 0
    after = json.loads(session.invoke("check", str(skill), "--json").stdout)
    assert (after["decision"], after["reason"]) == ("ask", "external_source_tofu")
