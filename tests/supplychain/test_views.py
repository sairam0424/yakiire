"""S12 step 2: the views the install gate depends on, and the record a revocation match gives.

`yakiire.supplychain.views` holds the Protocols `RevocationView` and `ApprovalSource` (with the
`LedgerEventView` they return) and the frozen `RevocationHit`, so that the gate (step 4) and the
revocation store and ledger (steps 5 and 9) depend on this module only. What is pinned:

- `RevocationView.is_revoked` takes every argument by keyword and none has a default, so a caller
  that leaves one out has a type error (design review S12G-6); it carries `file_sha256s` and
  `asset_kind`; `feed_age_hours` is a read-only property that may be None, which is how "no feed
  seen" is told apart from a fresh one (S12G-5);
- `ApprovalSource.approvals_for(folder_hash, tier_class)` returns a tuple of ledger events;
  `LedgerEventView` has the ten fields of one ledger line;
- `RevocationHit` is a frozen, hashable value; the kinds are the five of the `sec_revocation` table;
- a plain class with the members satisfies the three Protocols for the type checker;
- the module imports only the standard library.

The module is imported inside the test bodies, so that each test fails on its own while it is
absent.
"""

import ast
import dataclasses
import importlib
import inspect
import sys
import typing
from collections.abc import Collection, Mapping
from pathlib import Path
from types import GenericAlias, ModuleType
from typing import Any, Final

import pytest

MODULE: Final = "yakiire.supplychain.views"
KINDS: Final = ("skill_sha256", "file_sha256", "name", "publisher", "signer")
IS_REVOKED_ARGUMENTS: Final = (
    "skill_sha256",
    "file_sha256s",
    "name",
    "asset_kind",
    "origin",
    "identity",
)
EVENT_FIELDS: Final = (
    "id",
    "ts",
    "event",
    "subject_key",
    "folder_hash",
    "tier",
    "actor",
    "detail",
    "prev_hash",
    "hash",
)
HIT_FIELDS: Final = ("kind", "value", "asset_kind", "source", "reason", "reference")


def _views() -> ModuleType:
    return importlib.import_module(MODULE)


def _hit(**changes: str | None) -> Any:
    fields: dict[str, str | None] = {
        "kind": "skill_sha256",
        "value": "a" * 64,
        "asset_kind": None,
        "source": "local",
        "reason": "withdrawn by the publisher",
        "reference": None,
    }
    return _views().RevocationHit(**{**fields, **changes})


def test_the_revocation_kinds_are_the_five_of_the_sec_revocation_table() -> None:
    assert _views().REVOCATION_KINDS == KINDS


def test_a_revocation_hit_has_the_six_fields_and_is_a_frozen_value() -> None:
    hit_class = _views().RevocationHit
    assert [field.name for field in dataclasses.fields(hit_class)] == list(HIT_FIELDS)
    hit = _hit()
    with pytest.raises(dataclasses.FrozenInstanceError):
        hit.value = "b" * 64
    assert hit == _hit()
    assert hash(hit) == hash(_hit())
    assert hit != _hit(value="b" * 64)


def test_is_revoked_takes_every_argument_by_keyword_and_none_has_a_default() -> None:
    parameters = inspect.signature(_views().RevocationView.is_revoked).parameters
    named = [name for name in parameters if name != "self"]
    assert named == list(IS_REVOKED_ARGUMENTS)
    for name in named:
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY, name
        assert parameters[name].default is inspect.Parameter.empty, name


def test_is_revoked_gives_a_hit_or_none() -> None:
    hints = typing.get_type_hints(_views().RevocationView.is_revoked)
    assert hints["return"] == _views().RevocationHit | None
    assert hints["file_sha256s"] == Collection[str]


def test_the_feed_age_is_a_read_only_property_that_may_be_none() -> None:
    prop = vars(_views().RevocationView)["feed_age_hours"]
    assert isinstance(prop, property)
    assert prop.fset is None
    assert typing.get_type_hints(prop.fget)["return"] == float | None


def test_the_ledger_event_view_has_the_ten_fields_of_one_ledger_line() -> None:
    view = _views().LedgerEventView
    properties = [name for name, value in vars(view).items() if isinstance(value, property)]
    assert properties == list(EVENT_FIELDS)
    assert all(vars(view)[name].fset is None for name in properties)


def test_approvals_for_takes_the_hash_and_the_tier_class_and_gives_a_tuple_of_events() -> None:
    source = _views().ApprovalSource
    parameters = inspect.signature(source.approvals_for).parameters
    assert [name for name in parameters if name != "self"] == ["folder_hash", "tier_class"]
    hints = typing.get_type_hints(source.approvals_for)
    assert hints["return"] == GenericAlias(tuple, (_views().LedgerEventView, ...))


def test_a_plain_class_with_the_members_satisfies_the_three_views() -> None:
    from yakiire.supplychain.views import (
        ApprovalSource,
        LedgerEventView,
        RevocationHit,
        RevocationView,
    )

    @dataclasses.dataclass(frozen=True)
    class Event:
        id: str
        ts: str
        event: str
        subject_key: str
        folder_hash: str | None
        tier: str | None
        actor: str
        detail: Mapping[str, object]
        prev_hash: str
        hash: str

    event = Event(
        "01",
        "2026-12-16T00:00:00Z",
        "approve",
        "skill:x@y",
        "f" * 64,
        "core",
        "me",
        {},
        "0" * 64,
        "1" * 64,
    )

    class Store:
        @property
        def feed_age_hours(self) -> float | None:
            return None

        def is_revoked(
            self,
            *,
            skill_sha256: str | None,
            file_sha256s: Collection[str],
            name: str | None,
            asset_kind: str | None,
            origin: str | None,
            identity: str | None,
        ) -> RevocationHit | None:
            return None

        def approvals_for(self, folder_hash: str, tier_class: str) -> tuple[Event, ...]:
            return (event,)

    store = Store()
    revocations: RevocationView = store
    approvals: ApprovalSource = store
    seen: LedgerEventView = event
    assert revocations.feed_age_hours is None
    assert approvals.approvals_for("f" * 64, "core") == (seen,)
    for member in ("feed_age_hours", "is_revoked"):
        assert hasattr(Store, member)
    assert hasattr(Store, "approvals_for")


def test_the_module_imports_only_the_standard_library() -> None:
    module = _views()
    assert module.__file__ is not None
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    roots: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            roots.append(node.module or "")
    assert roots != []
    assert all(root.split(".")[0] in sys.stdlib_module_names for root in roots), roots
