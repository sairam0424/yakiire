"""S12 step 9, `is_revoked` and the `RevocationView` over the store (S12 5.10, S12G-6, D-X-8).

The five kinds match in the order skill hash, file hash, name (with its `asset_kind`), publisher,
signer; withdrawn entries never match; an installed asset is tested under both of its hashes; a
store that cannot be read raises `StoreError` and never means "none revoked"; no revocation
argument has a default, so that leaving one out is a type error.
"""

import inspect
from pathlib import Path
from typing import Any

import pytest

from tests.supplychain.store_support import (
    BASIC,
    FILE_SHA,
    SAN,
    T0,
    all_kinds,
    apply_feed,
    entry_dict,
    feed_text,
    hash_of,
    open_home,
    probe,
    skill_entry,
)
from yakiire.core.clock import FixedClock


def test_each_kind_matches_and_names_what_matched(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(entries=all_kinds()))

    skill = probe(conn, skill=BASIC)
    file = probe(conn, files={hash_of("clean"), FILE_SHA})
    name = probe(conn, name="free-money", asset_kind="skill")
    publisher = probe(conn, origin="evil-market")
    signer = probe(conn, identity=SAN)

    assert skill is not None
    assert (skill.kind, skill.value, skill.source, skill.reason) == (
        "skill_sha256",
        BASIC,
        "marketplace",
        "bad",
    )
    assert file is not None
    assert (file.kind, file.value) == ("file_sha256", FILE_SHA)
    assert name is not None
    assert (name.kind, name.value, name.asset_kind) == ("name", "free-money", "skill")
    assert publisher is not None
    assert (publisher.kind, publisher.value) == ("publisher", "evil-market")
    assert signer is not None
    assert (signer.kind, signer.value) == ("signer", SAN)


def test_nothing_matches_nothing(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(entries=all_kinds()))

    assert probe(conn) is None
    assert probe(conn, skill=hash_of("clean"), files={hash_of("c2")}, name="fine") is None
    assert probe(conn, skill=BASIC.upper()) is None


def test_a_name_needs_the_same_asset_kind(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(entries=all_kinds()))

    assert probe(conn, name="free-money", asset_kind="plugin") is None
    assert probe(conn, name="free-money", asset_kind=None) is None
    assert probe(conn, name=None, asset_kind="skill") is None


@pytest.mark.parametrize(
    ("kwargs", "kind"),
    [
        ({"skill": BASIC, "name": "free-money", "asset_kind": "skill"}, "skill_sha256"),
        ({"files": {FILE_SHA}, "name": "free-money", "asset_kind": "skill"}, "file_sha256"),
        ({"skill": BASIC, "files": {FILE_SHA}}, "skill_sha256"),
        ({"name": "free-money", "asset_kind": "skill", "origin": "evil-market"}, "name"),
        ({"origin": "evil-market", "identity": SAN}, "publisher"),
    ],
)
def test_the_first_kind_in_order_is_the_one_reported(
    tmp_path: Path, kwargs: dict[str, Any], kind: str
) -> None:
    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(entries=all_kinds()))

    hit = probe(conn, **kwargs)

    assert hit is not None
    assert hit.kind == kind


def test_a_withdrawn_entry_never_matches(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    withdrawn = [
        skill_entry(status="withdrawn"),
        entry_dict("publisher", {"origin": "evil-market"}, id="p-1", status="withdrawn"),
    ]
    apply_feed(conn, feed_text(entries=withdrawn))

    assert probe(conn, skill=BASIC, origin="evil-market") is None


def test_an_installed_asset_is_tested_under_both_of_its_hashes(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(entries=[skill_entry()]))
    on_disk = hash_of("installed with an overlay")

    assert probe(conn, skill=on_disk) is None
    both = probe(conn, skill=(on_disk, BASIC))
    assert both is not None
    assert both.value == BASIC
    assert probe(conn, skill={BASIC, on_disk}) is not None
    assert probe(conn, skill=[on_disk, hash_of("x")]) is None


def test_many_file_hashes_are_all_looked_at(tmp_path: Path) -> None:
    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(entries=all_kinds()))
    files = {hash_of(f"file {index}") for index in range(1500)} | {FILE_SHA}

    hit = probe(conn, files=files)

    assert hit is not None
    assert hit.value == FILE_SHA


def test_a_local_revocation_outranks_the_same_value_from_a_feed(tmp_path: Path) -> None:
    from yakiire.supplychain.revocation import add_local_revocation

    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(entries=[skill_entry()]))
    add_local_revocation(
        conn,
        kind="skill_sha256",
        value=BASIC,
        asset_kind=None,
        reason="mine",
        reference=None,
        now_ms=T0,
    )

    hit = probe(conn, skill=BASIC)

    assert hit is not None
    assert (hit.source, hit.reason) == ("local", "mine")


def test_the_view_over_the_store_answers_like_the_function(tmp_path: Path) -> None:
    from yakiire.supplychain.revocation import StoreRevocations

    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(entries=all_kinds()))
    view = StoreRevocations(conn, FixedClock(T0))

    hit = view.is_revoked(
        skill_sha256=None,
        file_sha256s=[FILE_SHA],
        name=None,
        asset_kind=None,
        origin=None,
        identity=None,
    )

    assert hit is not None
    assert hit.kind == "file_sha256"
    assert view.feed_age_hours == pytest.approx(1.0)


def test_a_store_that_cannot_be_read_raises_and_never_means_none_revoked(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import StoreError
    from yakiire.supplychain.revocation import StoreRevocations

    conn = open_home(tmp_path)
    view = StoreRevocations(conn, FixedClock(T0))
    conn.execute("DROP TABLE sec_revocation")
    conn.commit()

    with pytest.raises(StoreError):
        probe(conn, skill=BASIC)
    with pytest.raises(StoreError):
        view.is_revoked(
            skill_sha256=BASIC,
            file_sha256s=(),
            name=None,
            asset_kind=None,
            origin=None,
            identity=None,
        )
    conn.close()
    with pytest.raises(StoreError):
        probe(conn, skill=BASIC)
    with pytest.raises(StoreError):
        _ = view.feed_age_hours


def test_no_revocation_argument_has_a_default() -> None:
    from yakiire.supplychain.revocation import StoreRevocations, is_revoked

    for function in (is_revoked, StoreRevocations.is_revoked):
        required = [
            name
            for name, parameter in inspect.signature(function).parameters.items()
            if name not in ("conn", "self")
        ]
        assert required == [
            "skill_sha256",
            "file_sha256s",
            "name",
            "asset_kind",
            "origin",
            "identity",
        ]
        for name in required:
            assert inspect.signature(function).parameters[name].default is inspect.Parameter.empty


def _sorted_hashes(count: int, prefix: str) -> list[str]:
    return sorted(hash_of(f"{prefix} {index}") for index in range(count))


@pytest.mark.parametrize("index", [0, 1, 498, 499, 500, 501, 998, 999, 1000])
def test_a_revoked_file_hash_is_found_wherever_it_sits_in_a_long_probe_list(
    tmp_path: Path, index: int
) -> None:
    hashes = _sorted_hashes(1001, "file")
    conn = open_home(tmp_path)
    revoked = entry_dict("file_sha256", {"sha256": hashes[index]}, id="file-x")
    apply_feed(conn, feed_text(entries=[revoked]))

    hit = probe(conn, files=list(reversed(hashes)))

    assert hit is not None
    assert (hit.kind, hit.value) == ("file_sha256", hashes[index])


@pytest.mark.parametrize(
    ("count", "index"),
    [(500, 0), (500, 499), (501, 500), (1001, 499), (1001, 500), (1001, 999), (1001, 1000)],
)
def test_a_revoked_skill_hash_is_found_wherever_it_sits_in_a_long_probe_list(
    tmp_path: Path, count: int, index: int
) -> None:
    hashes = _sorted_hashes(count, "skill")
    conn = open_home(tmp_path)
    apply_feed(conn, feed_text(entries=[skill_entry(hashes[index])]))

    hit = probe(conn, skill=set(hashes))

    assert hit is not None
    assert (hit.kind, hit.value) == ("skill_sha256", hashes[index])


@pytest.mark.parametrize(
    ("order", "winner"),
    [
        (("import", "marketplace"), "marketplace"),
        (("import", "local"), "local"),
        (("marketplace", "local"), "local"),
        (("import", "marketplace", "local"), "local"),
        (("local", "marketplace", "import"), "local"),
    ],
)
def test_local_outranks_marketplace_and_marketplace_outranks_import_in_any_insert_order(
    tmp_path: Path, order: tuple[str, ...], winner: str
) -> None:
    from yakiire.supplychain.revocation import add_local_revocation
    from yakiire.supplychain.views import RevocationSource

    feeds: dict[str, RevocationSource] = {"import": "import", "marketplace": "marketplace"}
    conn = open_home(tmp_path)
    for source in order:
        if source == "local":
            add_local_revocation(
                conn,
                kind="skill_sha256",
                value=BASIC,
                asset_kind=None,
                reason="local",
                reference=None,
                now_ms=T0,
            )
        else:
            text = feed_text(serial=1, entries=[skill_entry(summary=source)])
            apply_feed(conn, text, source=feeds[source])

    hit = probe(conn, skill=BASIC)

    assert hit is not None
    assert (hit.source, hit.reason) == (winner, winner)
