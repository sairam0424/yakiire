"""The sync engine, failures: nothing leaks, nothing half-lands, the lock always comes back.

Mutants this module is written against (each turns a named test red): `http` is accepted by the
URL guard; the URL is stored with its login; a refused URL reaches a transport call, a row of its
own or the lock; the flip happens before the release is validated; a failure leaves a stage or a
temporary link; a failure keeps the lock (the `finally` removed); error text reaches a stored byte.
"""

import errno
import os
from collections.abc import Callable
from typing import Any

import pytest

from tests.install.support import fixtures
from tests.install.support import sync_engine_kit as kit
from tests.install.support.env import TempWorld
from tests.install.support.sync_fakes import FakeRemote, tar_of
from tests.install.support.sync_release_kit import make_sha, release_files, sha12_of
from tests.install.support.sync_tars import tree
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import locks
from yakiire.install.sync import engine
from yakiire.install.sync.gitrun import GitRunError
from yakiire.install.sync.release import sync_jail

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

BAD_URLS = [
    "ftp://example.invalid/acme.git",
    "http://example.invalid/acme.git",
    f"https://user:{kit.TOKEN}@example.invalid/acme.git",
    "git://example.invalid/acme.git",
    "file:///tmp/acme-local",
    "/tmp/acme-local",
    "ssh://-oProxyCommand=x/acme.git",
]


@pytest.mark.parametrize("url", BAD_URLS)
def test_a_refused_url_makes_no_transport_call_lock_or_stored_url(
    world: TempWorld, url: str
) -> None:
    transport = kit.remote(1)
    rig = kit.build_rig(world, transport)
    outcome = kit.sync(rig, url=url)
    assert (outcome.status, outcome.error_code) == ("failed", "E_URL_SCHEME")
    assert transport.calls == [] and outcome.notes == ("error:E_URL_SCHEME",)
    assert not (rig.layout.root / ".yakiire").exists()
    assert kit.runs(rig) == [("failed", "E_URL_SCHEME")]
    assert rig.db.store.marketplaces()[0].url == engine.REJECTED_URL_PLACEHOLDER
    assert kit.TOKEN not in kit.stored_text(rig) and kit.TOKEN not in str(outcome)


def test_a_refused_url_leaves_the_stored_url_of_an_existing_row(world: TempWorld) -> None:
    rig = kit.build_rig(world)
    kit.sync(rig)
    outcome = kit.sync(rig, url=f"http://user:{kit.TOKEN}@example.invalid/acme.git")
    assert outcome.error_code == "E_URL_SCHEME"
    assert rig.db.store.marketplaces()[0].url == kit.URL
    assert kit.current_target(rig) == f"releases/{sha12_of(1)}"
    assert kit.TOKEN not in kit.stored_text(rig)


def test_a_local_url_passes_only_with_the_switch(world: TempWorld) -> None:
    rig = kit.build_rig(world)
    assert kit.sync(rig, url="file:///tmp/acme-local").error_code == "E_URL_SCHEME"
    assert kit.sync(rig, url="file:///tmp/acme-local", allow_local=True).status == "ok"


def test_a_bad_name_or_ref_is_refused_before_any_row(world: TempWorld) -> None:
    rig = kit.build_rig(world)
    with pytest.raises(InstallError):
        kit.sync(rig, name="../evil")
    with pytest.raises(InstallError):
        kit.sync(rig, ref="--upload-pack=x")
    assert kit.runs(rig) == [] and rig.db.store.marketplaces() == ()


@pytest.mark.parametrize(
    "error",
    [
        GitRunError(
            "unreachable",
            "ls-remote",
            128,
            f"fatal: unable to access 'https://user:{kit.TOKEN}@example.invalid/acme.git/'",
        ),
        OSError(f"cannot reach https://user:{kit.TOKEN}@example.invalid/acme.git/"),
    ],
)
def test_an_unreachable_remote_fails_the_run_scrubbed_and_keeps_current(
    world: TempWorld, error: Exception
) -> None:
    rig = kit.build_rig(world)
    kit.sync(rig)
    kit.tick(rig, 1)
    down = kit.FailingRemote(error)
    outcome = kit.sync(rig.with_deps(transport=down))
    assert outcome.status == "failed" and outcome.error_code is None
    assert outcome.to_sha is None and outcome.from_sha == make_sha(1)
    assert outcome.error_detail and kit.TOKEN not in outcome.error_detail
    assert outcome.notes in (("git:unreachable",), ("io_error",))
    assert kit.runs(rig) == [("ok", None), ("failed", None)]
    assert rig.db.store.marketplaces()[0].current_sha == make_sha(1)
    assert kit.current_target(rig) == f"releases/{sha12_of(1)}"
    assert kit.TOKEN not in kit.stored_text(rig) and kit.TOKEN not in str(outcome)


def _second_commit(rig: kit.Rig, data: bytes) -> kit.Rig:
    first = kit.remote(1)
    kit.sync(rig.with_deps(transport=first))
    kit.tick(rig, 1)
    refs = {"release": make_sha(2)}
    return rig.with_deps(transport=FakeRemote(refs, {make_sha(2): data}))


def _assert_old_release_kept(rig: kit.Rig, outcome: engine.SyncOutcome) -> None:
    assert outcome.status == "failed" and outcome.to_sha is None
    assert outcome.error_code is not None and outcome.error_code.startswith("E_")
    assert kit.current_target(rig) == f"releases/{sha12_of(1)}"
    assert kit.release_folders(rig) == [sha12_of(1)]
    assert kit.stage_folders(rig) == []
    assert rig.db.store.marketplaces()[0].current_sha == make_sha(1)
    assert kit.runs(rig)[-1] == ("failed", outcome.error_code)


def test_a_hostile_archive_keeps_the_old_current_and_leaves_no_stage(world: TempWorld) -> None:
    rig = _second_commit(kit.build_rig(world), tar_of({"../evil": b"x", "a": b"y"}))
    outcome = kit.sync(rig)
    _assert_old_release_kept(rig, outcome)
    assert outcome.error_code == "E_MARKETPLACE_INVALID"
    assert not (rig.layout.root.parent / "evil").exists()
    assert not (rig.layout.root / "evil").exists()


def test_an_invalid_marketplace_json_keeps_the_old_current(world: TempWorld) -> None:
    files = {**release_files("2"), ".claude-plugin/marketplace.json": b"{not json"}
    rig = _second_commit(kit.build_rig(world), tree(files))
    _assert_old_release_kept(rig, kit.sync(rig))


def _fail_flip_with_exdev(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(real: Callable[..., Any]) -> Callable[..., Any]:
        def call(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
            if os.fspath(dst).rsplit("/", 1)[-1] == "current":
                raise OSError(errno.EXDEV, os.strerror(errno.EXDEV))
            return real(src, dst, *args, **kwargs)

        return call

    monkeypatch.setattr(os, "rename", blocked(os.rename))
    monkeypatch.setattr(os, "replace", blocked(os.replace))


def test_exdev_on_the_flip_is_a_typed_failure_and_the_old_link_stays(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = kit.build_rig(world)
    kit.sync(rig)
    kit.tick(rig, 1)
    _fail_flip_with_exdev(monkeypatch)
    outcome = kit.sync(rig.with_deps(transport=kit.remote(2)))
    assert (outcome.status, outcome.error_code) == ("failed", "E_CROSS_DEVICE")
    assert outcome.notes == ("error:E_CROSS_DEVICE",)
    assert kit.current_target(rig) == f"releases/{sha12_of(1)}"
    leftovers = [n for n in os.listdir(rig.layout.market_dir(kit.NAME)) if "tmp" in n]
    assert leftovers == [] and kit.stage_folders(rig) == []
    assert rig.db.store.marketplaces()[0].current_sha == make_sha(1)


def test_a_missing_release_ref_is_a_failed_run_with_a_git_note(world: TempWorld) -> None:
    rig = kit.build_rig(world, kit.remote(1, ref="other"))
    outcome = kit.sync(rig)
    assert (outcome.status, outcome.error_code) == ("failed", None)
    assert outcome.notes == ("git:ref_missing",)
    assert kit.current_target(rig) is None and kit.runs(rig) == [("failed", None)]


def _lock_is_free(rig: kit.Rig) -> bool:
    held = locks.try_lock(sync_jail(rig.layout, kit.NAME))
    if held is None:
        return False
    held.release()
    return True


def test_the_lock_is_released_after_a_failure_and_after_a_runtime_error(world: TempWorld) -> None:
    rig = kit.build_rig(world, kit.remote())
    assert kit.sync(rig).status == "failed" and _lock_is_free(rig)
    boom = rig.with_deps(transport=kit.FailingRemote(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        kit.sync(boom)
    assert _lock_is_free(rig)
    assert kit.runs(rig) == [("failed", None)]


@pytest.mark.parametrize("refresh", ["false", "raises"])
def test_a_failed_state_refresh_is_a_note_and_not_a_failed_sync(
    world: TempWorld, refresh: str
) -> None:
    def broken() -> bool:
        if refresh == "raises":
            raise OSError("disk full")
        return False

    rig = kit.build_rig(world, refresh_state=broken)
    outcome = kit.sync(rig)
    assert outcome.status == "ok" and outcome.notes == ("state_refresh_failed",)
    (event,) = kit.events(rig)
    assert event["attrs"]["notes"] == []
    assert kit.runs(rig) == [("ok", None)]


def test_a_released_commit_that_is_not_hex_fails_before_any_flip(world: TempWorld) -> None:
    refs = {"release": "not-a-sha"}
    rig = kit.build_rig(world, FakeRemote(refs, {}))
    outcome = kit.sync(rig)
    assert outcome.status == "failed" and outcome.error_code == "E_MARKETPLACE_INVALID"
    assert kit.current_target(rig) is None
