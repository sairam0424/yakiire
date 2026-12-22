"""Builders for the release-store tests: a layout and jail on a fresh arena, valid release tars.

`build_kit` makes `<tmp>/arena/{home,outside}`; the jail is the real `sync_jail` of the layout, so
the first write of a test also proves that nothing has to be made by hand (the scope root is made
by `SyncLayout.ensure_root`). `outside` holds one file that no operation may touch.
"""

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.install.support.audit import WriteAudit
from tests.install.support.sync_tars import tree
from yakiire.install.fsjail import FsJail
from yakiire.install.sync.release import SyncLayout, install_archive, sync_jail
from yakiire.install.sync.tarsafe import TarCaps

NAME: Final = "acme"
MARKER: Final = "marker.txt"
OUTSIDE_FILE: Final = "keep.txt"
OUTSIDE_TEXT: Final = "outside"
SHA_LENGTH: Final = 40
SHA12_LENGTH: Final = 12


@dataclass(frozen=True, slots=True)
class Kit:
    base: Path
    outside: Path
    layout: SyncLayout
    jail: FsJail
    audit: WriteAudit
    name: str = NAME


def make_sha(number: int) -> str:
    """A 40-digit lower-case hex commit whose first 12 digits tell `number` apart."""
    return f"{number:x}".ljust(SHA_LENGTH, "0")


def sha12_of(number: int) -> str:
    return make_sha(number)[:SHA12_LENGTH]


def build_kit(tmp_path: Path, name: str = NAME) -> Kit:
    base = tmp_path.resolve() / "arena"
    base.mkdir()
    outside = base / "outside"
    outside.mkdir()
    (outside / OUTSIDE_FILE).write_text(OUTSIDE_TEXT)
    layout = SyncLayout(base / "home")
    audit = WriteAudit(root=layout.root)
    return Kit(base, outside, layout, sync_jail(layout, name, audit=audit), audit, name)


def release_files(marker: str = "a", version: str = "1.0.0") -> dict[str, bytes]:
    """The files of a release that `validate_release` accepts, plus a marker a reader can stat."""
    catalog = {
        "name": "acme",
        "owner": {"name": "Acme"},
        "plugins": [{"name": "p", "source": "./plugins/p", "version": version}],
    }
    manifest = {"name": "p", "version": version}
    return {
        ".claude-plugin/marketplace.json": json.dumps(catalog).encode(),
        "plugins/p/.claude-plugin/plugin.json": json.dumps(manifest).encode(),
        "plugins/p/skills/s/SKILL.md": b"---\nname: s\ndescription: d\n---\nbody\n",
        MARKER: marker.encode(),
    }


def release_tar(marker: str = "a") -> bytes:
    return tree(release_files(marker))


def install_release(kit: Kit, number: int, *, stamp: float | None = None) -> Path:
    """Install release `number` (its marker text is the number); its age is `stamp` or `number`."""
    when = float(number) if stamp is None else stamp
    return install_archive(
        kit.layout,
        kit.jail,
        kit.name,
        make_sha(number),
        release_tar(str(number)),
        TarCaps(),
        clock=lambda: when,
    )


def install_experiment(kit: Kit, number: int, *, stamp: float | None = None) -> Path:
    when = float(number) if stamp is None else stamp
    data = tree({"experiments.json": b"{}", "trees/e/SKILL.md": str(number).encode()})
    return install_archive(
        kit.layout,
        kit.jail,
        kit.name,
        make_sha(number),
        data,
        TarCaps(),
        folder="experiments",
        validate=None,
        clock=lambda: when,
    )


def stage_names(kit: Kit) -> list[str]:
    stage = kit.layout.root / ".yakiire" / "tmp"
    return sorted(os.listdir(stage)) if stage.is_dir() else []


def folder_names(kit: Kit, folder: str = "releases") -> list[str]:
    path = kit.layout.market_dir(kit.name) / folder
    return sorted(os.listdir(path)) if path.is_dir() else []
