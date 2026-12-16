"""Builders for the six-layer tests: the `acme` fixture of spec section 6 on a temp tree, and the
two helpers every layer test uses (write a file, assert one installer error)."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.install.support.env import TempWorld
from yakiire.install import exitmap
from yakiire.install.errors import InstallError
from yakiire.install.layers import ResolveContext

COMPANY_YAML: Final = """version: 1
agents: [claude-code, codex]
plugins: [core-pr]
sync: {interval_minutes: 360}
"""
GROUP_YAML: Final = """version: 1
description: Platform group
agents: [opencode]
plugins: [tracing]
"""
PERSONA_YAML: Final = """version: 1
description: Data scientist
plugins: [data-analyst]
"""
REPO_YAML: Final = """version: 1
group: platform
personas: [data-scientist]
plugins: [{name: release-tools, version: "1.2.0"}]
"""
DIR_YAML: Final = """version: 1
plugins: [tracing]
skills: [slugify]
"""
USER_YAML: Final = """version: 1
agents: [cursor]
plugins: [data-analyst]
"""
LOCAL_YAML: Final = """version: 1
plugins: [{name: release-tools, version: "1.2.0"}]
"""
EMPTY_LAYER: Final = "version: 1\n"


@dataclass(frozen=True, slots=True)
class Acme:
    """The paths of the six-layer fixture; `cwd` is `<repo>/services/api`."""

    yakiire_home: Path
    marketplace: Path
    repo: Path
    cwd: Path

    def context(
        self, env: Mapping[str, str] | None = None, cwd: Path | None = None
    ) -> ResolveContext:
        return ResolveContext(
            cwd=self.cwd if cwd is None else cwd,
            yakiire_home=self.yakiire_home,
            marketplace_dir=self.marketplace,
            env={} if env is None else env,
        )


def write_text(path: Path, text: str) -> Path:
    """Write `text` to `path`, creating the folders above it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def make_repo(root: Path) -> Path:
    """A folder with a `.git` directory: the walk takes it for a repository root."""
    (root / ".git").mkdir(parents=True, exist_ok=True)
    return root


def build_acme(world: TempWorld) -> Acme:
    """Write the six layers of spec section 6 (plus the group and persona files) under `world`."""
    marketplace = world.yakiire_home / "marketplaces" / "acme" / "current"
    repo = make_repo(world.root / "acme" / "repo")
    cwd = repo / "services" / "api"
    write_text(marketplace / "config" / "company.yaml", COMPANY_YAML)
    write_text(marketplace / "config" / "groups" / "platform.yaml", GROUP_YAML)
    write_text(marketplace / "config" / "personas" / "data-scientist.yaml", PERSONA_YAML)
    write_text(repo / ".yakiire" / "yakiire.yaml", REPO_YAML)
    write_text(cwd / ".yakiire" / "yakiire.yaml", DIR_YAML)
    write_text(world.yakiire_home / "user.yaml", USER_YAML)
    write_text(repo / ".yakiire.local.yaml", LOCAL_YAML)
    return Acme(world.yakiire_home, marketplace, repo, cwd)


def expect_error(code: str, run: Callable[[], object]) -> InstallError:
    """Run `run`, require the installer error `code` with its pinned exit status, return it."""
    with pytest.raises(InstallError) as caught:
        run()
    error = caught.value
    assert error.code == code
    assert error.exit_code == exitmap.exit_status(code)
    return error
