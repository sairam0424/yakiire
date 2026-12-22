"""`init`: create-only scaffolding of a new marketplace repository (S02 4.2 and 4.6, M3-U14).

`init_repo(root, opts)` writes seven files into an existing folder, in this order:

1. `yakiire.market.yaml`: the defaults of the S02 4.2 table plus the marketplace name, the owner
   name, the owner type, the platform owners and the two branch names of `opts`. Every scalar is
   written as a JSON string, number or word, so no value can end its line, start a comment or
   open a key; the block layout needs no other quoting. The text is read back with
   `parse_config` before anything is written and must give exactly the configuration that was
   asked for, so a value the file cannot carry (a name that is not kebab case, an owner token
   that is not one, a line break, an owner list that is empty) is refused here, not at the first
   `ci` run.
2. `.gitignore` (`/.claude-plugin/` and `/dist/`: generated trees stay out of git) and
   `.gitattributes` (`* text=auto eol=lf`: line endings are the ones MK-hygiene reads).
3. `.github/workflows/yakiire-ci.yml` and `.github/workflows/yakiire-release.yml` from
   `market.workflows`. The yakiire spec is REQUIRED (OD-W2-28 A): a missing, unpinned or
   hand-built spec of the wrong shape is refused by the renderer, before any write.
4. `.github/CODEOWNERS`: `render_codeowners((), cfg)`, the platform lines without an area.
5. `retired.yaml`: the schema line and an empty list (`area.parse_retired` reads it as `()`).

Create-only: every target is judged first by `scaffold_io.check_free` (`lstat`, no link anywhere
in the path, nothing there yet), and one refusal refuses the whole call with a `ScaffoldError`
that names the first file; nothing has been written by then. The writes then use
`scaffold_io.create_only` (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode 0644, folders 0755). If a write
still fails (a race after the check, a full disk), the files already written are LEFT in place
and the error says which they are, so a human can remove them; no command is run to undo them.
No git command is run and the repository is not initialised: that is the caller's step.

PROPOSAL (spec silent): `default_branch` and `release_branch` may not be the same name, because
`release publish` would then push the generated tree onto the branch the sources live on.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final, Literal

from yakiire.market.area import RETIRED_FILE, RETIRED_SCHEMA
from yakiire.market.codeowners import CODEOWNERS_PATH, render_codeowners
from yakiire.market.config import SOURCE, parse_config
from yakiire.market.config_hash import config_to_dict
from yakiire.market.config_model import (
    DEFAULT_CONFIG,
    GithubSection,
    MarketConfig,
    MarketplaceOwner,
    MarketplaceSection,
)
from yakiire.market.errors import ConfigError
from yakiire.market.scaffold_io import check_free, create_only
from yakiire.market.workflows import (
    CI_WORKFLOW_FILE,
    RELEASE_WORKFLOW_FILE,
    ScaffoldError,
    YakiireSpec,
    render_ci_workflow,
    render_release_workflow,
)

__all__ = [
    "CONFIG_PATH",
    "GITATTRIBUTES_TEXT",
    "GITIGNORE_TEXT",
    "InitOptions",
    "InitResult",
    "RETIRED_TEXT",
    "WORKFLOWS_DIR",
    "init_repo",
]

CONFIG_PATH: Final = SOURCE
GITIGNORE_PATH: Final = ".gitignore"
GITATTRIBUTES_PATH: Final = ".gitattributes"
WORKFLOWS_DIR: Final = ".github/workflows"
GITIGNORE_TEXT: Final = "/.claude-plugin/\n/dist/\n"
GITATTRIBUTES_TEXT: Final = "* text=auto eol=lf\n"
RETIRED_TEXT: Final = f"schema: {RETIRED_SCHEMA}\nretired: []\n"
INDENT: Final = "  "
_NOT_PLAIN_KEY: Final = "the configuration holds a key that cannot be written plainly"


@dataclass(frozen=True, slots=True)
class InitOptions:
    """What `init` needs to know; every other setting takes the default of the S02 4.2 table."""

    marketplace_name: str
    owner_name: str
    owner_type: Literal["org", "user"]
    platform_owners: tuple[str, ...]
    yakiire_spec: YakiireSpec
    default_branch: str = "main"
    release_branch: str = "release"


@dataclass(frozen=True, slots=True)
class InitResult:
    """The files that were created, as paths relative to the root, in the order written."""

    written: tuple[str, ...]


def _scalar(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def _is_plain_key(key: str) -> bool:
    return bool(key) and key[0].isalpha() and all(c.isalnum() or c in "_-" for c in key)


def _block(mapping: Mapping[str, Any], depth: int) -> list[str]:
    """A block-style mapping whose scalars are JSON; nested lists hold scalars only."""
    pad = INDENT * depth
    lines: list[str] = []
    for key, value in mapping.items():
        if not _is_plain_key(key):
            raise ScaffoldError(_NOT_PLAIN_KEY)
        if isinstance(value, Mapping) and value:
            lines.append(f"{pad}{key}:")
            lines.extend(_block(value, depth + 1))
        elif isinstance(value, list) and value:
            lines.append(f"{pad}{key}:")
            lines.extend(f"{pad}{INDENT}- {_scalar(item)}" for item in value)
        elif isinstance(value, Mapping | list):
            lines.append(f"{pad}{key}: {'{}' if isinstance(value, Mapping) else '[]'}")
        else:
            lines.append(f"{pad}{key}: {_scalar(value)}")
    return lines


def _wanted_config(opts: InitOptions) -> MarketConfig:
    default = DEFAULT_CONFIG
    marketplace = MarketplaceSection(
        name=opts.marketplace_name,
        owner=MarketplaceOwner(name=opts.owner_name),
        description=default.marketplace.description,
        default_branch=opts.default_branch,
        release_branch=opts.release_branch,
        force_remove_deleted=default.marketplace.force_remove_deleted,
    )
    github = GithubSection(
        owner_type=opts.owner_type,
        platform_owners=tuple(opts.platform_owners),
        platform_reviewers=default.github.platform_reviewers,
        graduation_authors=default.github.graduation_authors,
        ci_context=default.github.ci_context,
        ci_integration_id=default.github.ci_integration_id,
    )
    return replace(default, marketplace=marketplace, github=github)


def _config_text(cfg: MarketConfig) -> str:
    return "\n".join(_block(config_to_dict(cfg), 0)) + "\n"


def _refused(exc: ConfigError) -> ScaffoldError:
    return ScaffoldError(f"the init options are refused ({exc})")


def _checked_config(opts: InitOptions) -> tuple[MarketConfig, str]:
    """The wanted configuration and its file text, proven to read back as the same value."""
    if opts.default_branch == opts.release_branch:
        raise ScaffoldError("the default branch and the release branch must differ")
    try:
        wanted = _wanted_config(opts)
        text = _config_text(wanted)
        if parse_config(text) != wanted:
            raise ScaffoldError("the init options do not survive a round trip through the file")
    except ConfigError as exc:
        raise _refused(exc) from exc
    return wanted, text


def _targets(opts: InitOptions) -> tuple[tuple[str, str], ...]:
    """Every file of the scaffold as (relative path, text), nothing written yet."""
    cfg, config_text = _checked_config(opts)
    try:
        codeowners = render_codeowners((), cfg)
    except ConfigError as exc:
        raise _refused(exc) from exc
    branch = opts.default_branch
    return (
        (CONFIG_PATH, config_text),
        (GITIGNORE_PATH, GITIGNORE_TEXT),
        (GITATTRIBUTES_PATH, GITATTRIBUTES_TEXT),
        (
            f"{WORKFLOWS_DIR}/{CI_WORKFLOW_FILE}",
            render_ci_workflow(opts.yakiire_spec, default_branch=branch),
        ),
        (
            f"{WORKFLOWS_DIR}/{RELEASE_WORKFLOW_FILE}",
            render_release_workflow(opts.yakiire_spec, default_branch=branch),
        ),
        (CODEOWNERS_PATH, codeowners),
        (RETIRED_FILE, RETIRED_TEXT),
    )


def _encoded(text: str) -> bytes:
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ScaffoldError("a scaffold text is not valid UTF-8") from exc


def init_repo(root: Path, opts: InitOptions) -> InitResult:
    """Create the seven files of a marketplace repository under `root`, or change nothing.

    Raises `ScaffoldError` (exit 2) for refused options, a missing or unpinned yakiire spec, a
    target that already exists (the first one is named) and a root that is not a folder. When a
    write fails after others succeeded, the error lists the files already written; they stay.
    """
    files = tuple((rel, _encoded(text)) for rel, text in _targets(opts))
    for rel, _data in files:
        check_free(root, rel)
    written: list[str] = []
    for rel, data in files:
        try:
            create_only(root, rel, data)
        except ScaffoldError as exc:
            if not written:
                raise
            left = ", ".join(written)
            raise ScaffoldError(f"{exc}; already written and left in place: {left}") from exc
        written.append(rel)
    return InitResult(written=tuple(written))
