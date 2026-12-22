"""The two workflow files a marketplace repository carries, and the yakiire spec they pin (S02 4.6).

`render_ci_workflow` and `render_release_workflow` turn a validated `YakiireSpec` into the text of
`yakiire-ci.yml` and `yakiire-release.yml`. Both are plain string templates with `@NAME@` markers;
nothing here reads a file, the clock or the environment, starts a process or reaches a network.

- The spec is the package the workflows install and run (`uvx --from "$YAKIIRE_SPEC" ...`), pinned
  in the workflow file and platform-owned, never taken from the pull request tree (OD-W2-28 A).
  `parse_yakiire_spec` accepts only `git+https://<host>/<path>.git@<40 lowercase hex>` and refuses
  everything else with `ScaffoldError`: a branch, a range, `@latest`, an empty or padded text,
  another scheme, a short commit, and the version form `yakiire==X.Y.Z`. The version form is
  refused on purpose (a security review of the first version): it resolves the NAME `yakiire` on
  the package index, the name is not published, and whoever registered it would run code in a
  workflow that holds the push credential. A later change may accept it once the owner has
  published the name and says so, together with an explicit trusted index. A hand-built
  `YakiireSpec` is checked again at render time, so no text outside the one shape ever reaches a
  YAML file or a shell.
- The CI workflow runs on `pull_request` and `merge_group` for the default branch with
  `contents: read` and `pull-requests: read`, one job named `ci`, a full-history checkout that
  keeps no credentials, and `... market ci --event "$YAKIIRE_EVENT" --report ci.json`. The event
  name reaches the shell as an env entry (OD-W2-29 A): the tool reads the base ref, the pull
  request number, the author and the head from the event payload, so the command line carries no
  `--base`, `--pr` or `--head`, and no expression of the `github.event` context sits in a `run:`.
- The release workflow runs on `push` to the default branch with `contents: write`, the
  `yakiire-release` concurrency group (`cancel-in-progress: false`: a release in flight is never
  cut), and two steps in order: `ci --all --event push --claude-validate never --strict-skips`,
  then `release publish`. It never passes `--offline`: the one check that can still end in a
  missing capability (MK-017) needs the GitHub API, and `--strict-skips` must see that.
- `ACTION_PINS` holds the two actions this repository's own `ci.yml` pins, by commit; the templates
  use no other action (Python comes from `uv`). The GitHub token reaches the checker only as the
  `GH_TOKEN` env entry of a step, never in a `run:` line.

PROPOSALS where the spec is silent. (a) `CHECKER_COMMAND` ends at `ci` and `MARKET_COMMAND` is the
group both commands share. (b) `uvx --no-config` keeps a `uv.toml` or `[tool.uv]` of the checked
out tree from steering the install of the pinned tool. (c) The release checkout keeps its
credentials (`persist-credentials: true`, written out on purpose): `release publish` pushes the
plugin tags and the `release` branch with them, the job runs only for a push to the default
branch, and the pinned tool is platform-owned. The CI checkout keeps none. (d) The release job is
named `release`, the CI job `ci` (the one required status context, D-S02-10). (e) The default
branch is quoted in the triggers and limited to plain ref characters, so it cannot become a YAML
value of another type or a glob.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

from yakiire.market.errors import MarketError

__all__ = [
    "ACTION_PINS",
    "CHECKER_COMMAND",
    "CI_WORKFLOW_FILE",
    "MARKET_COMMAND",
    "PUBLISH_COMMAND",
    "RELEASE_WORKFLOW_FILE",
    "ScaffoldError",
    "YakiireSpec",
    "parse_yakiire_spec",
    "render_ci_workflow",
    "render_release_workflow",
]

CI_WORKFLOW_FILE: Final = "yakiire-ci.yml"
RELEASE_WORKFLOW_FILE: Final = "yakiire-release.yml"

# The two actions of this repository's own `.github/workflows/ci.yml`, pinned by commit.
CHECKOUT_ACTION: Final = "actions/checkout"
SETUP_UV_ACTION: Final = "astral-sh/setup-uv"
ACTION_PINS: Final[Mapping[str, str]] = MappingProxyType(
    {
        CHECKOUT_ACTION: "3d3c42e5aac5ba805825da76410c181273ba90b1",
        SETUP_UV_ACTION: "1db35dd8eee11c5894872e0b383ae6c406cf738d",
    }
)
_ACTION_RELEASES: Final = {CHECKOUT_ACTION: "v7.0.1", SETUP_UV_ACTION: "v10.4.0"}

MARKET_COMMAND: Final = 'uvx --no-config --from "$YAKIIRE_SPEC" yakiire market'
CHECKER_COMMAND: Final = f"{MARKET_COMMAND} ci"
PUBLISH_COMMAND: Final = f"{MARKET_COMMAND} release publish"
CI_ARGUMENTS: Final = '--event "$YAKIIRE_EVENT" --report ci.json'
RELEASE_CHECK_ARGUMENTS: Final = "--all --event push --claude-validate never --strict-skips"

_MK_GIT_SPEC: Final = re.compile(
    r"git\+https://(?P<host>[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)"
    r"/(?P<path>[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)\.git@(?P<commit>[0-9a-f]{40})"
)
_MK_BRANCH: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*(?:/[A-Za-z0-9_][A-Za-z0-9._-]*)*")
_REFUSED_SPEC: Final = (
    "the yakiire spec must be 'git+https://<host>/<path>.git@<40 lowercase hex>' "
    "(a package version is refused until the package name is published and controlled)"
)

_CI_TEMPLATE: Final = """\
name: yakiire-ci

# Written by `yakiire market init`. The checker is installed at the version pinned in
# YAKIIRE_SPEC (platform-owned), never from the tree of the pull request.

on:
  pull_request:
    branches: ["@BRANCH@"]
  merge_group:
    types: [checks_requested]
    branches: ["@BRANCH@"]

permissions:
  contents: read
  pull-requests: read

jobs:
  ci:
    name: ci
    runs-on: ubuntu-latest
    steps:
      - uses: @CHECKOUT@
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: @SETUP_UV@
      - name: Check the marketplace
        env:
          YAKIIRE_SPEC: "@SPEC@"
          YAKIIRE_EVENT: ${{ github.event_name }}
          GH_TOKEN: ${{ github.token }}
        run: @CHECK_RUN@
"""

_RELEASE_TEMPLATE: Final = """\
name: yakiire-release

# Written by `yakiire market init`. The checker is installed at the version pinned in
# YAKIIRE_SPEC (platform-owned), never from the tree of the repository it releases.

on:
  push:
    branches: ["@BRANCH@"]

concurrency:
  group: yakiire-release
  cancel-in-progress: false

permissions:
  contents: write

jobs:
  release:
    name: release
    runs-on: ubuntu-latest
    steps:
      - uses: @CHECKOUT@
        with:
          fetch-depth: 0
          # `release publish` pushes the plugin tags and the release branch with this credential.
          persist-credentials: true
      - uses: @SETUP_UV@
      - name: Check every plugin
        env:
          YAKIIRE_SPEC: "@SPEC@"
          GH_TOKEN: ${{ github.token }}
        run: @CHECK_RUN@
      - name: Publish the release
        env:
          YAKIIRE_SPEC: "@SPEC@"
          GH_TOKEN: ${{ github.token }}
        run: @PUBLISH_RUN@
"""


class ScaffoldError(MarketError):
    """A spec, a branch or a template of the scaffolding was refused (exit 2)."""


@dataclass(frozen=True, slots=True)
class YakiireSpec:
    """The checker package of a marketplace repository: a pinned commit of a git repository."""

    text: str
    kind: Literal["git"]


def parse_yakiire_spec(text: str) -> YakiireSpec:
    """Return the spec for `text`, or raise `ScaffoldError` when it is not a pinned git commit."""
    if not isinstance(text, str):
        raise ScaffoldError(_REFUSED_SPEC)
    found = _MK_GIT_SPEC.fullmatch(text)
    if found is None:
        raise ScaffoldError(_REFUSED_SPEC)
    if ".." in found["host"] or any(part in {".", ".."} for part in found["path"].split("/")):
        raise ScaffoldError(_REFUSED_SPEC)
    return YakiireSpec(text=text, kind="git")


def render_ci_workflow(spec: YakiireSpec, *, default_branch: str = "main") -> str:
    """The text of `yakiire-ci.yml` for `spec`, triggered for `default_branch`."""
    return _render(
        _CI_TEMPLATE,
        spec,
        default_branch,
        {"@CHECK_RUN@": f"{CHECKER_COMMAND} {CI_ARGUMENTS}"},
    )


def render_release_workflow(spec: YakiireSpec, *, default_branch: str = "main") -> str:
    """The text of `yakiire-release.yml` for `spec`, triggered by a push to `default_branch`."""
    return _render(
        _RELEASE_TEMPLATE,
        spec,
        default_branch,
        {
            "@CHECK_RUN@": f"{CHECKER_COMMAND} {RELEASE_CHECK_ARGUMENTS}",
            "@PUBLISH_RUN@": PUBLISH_COMMAND,
        },
    )


def _render(template: str, spec: YakiireSpec, default_branch: str, commands: dict[str, str]) -> str:
    checked = _checked_spec(spec)
    branch = _checked_branch(default_branch)
    text = template
    for marker, value in (
        ("@CHECKOUT@", _pinned_use(CHECKOUT_ACTION)),
        ("@SETUP_UV@", _pinned_use(SETUP_UV_ACTION)),
        ("@BRANCH@", branch),
        *commands.items(),
        ("@SPEC@", checked.text),
    ):
        text = text.replace(marker, value)
    return text


def _pinned_use(action: str) -> str:
    return f"{action}@{ACTION_PINS[action]} # {_ACTION_RELEASES[action]}"


def _checked_spec(spec: YakiireSpec) -> YakiireSpec:
    if not isinstance(spec, YakiireSpec):
        raise ScaffoldError(_REFUSED_SPEC)
    if parse_yakiire_spec(spec.text) != spec:
        raise ScaffoldError(_REFUSED_SPEC)
    return spec


def _checked_branch(name: str) -> str:
    if not isinstance(name, str) or _MK_BRANCH.fullmatch(name) is None or ".." in name:
        raise ScaffoldError("the default branch must be a plain branch name")
    return name
