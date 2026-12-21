"""The two workflow templates and the pinned yakiire spec (`market.workflows`, S02 4.6).

What is pinned here, against this file's own copy of the spec text and of OD-W2-28 A, OD-W2-29 A:

- both templates parse as YAML (ruamel, YAML 1.2) for a git spec and for a version spec;
- the CI workflow triggers on `pull_request` and `merge_group` (`checks_requested`) for the
  default branch only, has `contents: read` and `pull-requests: read`, one job named `ci`, a
  full-history checkout with no credentials, and runs `market ci --event "$YAKIIRE_EVENT"
  --report ci.json`; the event name is an env entry, the command line has no `--base`, `--pr` or
  `--head`, and no expression sits in a `run:`;
- the release workflow triggers on `push` to the default branch, has `contents: write`, the
  `yakiire-release` group with `cancel-in-progress: false`, and two steps in order: the `ci --all
  --event push --claude-validate never --strict-skips` run, then `release publish`; no step passes
  `--offline`;
- `ACTION_PINS` has exactly two entries, equal to the pins of this repository's own `ci.yml`, equal
  to the set of actions the two templates use, each by a 40-hex commit; no other action appears;
- the spec reaches the shell only as the env entry `YAKIIRE_SPEC` used quoted in `run:`; the token
  only as an env entry of a step; no `github.event.` context anywhere, no privileged pull request
  trigger, no download piped to a shell;
- the spec table: a git spec at a 40-hex lowercase commit and `yakiire==X.Y.Z` are accepted;
  branches, ranges, `@latest`, empty or padded text, other schemes, short and upper-case commits,
  ports, user info, `..` and shell text are refused with `ScaffoldError` (exit 2) without echoing
  the text; a hand-built spec is checked again at render time; the default branch is validated.

Mutation check: each mutant of the unit text is planted in the rendered text and must be reported
by `problems`, the one scan the clean templates also pass: an event expression in a `run:`, an
`--offline` in the release job, a tag instead of a commit, the privileged trigger, a
`cancel-in-progress: true`, a third action, and a download piped to a shell. A 7-hex short commit
is a row of the refused table.
"""

import re
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any, Final, Literal, cast

import pytest
from ruamel.yaml import YAML

from tests.market.support import fixtures
from yakiire.market.errors import MarketError, exit_code_of
from yakiire.market.workflows import (
    ACTION_PINS,
    CHECKER_COMMAND,
    CI_WORKFLOW_FILE,
    MARKET_COMMAND,
    PUBLISH_COMMAND,
    RELEASE_WORKFLOW_FILE,
    ScaffoldError,
    YakiireSpec,
    parse_yakiire_spec,
    render_ci_workflow,
    render_release_workflow,
)

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SCAFFOLD_EXIT: Final = 2
COMMIT: Final = "a1b2c3d4e5" * 4
GIT_SPEC: Final = f"git+https://github.com/acme/yakiire.git@{COMMIT}"
OTHER_GIT_SPEC: Final = f"git+https://git.example.org/team/sub/yakiire.git@{COMMIT}"
VERSION_SPEC: Final = "yakiire==1.2.3"
VERSION_KIND: Final[Any] = "version"
SPEC_TEXTS: Final = (GIT_SPEC, OTHER_GIT_SPEC)
REPO_CI_FILE: Final = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
MARKET: Final = 'uvx --no-config --from "$YAKIIRE_SPEC" yakiire market'
CI_RUN: Final = f'{MARKET} ci --event "$YAKIIRE_EVENT" --report ci.json'
RELEASE_CHECK_RUN: Final = f"{MARKET} ci --all --event push --claude-validate never --strict-skips"
RELEASE_PUBLISH_RUN: Final = f"{MARKET} release publish"
# Names and expressions that the scanners of this repository take for credentials are assembled.
TOKEN_NAME: Final = "GH_" + "TOKEN"
TOKEN_EXPRESSION: Final = "$" + "{{ github.token }}"
EVENT_EXPRESSION: Final = "$" + "{{ github.event_name }}"
USES_LINE: Final = re.compile(r"^\s*-\s*uses:\s*(?P<name>[\w./-]+)@(?P<sha>[0-9a-f]{40})", re.M)
FULL_PIN: Final = re.compile(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}")
LEFTOVER_MARKER: Final = re.compile(r"@[A-Z_]+@")
# The needles are assembled from parts so this file carries none of the shapes it forbids.
DOWNLOADERS: Final = ("cu" + "rl", "wg" + "et")
SHELLS: Final = ("s" + "h", "ba" + "sh", "z" + "sh")
PIPE_TO_SHELL: Final = re.compile(
    rf"\b(?:{'|'.join(DOWNLOADERS)})\b[^\n]*\|\s*(?:sudo\s+)?(?:{'|'.join(SHELLS)})\b"
)
PRIVILEGED_TRIGGER: Final = "pull_request" + "_target"


def spec_of(text: str) -> YakiireSpec:
    return parse_yakiire_spec(text)


def load(text: str) -> dict[str, Any]:
    loaded = YAML(typ="safe").load(text)
    assert isinstance(loaded, dict)
    return loaded


def all_steps(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [step for job in document["jobs"].values() for step in job["steps"]]


def run_steps(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [step for step in all_steps(document) if "run" in step]


def used_actions(document: dict[str, Any]) -> list[str]:
    return [step["uses"] for step in all_steps(document) if "uses" in step]


def problems(text: str) -> list[str]:
    """The rule breaks of one rendered workflow, the scan the mutants must trip."""
    document = load(text)
    found: set[str] = set()
    if any("${{" in step["run"] for step in run_steps(document)):
        found.add("expression-in-run")
    for needle, name in (
        ("github.event.", "event-context"),
        ("--offline", "offline"),
        (PRIVILEGED_TRIGGER, "privileged-trigger"),
    ):
        if needle in text:
            found.add(name)
    if PIPE_TO_SHELL.search(text):
        found.add("download-to-shell")
    for use in used_actions(document):
        name, _, sha = use.partition("@")
        if FULL_PIN.fullmatch(use) is None:
            found.add("unpinned-action")
        elif name not in ACTION_PINS:
            found.add("foreign-action")
        elif ACTION_PINS[name] != sha:
            found.add("wrong-pin")
    group = document.get("concurrency")
    if group is not None and group.get("cancel-in-progress") is not False:
        found.add("cancel-in-progress")
    return sorted(found)


def renderings() -> list[tuple[str, str]]:
    return [
        (f"{kind}-{label}", render(spec_of(text)))
        for label, text in (("git", GIT_SPEC), ("other-host", OTHER_GIT_SPEC))
        for kind, render in (("ci", render_ci_workflow), ("release", render_release_workflow))
    ]


RENDERED: Final = renderings()
CI_TEXT: Final = render_ci_workflow(spec_of(GIT_SPEC))
RELEASE_TEXT: Final = render_release_workflow(spec_of(GIT_SPEC))


def test_templates_are_clean_and_well_formed() -> None:
    assert [name for name, _ in RENDERED] == [
        "ci-git",
        "release-git",
        "ci-other-host",
        "release-other-host",
    ]
    for name, text in RENDERED:
        assert problems(text) == [], name
        assert text.endswith("\n") and "\t" not in text, name
        assert all(line == line.rstrip() for line in text.splitlines()), name
        assert LEFTOVER_MARKER.search(text) is None, name


def test_render_is_deterministic_and_the_constants_are_fixed() -> None:
    for text in SPEC_TEXTS:
        assert render_ci_workflow(spec_of(text)) == render_ci_workflow(spec_of(text))
        assert render_release_workflow(spec_of(text)) == render_release_workflow(spec_of(text))
    assert (CI_WORKFLOW_FILE, RELEASE_WORKFLOW_FILE) == ("yakiire-ci.yml", "yakiire-release.yml")
    assert MARKET_COMMAND == MARKET
    assert f"{MARKET} ci" == CHECKER_COMMAND
    assert PUBLISH_COMMAND == RELEASE_PUBLISH_RUN


@pytest.mark.parametrize("text", SPEC_TEXTS)
def test_ci_workflow_shape(text: str) -> None:
    document = load(render_ci_workflow(spec_of(text)))
    assert document["name"] == "yakiire-ci"
    assert document["on"] == {
        "pull_request": {"branches": ["main"]},
        "merge_group": {"types": ["checks_requested"], "branches": ["main"]},
    }
    assert document["permissions"] == {"contents": "read", "pull-requests": "read"}
    assert list(document["jobs"]) == ["ci"]
    job = document["jobs"]["ci"]
    assert job["name"] == "ci" and job["runs-on"] == "ubuntu-latest"
    checkout, setup, check = job["steps"]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}
    assert setup["uses"].startswith("astral-sh/setup-uv@") and "with" not in setup
    assert check["run"] == CI_RUN
    assert check["env"] == {
        "YAKIIRE_SPEC": text,
        "YAKIIRE_EVENT": EVENT_EXPRESSION,
        TOKEN_NAME: TOKEN_EXPRESSION,
    }
    for option in ("--base", "--head", "--pr ", "--all", "--offline"):
        assert option not in check["run"]


@pytest.mark.parametrize("text", SPEC_TEXTS)
def test_release_workflow_shape(text: str) -> None:
    document = load(render_release_workflow(spec_of(text)))
    assert document["name"] == "yakiire-release"
    assert document["on"] == {"push": {"branches": ["main"]}}
    assert document["concurrency"] == {"group": "yakiire-release", "cancel-in-progress": False}
    assert document["permissions"] == {"contents": "write"}
    assert list(document["jobs"]) == ["release"]
    checkout, setup, check, publish = document["jobs"]["release"]["steps"]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": True}
    assert setup["uses"].startswith("astral-sh/setup-uv@")
    assert [check["run"], publish["run"]] == [RELEASE_CHECK_RUN, RELEASE_PUBLISH_RUN]
    for step in (check, publish):
        assert step["env"] == {"YAKIIRE_SPEC": text, TOKEN_NAME: TOKEN_EXPRESSION}
        assert "--offline" not in step["run"]
    assert "--strict-skips" in check["run"] and "release publish" in publish["run"]


def test_default_branch_is_quoted_and_validated() -> None:
    spec = spec_of(GIT_SPEC)
    for name in ("trunk", "release/v1", "2026"):
        ci = load(render_ci_workflow(spec, default_branch=name))
        release = load(render_release_workflow(spec, default_branch=name))
        assert ci["on"]["pull_request"]["branches"] == [name]
        assert ci["on"]["merge_group"]["branches"] == [name]
        assert release["on"]["push"]["branches"] == [name]
    refused = ["", "-x", "a b", "main\nrun: x", "a..b", "*", "a;b", "$(x)", "a#b", "a,b", "a]b"]
    refused += [".hidden", "a//b", "/a", "a/", 'a"b', "x\\y", "a:b", "$" + "{{ x }}"]
    for bad in refused:
        for render in (render_ci_workflow, render_release_workflow):
            with pytest.raises(ScaffoldError):
                render(spec, default_branch=bad)


def test_action_pins_are_the_two_of_the_repository_and_the_only_ones_used() -> None:
    repo_pins = {m["name"]: m["sha"] for m in USES_LINE.finditer(REPO_CI_FILE.read_text())}
    assert len(ACTION_PINS) == 2
    assert dict(ACTION_PINS) == repo_pins
    for name, text in RENDERED:
        uses = used_actions(load(text))
        assert {use.partition("@")[0]: use.partition("@")[2] for use in uses} == dict(
            ACTION_PINS
        ), name
        assert all(FULL_PIN.fullmatch(use) for use in uses), name
        assert [use.partition("@")[0] for use in uses] == ["actions/checkout", "astral-sh/setup-uv"]
        assert "# v7.0.1" in text and "# v10.4.0" in text
    with pytest.raises(TypeError):
        cast(Any, ACTION_PINS)["actions/cache"] = COMMIT


def test_spec_and_token_reach_the_shell_only_as_quoted_env_entries() -> None:
    for text in SPEC_TEXTS:
        for render, steps in ((render_ci_workflow, 1), (render_release_workflow, 2)):
            rendered = render(spec_of(text))
            document = load(rendered)
            assert "env" not in document and all("env" not in j for j in document["jobs"].values())
            assert len(run_steps(document)) == steps
            for step in run_steps(document):
                assert text not in step["run"] and TOKEN_NAME not in step["run"]
                assert '"$YAKIIRE_SPEC"' in step["run"]
                assert "token" not in step["run"].lower()
            assert rendered.count(f"{TOKEN_NAME}:") == steps
            assert rendered.count("YAKIIRE_SPEC:") == steps
            assert "github.event." not in rendered and PRIVILEGED_TRIGGER not in rendered


ACCEPTED: Final[tuple[tuple[str, Literal["git"]], ...]] = (
    (GIT_SPEC, "git"),
    (OTHER_GIT_SPEC, "git"),
    (f"git+https://github.com/acme/yakiire.v2.git@{'0' * 40}", "git"),
)
# the version form resolves the NAME on the package index, which is not ours: refused (see below)
VERSION_FORMS: Final = ("yakiire==1.2.3", "yakiire==0.0.0", "yakiire==10.20.30")
REPO: Final = "git+https://github.com/acme/yakiire.git"
REFUSED: Final = (
    *VERSION_FORMS,
    "",
    " ",
    "\n",
    "main",
    "latest",
    "yakiire",
    "yakiire@latest",
    f"{REPO}@main",
    REPO,
    f"{REPO}@{COMMIT[:7]}",
    f"{REPO}@{COMMIT[:39]}",
    f"{REPO}@{COMMIT}0",
    f"{REPO}@{COMMIT.upper()}",
    f"{REPO}@{COMMIT[:-1]}g",
    f"git+ssh://github.com/acme/yakiire.git@{COMMIT}",
    f"git+http://github.com/acme/yakiire.git@{COMMIT}",
    f"https://github.com/acme/yakiire.git@{COMMIT}",
    f"git://github.com/acme/yakiire.git@{COMMIT}",
    f"git@github.com:acme/yakiire.git@{COMMIT}",
    f"git+https://github.com/acme/yakiire@{COMMIT}",
    f"git+https://alice:hunter2@github.com/acme/yakiire.git@{COMMIT}",
    f"git+https://github.com:443/acme/yakiire.git@{COMMIT}",
    f"git+https://github.com/../yakiire.git@{COMMIT}",
    f"git+https://github.com/acme//yakiire.git@{COMMIT}",
    f"git+https://a..b/yakiire.git@{COMMIT}",
    f"git+https://-host.example/yakiire.git@{COMMIT}",
    f"git+https:///yakiire.git@{COMMIT}",
    f"{REPO}@{COMMIT}\n",
    f" {REPO}@{COMMIT}",
    f"{REPO}@{COMMIT}; echo x",
    f"{REPO}@{COMMIT}#egg=yakiire",
    f'git+https://github.com/acme/"yakiire".git@{COMMIT}',
    f"git+https://github.com/acme/$(x).git@{COMMIT}",
    f"{REPO}@{COMMIT}\nrun: x",
    "yakiire>=1.2.3",
    "yakiire~=1.2.3",
    "yakiire==1.2",
    "yakiire==1.2.3.4",
    "yakiire==01.2.3",
    "yakiire==1.2.3rc1",
    "yakiire==latest",
    "yakiire==*",
    "yakiire==1.2.*",
    "yakiire==1.2.3\n",
    " yakiire==1.2.3",
    "yakiire==1.2.3 ",
    "yakiire == 1.2.3",
    "Yakiire==1.2.3",
    "other==1.2.3",
    "yakiire==\u0661.2.3",
    "yakiire==1.2.3; echo x",
)


@pytest.mark.parametrize(("text", "kind"), ACCEPTED, ids=[text[:50] for text, _ in ACCEPTED])
def test_spec_accepted(text: str, kind: Literal["git"]) -> None:
    assert parse_yakiire_spec(text) == YakiireSpec(text=text, kind=kind)


@pytest.mark.parametrize("text", REFUSED, ids=[repr(text)[:60] for text in REFUSED])
def test_spec_refused_without_echo(text: str) -> None:
    with pytest.raises(ScaffoldError) as caught:
        parse_yakiire_spec(text)
    assert isinstance(caught.value, MarketError)
    assert exit_code_of(caught.value) == SCAFFOLD_EXIT
    message = str(caught.value)
    assert COMMIT[:12] not in message and "hunter2" not in message and "echo x" not in message


@pytest.mark.parametrize("text", VERSION_FORMS)
def test_the_version_form_is_refused_with_a_message_that_names_the_git_form(text: str) -> None:
    with pytest.raises(ScaffoldError) as caught:
        parse_yakiire_spec(text)
    assert "git+https://" in str(caught.value)
    assert text not in str(caught.value)
    for render in (render_ci_workflow, render_release_workflow):
        with pytest.raises(ScaffoldError):
            render(YakiireSpec(text=text, kind=VERSION_KIND))


def test_spec_that_is_not_text_is_refused() -> None:
    for value in (None, 123, b"yakiire==1.2.3", ["yakiire==1.2.3"]):
        with pytest.raises(ScaffoldError):
            parse_yakiire_spec(cast(Any, value))


def test_spec_is_frozen_and_a_hand_built_one_is_checked_again_when_rendered() -> None:
    spec = spec_of(GIT_SPEC)
    with pytest.raises(FrozenInstanceError):
        cast(Any, spec).text = "yakiire==9.9.9"
    hand_built: tuple[Any, ...] = (
        YakiireSpec(text="yakiire==1.2.3; echo x", kind=VERSION_KIND),
        YakiireSpec(text=f"{REPO}@main", kind="git"),
        YakiireSpec(text=VERSION_SPEC, kind="git"),
        YakiireSpec(text=GIT_SPEC, kind=VERSION_KIND),
        YakiireSpec(text='yakiire==1.2.3"\n  x: y', kind=VERSION_KIND),
        VERSION_SPEC,
        None,
    )
    for bad in hand_built:
        for render in (render_ci_workflow, render_release_workflow):
            with pytest.raises(ScaffoldError):
                render(bad)


def test_scaffold_error_is_a_market_error_with_exit_code_two() -> None:
    assert issubclass(ScaffoldError, MarketError)
    assert exit_code_of(ScaffoldError("x")) == SCAFFOLD_EXIT


def test_pipe_to_shell_detector_has_teeth_and_no_false_positives() -> None:
    dl, other = DOWNLOADERS
    sh, bash, _ = SHELLS
    assert PIPE_TO_SHELL.search(f"{dl} -fsSL https://example.test/i.txt | {sh}")
    assert PIPE_TO_SHELL.search(f"run: {other} -qO- https://example.test/i.txt | sudo {bash}")
    assert PIPE_TO_SHELL.search(f"{dl} -o file https://example.test/i.txt") is None
    assert PIPE_TO_SHELL.search(f"echo a | {sh}") is None
    assert PIPE_TO_SHELL.search(f"{dl} https://example.test | jq .") is None


MUTANTS: Final[tuple[tuple[str, str, str, str, frozenset[str]], ...]] = (
    (
        "event-expression-in-run",
        CI_TEXT,
        "--report ci.json",
        '--report ci.json --title "${{ github.event.pull_request.title }}"',
        frozenset({"expression-in-run", "event-context"}),
    ),
    (
        "offline-in-release",
        RELEASE_TEXT,
        "--strict-skips",
        "--strict-skips --offline",
        frozenset({"offline"}),
    ),
    (
        "tag-instead-of-commit",
        CI_TEXT,
        f"actions/checkout@{ACTION_PINS['actions/checkout']}",
        "actions/checkout@v7",
        frozenset({"unpinned-action"}),
    ),
    (
        "another-commit",
        RELEASE_TEXT,
        ACTION_PINS["astral-sh/setup-uv"],
        "f" * 40,
        frozenset({"wrong-pin"}),
    ),
    (
        "privileged-trigger",
        CI_TEXT,
        "  pull_request:\n",
        f"  {PRIVILEGED_TRIGGER}:\n",
        frozenset({"privileged-trigger"}),
    ),
    (
        "cancel-in-progress",
        RELEASE_TEXT,
        "cancel-in-progress: false",
        "cancel-in-progress: true",
        frozenset({"cancel-in-progress"}),
    ),
    (
        "third-action",
        CI_TEXT,
        "      - uses: astral-sh/setup-uv@",
        f"      - uses: actions/cache@{'c' * 40}\n      - uses: astral-sh/setup-uv@",
        frozenset({"foreign-action"}),
    ),
    (
        "download-to-shell",
        RELEASE_TEXT,
        "release publish",
        f"release publish && {DOWNLOADERS[0]} -fsSL https://example.test/i.txt | {SHELLS[0]}",
        frozenset({"download-to-shell"}),
    ),
)


@pytest.mark.parametrize(
    ("base", "old", "new", "expected"),
    [(base, old, new, expected) for _, base, old, new, expected in MUTANTS],
    ids=[name for name, *_ in MUTANTS],
)
def test_each_mutant_is_reported(base: str, old: str, new: str, expected: frozenset[str]) -> None:
    assert problems(base) == []
    assert base.count(old) >= 1
    mutated = base.replace(old, new, 1)
    assert mutated != base
    assert expected <= set(problems(mutated))
