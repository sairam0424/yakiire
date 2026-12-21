"""W5-U15: the arguments of `claude` through `core.proc` (D-8 stage 2, the claude half).

Before this unit proc vetted the arguments of git and gh only, so `claude plugin list extra`,
`claude plugin install x@y -s evil` or an interactive `claude --dangerously-skip-permissions` were
started as soon as the program name was on the allowed list. `core.proc_rules` now holds the exact
shapes that yakiire starts (the five builders of `install.adapters.claude`, `plugin list` with an
optional `--json`, and `--version`), and `run`, `spawn_detached` and `exec_replace` refuse every
other claude argv with `claude is refused: argument number N <reason>`: the program and the index
of the argument, never the argument.

Every start below goes through the real `proc.run` (or `exec_replace` and `spawn_detached`) and a
stub `claude` on an absolute PATH that records its argv, so a refusal is shown to have started
nothing, and an accepted argv is shown to arrive in the child as it was written.

PROPOSAL, decided by the unit (the contract text is silent): `install`, `update` and `uninstall`
accept the scope option or none. The builders always pass one, but test_runner.py starts
`claude plugin install x@y` through the real proc without a scope, so a required scope would turn
two existing tests red.
"""

import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, NoReturn

import pytest

from yakiire.core import proc, proc_rules
from yakiire.core.proc import ProcRefused
from yakiire.install.adapters import claude as adapter
from yakiire.install.errors import InstallError
from yakiire.install.runner import vet_name

TIMEOUT_S: Final = 30.0
CAP: Final = 1_048_576
SOURCE: Final = "/tmp/yk-w5-u15/market root"
NEEDLE: Final = "NEEDLE-u15-9d3f"
HOSTILE: Final = f"{SOURCE}/x; touch pwned $(id) `id` | cat > pwned2 & {NEEDLE}"
RECORDER: Final = """
import json, sys
with open(__LOG__, "a") as handle:
    handle.write(json.dumps(sys.argv[1:]) + "\\n")
print("ran")
"""


@dataclass(frozen=True)
class World:
    home: Path
    bin: Path
    log: Path
    env: dict[str, str]


def stub(folder: Path, name: str, body: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return path


@pytest.fixture
def world(tmp_path: Path) -> World:
    folder = tmp_path / "bin"
    log = tmp_path / "calls.jsonl"
    body = RECORDER.replace("__LOG__", repr(str(log)))
    for program in ("claude", "gemini"):
        stub(folder, program, body)
    return World(tmp_path, folder, log, {"PATH": str(folder), "HOME": str(tmp_path)})


def calls(world: World) -> list[list[str]]:
    if not world.log.exists():
        return []
    return [json.loads(line) for line in world.log.read_text(encoding="utf-8").splitlines()]


def start(world: World, argv: Sequence[str]) -> proc.RunResult:
    return proc.run(
        list(argv), cwd=world.home, env=world.env, timeout_s=TIMEOUT_S, max_output_bytes=CAP
    )


ACCEPTED = [
    pytest.param(adapter.marketplace_add_argv(Path(SOURCE), "user"), id="marketplace-add-user"),
    pytest.param(adapter.marketplace_add_argv(Path(SOURCE), "local"), id="marketplace-add-local"),
    pytest.param(adapter.marketplace_update_argv("acme"), id="marketplace-update"),
    pytest.param(adapter.install_argv("data-analyst", "acme", "user"), id="install-user"),
    pytest.param(adapter.install_argv("data-analyst", "acme", "local"), id="install-local"),
    pytest.param(adapter.update_argv("data-analyst", "acme", "project"), id="update-project"),
    pytest.param(adapter.uninstall_argv("data-analyst", "acme", "user"), id="uninstall-user"),
    pytest.param(adapter.LIST_ARGV, id="list-json"),
    pytest.param(("claude", "plugin", "list"), id="list"),
    pytest.param(("claude", "--version"), id="version"),
    pytest.param(("claude", "plugin", "install", "x@y"), id="install-without-a-scope"),
    pytest.param(("claude", "plugin", "install", "x@y", "--scope", "user"), id="long-scope"),
    pytest.param(("claude", "plugin", "install", "x@y", "--scope=local"), id="long-scope-equals"),
    pytest.param(("claude", "plugin", "update", "_x@7y", "-s", "project"), id="underscore-digit"),
    pytest.param(("claude", "plugin", "marketplace", "add", SOURCE, "--scope=user"), id="add-eq"),
    pytest.param(("claude", "plugin", "marketplace", "add", HOSTILE, "--scope", "user"), id="path"),
]


@pytest.mark.parametrize("argv", ACCEPTED)
def test_every_shape_that_yakiire_starts_passes_the_real_proc(
    world: World, argv: tuple[str, ...]
) -> None:
    result = start(world, argv)
    assert result.returncode == 0
    assert result.stdout == b"ran\n"
    assert calls(world) == [list(argv[1:])]


REFUSED = [
    pytest.param([], 1, id="no-argument-at-all"),
    pytest.param(["--dangerously-skip-permissions"], 1, id="skip-permissions"),
    pytest.param(["--version", "--debug"], 2, id="version-with-an-option"),
    pytest.param(["mcp", "add-json", "srv", '{"command": "x"}'], 1, id="mcp-add-json"),
    pytest.param(["plugin"], 2, id="plugin-alone"),
    pytest.param(["plugin", "nonsense"], 2, id="unknown-plugin-verb"),
    pytest.param(["plugin", "validate", SOURCE, "--json"], 2, id="validate"),
    pytest.param(["plugin", "marketplace"], 3, id="marketplace-alone"),
    pytest.param(["plugin", "marketplace", "remove", "x"], 3, id="marketplace-remove"),
    pytest.param(["plugin", "list", "extra"], 3, id="list-extra-positional"),
    pytest.param(["plugin", "list", "--json", "--json"], 4, id="list-json-twice"),
    pytest.param(["plugin", "list", "-s", "user"], 3, id="list-with-a-scope"),
    pytest.param(["plugin", "install", "x@y", "-s", "evil"], 5, id="bad-scope-short"),
    pytest.param(["plugin", "install", "x@y", "--scope", "evil"], 5, id="bad-scope-long"),
    pytest.param(["plugin", "install", "x@y", "--scope=evil"], 4, id="bad-scope-equals"),
    pytest.param(["plugin", "install", "x@y", "--scope="], 4, id="empty-scope-equals"),
    pytest.param(["plugin", "install", "x@y", "-s"], 5, id="scope-without-a-value"),
    pytest.param(["plugin", "install", "x@y", "-s", "-x"], 5, id="scope-value-is-an-option"),
    pytest.param(["plugin", "install", "x@y", "-s", "user", "-s", "user"], 6, id="scope-twice"),
    pytest.param(["plugin", "install", "x@y", "-s", "user", "--json"], 6, id="extra-after-scope"),
    pytest.param(["plugin", "install", "x@y", "-x"], 4, id="unknown-option"),
    pytest.param(["plugin", "install", "x@y", "extra"], 4, id="extra-positional"),
    pytest.param(["plugin", "install"], 3, id="no-key"),
    pytest.param(["plugin", "install", "x"], 3, id="key-without-at"),
    pytest.param(["plugin", "install", "a@b@c"], 3, id="key-with-two-ats"),
    pytest.param(["plugin", "install", "x/y@z"], 3, id="slash-in-the-key"),
    pytest.param(["plugin", "install", "-x@y"], 3, id="key-starts-with-a-hyphen"),
    pytest.param(["plugin", "install", f"{'a' * 101}@y"], 3, id="name-of-101-characters"),
    pytest.param(["plugin", "update", "x@y", "-s", "evil"], 5, id="update-bad-scope"),
    pytest.param(["plugin", "uninstall", "x@y", "-s", "evil"], 5, id="uninstall-bad-scope"),
    pytest.param(["plugin", "marketplace", "add", "relative/path", "--scope", "user"], 4, id="rel"),
    pytest.param(["plugin", "marketplace", "add", "-/x", "--scope", "user"], 4, id="hyphen-path"),
    pytest.param(["plugin", "marketplace", "add", SOURCE, "-s", "user"], 5, id="add-short-scope"),
    pytest.param(["plugin", "marketplace", "add", SOURCE], 5, id="add-without-a-scope"),
    pytest.param(
        ["plugin", "marketplace", "add", SOURCE, "--scope", "evil"], 6, id="add-bad-scope"
    ),
    pytest.param(["plugin", "marketplace", "add", SOURCE, "--scope=evil"], 5, id="add-bad-eq"),
    pytest.param(
        ["plugin", "marketplace", "add", SOURCE, "--scope", "user", "x"], 7, id="add-extra"
    ),
    pytest.param(["plugin", "marketplace", "update"], 4, id="update-without-a-name"),
    pytest.param(["plugin", "marketplace", "update", "a/b"], 4, id="update-slash-name"),
    pytest.param(["plugin", "marketplace", "update", "-x"], 4, id="update-hyphen-name"),
    pytest.param(["plugin", "marketplace", "update", "x", "y"], 5, id="update-extra"),
]


@pytest.mark.parametrize(("tail", "index"), REFUSED)
def test_every_other_argv_is_refused_by_the_index_before_anything_starts(
    world: World, tail: list[str], index: int
) -> None:
    with pytest.raises(ProcRefused) as caught:
        start(world, ["claude", *tail])
    assert str(caught.value).startswith(f"claude is refused: argument number {index} ")
    assert calls(world) == []


@pytest.mark.parametrize(("tail", "index"), REFUSED)
def test_the_rule_module_reports_the_same_index_and_no_argument(
    tail: list[str], index: int
) -> None:
    violation = proc_rules.claude_violation(tail)
    assert violation is not None
    assert violation[0] == index
    assert isinstance(violation[1], str)
    offending = tail[index - 1 : index]
    assert all(token not in violation[1] for token in offending if token)


@pytest.mark.parametrize(
    "tail",
    [
        ["plugin", "install", f"{NEEDLE}/x@y"],
        ["plugin", "install", f"x@y{NEEDLE}", "-s", NEEDLE],
        ["plugin", "marketplace", "add", NEEDLE, "--scope", "user"],
        ["plugin", "marketplace", "update", f"-{NEEDLE}"],
        ["plugin", "list", NEEDLE],
        [NEEDLE],
        ["plugin", NEEDLE],
    ],
)
def test_a_refusal_never_echoes_an_argument(world: World, tail: list[str]) -> None:
    with pytest.raises(ProcRefused) as caught:
        start(world, ["claude", *tail])
    assert NEEDLE not in str(caught.value)
    assert NEEDLE not in repr(caught.value)
    assert calls(world) == []


def test_a_shell_character_in_the_allowed_path_argument_stays_literal(world: World) -> None:
    argv = ["claude", "plugin", "marketplace", "add", HOSTILE, "--scope", "user"]
    assert start(world, argv).returncode == 0
    assert calls(world) == [argv[1:]]
    assert not (world.home / "pwned").exists()
    assert not (world.home / "pwned2").exists()


@pytest.mark.parametrize(
    "path",
    ["/a\0b", "/a\0", "\0/a", "/\0"],
    ids=["nul-inside", "nul-last", "nul-first", "nul-after-root"],
)
def test_the_rule_module_itself_refuses_a_nul_in_the_path_argument(path: str) -> None:
    """claude_violation is public: proc._vet_argv refuses a NUL before the rules run, but the
    rule module must not depend on that order, so it is asked with an otherwise absolute path."""
    violation = proc_rules.claude_violation(
        ["plugin", "marketplace", "add", path, "--scope", "user"]
    )
    assert violation is not None
    assert violation[0] == 4
    assert "\0" not in violation[1]
    assert (
        proc_rules.claude_violation(["plugin", "marketplace", "add", "/a/b", "--scope", "user"])
        is None
    )


NAMES = [
    "a",
    "_a",
    "7zip",
    "a.b_c-1",
    "A_Z.9",
    "a-",
    "a" * 100,
    "a" * 101,
    "-x",
    ".x",
    "x/y",
    "x y",
    "x\ny",
    "x;y",
    "x@y",
    "é",
    "",
]


@pytest.mark.parametrize("name", NAMES)
def test_the_name_rule_is_exactly_as_permissive_as_vet_name(name: str) -> None:
    try:
        vet_name("plugin", name)
        accepted = True
    except InstallError:
        accepted = False
    assert (
        proc_rules.claude_violation(["plugin", "marketplace", "update", name]) is None
    ) == accepted
    assert (
        proc_rules.claude_violation(["plugin", "install", f"{name}@{name}"]) is None
    ) == accepted


def test_the_name_list_holds_names_of_both_kinds() -> None:
    kinds = set()
    for name in NAMES:
        try:
            vet_name("plugin", name)
            kinds.add(True)
        except InstallError:
            kinds.add(False)
    assert kinds == {True, False}


@pytest.mark.parametrize("scope", ["user", "project", "local"])
def test_the_three_scopes_pass_in_every_spelling(scope: str) -> None:
    for spelling in (["-s", scope], ["--scope", scope], [f"--scope={scope}"]):
        assert proc_rules.claude_violation(["plugin", "install", "x@y", *spelling]) is None
    assert (
        proc_rules.claude_violation(["plugin", "marketplace", "add", SOURCE, "--scope", scope])
        is None
    )


def test_the_accepted_scopes_are_exactly_the_three_of_the_contract() -> None:
    assert proc_rules.SCOPES == ("user", "project", "local")


# `managed` is a scope claude reports in its registry (REGISTRY_SCOPES) but yakiire never passes
# on the command line, so it is the value a widened rule would be tempted to add.
NOT_SCOPES = ["managed", "User", "USER", "Local", "", " user", "user ", "users", "all", "global"]
SCOPE_SPELLINGS = [
    pytest.param(("-s",), id="short"),
    pytest.param(("--scope",), id="long"),
    pytest.param(("--scope=",), id="long-equals"),
]


def scope_options(spelling: tuple[str, ...], value: str) -> list[str]:
    if spelling[0] == "--scope=":
        return [f"--scope={value}"]
    return [*spelling, value]


@pytest.mark.parametrize("verb", ["install", "update", "uninstall"])
@pytest.mark.parametrize("spelling", SCOPE_SPELLINGS)
@pytest.mark.parametrize("value", NOT_SCOPES)
def test_a_value_outside_the_three_scopes_is_refused_in_every_spelling(
    verb: str, spelling: tuple[str, ...], value: str
) -> None:
    tail = ["plugin", verb, "x@y", *scope_options(spelling, value)]
    violation = proc_rules.claude_violation(tail)
    assert violation is not None
    assert violation[0] == (4 if spelling[0] == "--scope=" else 5)
    assert "managed" not in violation[1]


@pytest.mark.parametrize("spelling", [SCOPE_SPELLINGS[1], SCOPE_SPELLINGS[2]])
@pytest.mark.parametrize("value", NOT_SCOPES)
def test_marketplace_add_refuses_a_value_outside_the_three_scopes_in_both_spellings(
    spelling: tuple[str, ...], value: str
) -> None:
    tail = ["plugin", "marketplace", "add", SOURCE, *scope_options(spelling, value)]
    violation = proc_rules.claude_violation(tail)
    assert violation is not None
    assert violation[0] == (5 if spelling[0] == "--scope=" else 6)


@pytest.mark.parametrize("value", NOT_SCOPES)
def test_a_scope_outside_the_three_never_reaches_a_started_claude(world: World, value: str) -> None:
    with pytest.raises(ProcRefused, match="claude is refused: argument number "):
        start(world, ["claude", "plugin", "install", "x@y", "-s", value])
    assert calls(world) == []


def test_the_shapes_are_the_ones_of_the_contract() -> None:
    words = {shape.words for shape in proc_rules.CLAUDE_SHAPES}
    assert words == {
        ("--version",),
        ("plugin", "list"),
        ("plugin", "install"),
        ("plugin", "update"),
        ("plugin", "uninstall"),
        ("plugin", "marketplace", "add"),
        ("plugin", "marketplace", "update"),
    }
    assert isinstance(proc_rules.CLAUDE_SHAPES, tuple)


def test_the_git_and_gh_rows_are_untouched_and_claude_has_none() -> None:
    assert {key[0] for key in proc.ARGUMENT_RULES} == {"git", "gh"}


def test_claude_by_an_absolute_trusted_path_is_vetted_the_same_way(world: World) -> None:
    path = str(world.bin / "claude")
    ok = proc.run(
        [path, "--version"],
        cwd=world.home,
        env=world.env,
        timeout_s=TIMEOUT_S,
        max_output_bytes=CAP,
        trusted_dirs=[world.bin],
    )
    assert ok.returncode == 0
    assert calls(world) == [["--version"]]
    with pytest.raises(ProcRefused, match="claude is refused: argument number 2 "):
        proc.run(
            [path, "--version", "--debug"],
            cwd=world.home,
            env=world.env,
            timeout_s=TIMEOUT_S,
            max_output_bytes=CAP,
            trusted_dirs=[world.bin],
        )
    assert calls(world) == [["--version"]]


def never_exec(file: str, argv: list[str], env: dict[str, str]) -> NoReturn:
    raise AssertionError(f"exec_replace started {file}")


def test_exec_replace_and_spawn_detached_refuse_the_same_argv(world: World) -> None:
    with pytest.raises(ProcRefused, match="claude is refused: argument number 1 "):
        proc.exec_replace(
            ["claude", "--dangerously-skip-permissions"], world.env, execvpe=never_exec
        )
    with pytest.raises(ProcRefused, match="claude is refused: argument number 1 "):
        proc.spawn_detached(
            ["claude"], cwd=world.home, env=world.env, log_path=world.home / "detached.log"
        )
    assert calls(world) == []


def test_the_other_agent_programs_keep_only_the_generic_checks(world: World) -> None:
    result = start(world, ["gemini", "any", "--thing", "at-all"])
    assert result.returncode == 0
    assert calls(world) == [["any", "--thing", "at-all"]]
