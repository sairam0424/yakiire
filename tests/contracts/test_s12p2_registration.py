"""The root registers `lock` and `scan baseline` (S12 part 2, docs step): what a user can reach.

`lock` and `scan baseline` are mounted lazily (see `_DeferredTyper` in `src/yakiire/cli.py`), so
the tree Typer builds is the only place where the registration can be seen. Pinned here:

- the root holds `lock` once, and `scan` holds `baseline` once, each as a group with the
  commands the design names (no more, no fewer);
- the help of each of the two groups opens with the sentence its README row carries (CT-22), so
  a changed help string or a changed row is one failing comparison;
- the help pages render in a plain terminal, and the terminal-rule paragraph is on the page;
- a call through the root that stops at a usage error creates nothing in a clean home;
- building the whole command tree loads the two command modules (so this is not vacuous) and
  neither the database library nor the YAML library.

Every call that reads Typer or Rich help runs in a plain terminal (no colour, 200 columns, no CI
marker), so the result does not depend on the runner, the width or the clock; HOME is a folder of
the test, never the real one.
"""

import ast
import functools
import json
import re
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest
import typer.core
import typer.main
from typer.testing import CliRunner

from tests.contracts.test_docs_support import command_at, option_names, read_doc, section, squash
from tests.supplychain.lock_support import GOLDEN_BYTES
from tests.support.adversarial import cli_environment
from yakiire.cli import app
from yakiire.supplychain import lock_help

# Copied, not imported, from tests/install/support/adapters_cli.py (PLAIN_HELP_ENV) with the
# runner variables a CI job sets: a runner that forces colour splits `--flag` between escape codes.
PLAIN_HELP_ENV: Final[Mapping[str, str | None]] = {
    "CI": None,
    "GITHUB_ACTIONS": None,
    "FORCE_COLOR": None,
    "PY_COLORS": None,
    "TERMINAL_WIDTH": None,
    "NO_COLOR": "1",
    "TERM": "dumb",
    "COLUMNS": "200",
}

README: Final = "README.md"
PROBE_TIMEOUT_S: Final = 60.0
LOCK_COMMANDS: Final = frozenset(
    {"status", "ledger", "policy", "check", "approve", "remove", "add", "verify", "diff", "revoke"}
)
LEDGER_COMMANDS: Final = frozenset({"show", "verify"})
POLICY_COMMANDS: Final = frozenset({"show", "check"})
HEAVY_PREFIXES: Final = ("sqlite3", "_sqlite3", "ruamel")
NEW_COMMAND_MODULES: Final = ("yakiire.supplychain.cli_lock", "yakiire.supplychain.cli_baseline")


def _group_at(*words: str) -> typer.core.TyperGroup:
    """The group the words name, from the root of the command tree Typer builds."""
    current = typer.main.get_command(app)
    for word in words:
        assert isinstance(current, typer.core.TyperGroup), word
        current = current.commands[word]
    assert isinstance(current, typer.core.TyperGroup), words
    return current


def _readme_row(words: str) -> str:
    """The text of the README table row whose first cell is the command `yakiire <words>`."""
    pattern = re.compile(rf"^\| `yakiire {re.escape(words)}` \| (.+?) \|$", re.MULTILINE)
    found = pattern.findall(read_doc(README))
    assert len(found) == 1, f"{words}: {len(found)} rows"
    return squash(found[0])


def _first_paragraph(text: str | None) -> str:
    assert text, "the group has no help"
    return squash(text.split("\n\n")[0])


def _invoke(arguments: list[str], env: Mapping[str, str | None] | None = None) -> tuple[int, str]:
    result = CliRunner().invoke(app, arguments, env=dict(env or PLAIN_HELP_ENV))
    return result.exit_code, result.output


def test_the_root_registers_lock_once() -> None:
    names = [group.name for group in app.registered_groups]
    assert names.count("lock") == 1
    assert "lock" in _group_at().commands


def test_scan_registers_baseline_with_add() -> None:
    scan = _group_at("scan")
    assert list(scan.commands).count("baseline") == 1
    assert set(_group_at("scan", "baseline").commands) == {"add"}


def test_the_lock_group_has_exactly_these_commands() -> None:
    assert set(_group_at("lock").commands) == LOCK_COMMANDS
    assert set(_group_at("lock", "ledger").commands) == LEDGER_COMMANDS
    assert set(_group_at("lock", "policy").commands) == POLICY_COMMANDS


@pytest.mark.parametrize(
    ("words", "sentence"),
    [
        ("lock", lock_help.GROUP_HELP),
        ("scan baseline", lock_help.BASELINE_GROUP_HELP),
    ],
)
def test_each_group_help_equals_its_readme_row(words: str, sentence: str) -> None:
    assert _readme_row(words) == squash(sentence)
    group = _group_at(*words.split())
    assert _first_paragraph(group.help) == squash(sentence)


def test_lock_and_baseline_help_pages_render_in_a_plain_terminal() -> None:
    code, page = _invoke(["lock", "--help"])
    assert code == 0
    assert "Usage" in page
    assert squash(lock_help.TERMINAL_RULE_NOTE) in squash(page)
    code, page = _invoke(["scan", "baseline", "--help"])
    assert code == 0
    assert "Usage" in page
    assert squash(lock_help.BASELINE_GROUP_HELP) in squash(page)


def test_baseline_commands_through_the_root_touch_nothing_in_a_clean_home(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    env = {**PLAIN_HELP_ENV, "HOME": str(home)}
    for arguments, expected in (
        (["scan", "baseline", "--help"], 0),
        (["scan", "baseline", "add", "--help"], 0),
        (["scan", "baseline", "add"], 2),
    ):
        code, _ = _invoke(arguments, env)
        assert code == expected, arguments
    assert list(home.iterdir()) == []
    assert [path.name for path in tmp_path.iterdir()] == ["home"]


def test_the_lock_modules_load_only_when_a_group_is_looked_into(tmp_path: Path) -> None:
    script = (
        "import json, sys\n"
        "import yakiire.cli as cli\n"
        "import typer.main\n"
        "before = set(sys.modules)\n"
        "root = typer.main.get_command(cli.app)\n"
        "built = set(sys.modules) - before\n"
        "list(root.commands['lock'].commands)\n"
        "list(root.commands['scan'].commands['baseline'].commands)\n"
        "walked = set(sys.modules) - before\n"
        "print(json.dumps({'built': sorted(built), 'walked': sorted(walked)}))\n"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", script],
        cwd=tmp_path,
        env=cli_environment(None, home=tmp_path),
        capture_output=True,
        text=True,
        timeout=PROBE_TIMEOUT_S,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    added = json.loads(done.stdout)
    assert [name for name in added["built"] if name.startswith("yakiire.supplychain")] == []
    for module in NEW_COMMAND_MODULES:
        assert module in added["walked"], f"{module} was not loaded, so the check proves nothing"
    heavy = sorted(name for name in added["walked"] if name.startswith(HEAVY_PREFIXES))
    assert heavy == []


LOCK_SECTION: Final = "Lock the skills you reviewed"
LOCK_ROW: Final = re.compile(r"^\| `((?:lock|scan baseline)[^`]*)` \| (.+) \|$", re.MULTILINE)
YAKIIRE_ROW: Final = re.compile(r"^\| `yakiire", re.MULTILINE)
DOCUMENTS: Final = ("README.md", "SECURITY.md", "CHANGELOG.md")
# What the build plan calls its parts (a wave, a queue, a tranche, a finding or decision id): a
# reader of the documents has no use for them. Words are matched in any case, ids as written.
BUILD_PLAN_LABEL: Final = re.compile(
    r"(?i:wave \d|docs? queue|tranche)"
    r"|\bDQ\d|\bS12G-\d|\bPROC-\d|\bOD-W2|\bJ\d\b|\bD-(?:6|7a|9|10)\b"
)


def _registered_leaves() -> dict[tuple[str, ...], str]:
    """Each leaf command of `lock` and `scan baseline`, with the summary its group page shows."""
    found: dict[tuple[str, ...], str] = {}
    pending = [
        (("lock",), _group_at("lock")),
        (("scan", "baseline"), _group_at("scan", "baseline")),
    ]
    while pending:
        words, group = pending.pop()
        for name, command in group.commands.items():
            if isinstance(command, typer.core.TyperGroup):
                pending.append(((*words, name), command))
            else:
                found[(*words, name)] = squash(command.short_help or "")
    return found


def test_the_lock_table_ties_to_the_registered_commands_both_ways() -> None:
    """The table lists every leaf command of the two groups once, with the summary of its help."""
    body = section(read_doc(README), LOCK_SECTION)
    assert YAKIIRE_ROW.search(body) is None, "a row of this table must not start with yakiire"
    shown: dict[tuple[str, ...], str] = {}
    for first_cell, text in LOCK_ROW.findall(body):
        words = tuple(word for word in first_cell.split() if not word.isupper())
        assert words not in shown, f"{first_cell}: two rows"
        shown[words] = squash(text)
    registered = _registered_leaves()
    assert len(registered) == 13
    assert sorted(shown) == sorted(registered)
    assert shown == registered


def test_no_new_text_names_a_build_plan_label() -> None:
    """No document names a part of the build plan (green on the base, so a mutant shows it)."""
    hits = [
        f"{name}: {found.group(0)!r}"
        for name in DOCUMENTS
        for found in BUILD_PLAN_LABEL.finditer(read_doc(name))
    ]
    assert hits == []


SECURITY: Final = "SECURITY.md"
LIMITS_SECTION: Final = "Known limits (these are documented behaviour, not bugs)"
SRC_ROOT: Final = Path(__file__).resolve().parents[2] / "src" / "yakiire"
POLICY_MODULE: Final = "supplychain/policy.py"
GATE_MODULE: Final = "supplychain/gate.py"
VERIFY_MODULE: Final = "supplychain/verify.py"
SANCTION_CALLERS: Final = (GATE_MODULE, VERIFY_MODULE)
POLICY_IMPORT_MARKERS: Final = ("supplychain.policy", "supplychain import policy")
# What SECURITY.md says does nothing yet. Each name must stay inside the policy module: a second
# reader (a gate, a command, a report) turns the test red and the sentence has to be rewritten.
# `fail_on` is the key a policy file holds; `effective_fail_on` is the property that answers for it.
INERT_NAMES: Final = ("effective_fail_on", "tenant_domains", "unsanctioned")


@functools.cache
def _sources() -> dict[str, str]:
    """The text of every Python file under src/yakiire, by path relative to it."""
    return {
        path.relative_to(SRC_ROOT).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(SRC_ROOT.rglob("*.py"))
    }


def _files_containing(name: str) -> set[str]:
    return {path for path, text in _sources().items() if name in text}


def test_security_holds_the_help_notes_verbatim() -> None:
    """Each help note is the end of one bullet of the known limits, word for word."""
    bullets = [
        squash(line)
        for line in section(read_doc(SECURITY), LIMITS_SECTION).splitlines()
        if line.startswith("- **")
    ]
    for note in (lock_help.TERMINAL_RULE_NOTE, lock_help.INERT_KEY_NOTE):
        holders = [each for each in bullets if each.endswith(squash(note))]
        assert len(holders) == 1, squash(note)


def test_the_inert_policy_keys_have_no_reader_outside_policy() -> None:
    """Nothing but the policy module names the keys and the sanction that SECURITY.md calls inert.

    The tenant domains and the effective fail-on value are read, merged and written back by the
    policy module and by nothing else; no module that imports the policy module names `fail_on`;
    and the sanction `unsanctioned` is named only where it is worked out.
    """
    for name in INERT_NAMES:
        assert _files_containing(name) == {POLICY_MODULE}, name
    importers = {
        path
        for path, text in _sources().items()
        if any(marker in text for marker in POLICY_IMPORT_MARKERS)
    }
    assert importers, "no module imports the policy module, so the check proves nothing"
    assert (_files_containing("fail_on") & (importers | {POLICY_MODULE})) == {POLICY_MODULE}
    # The two modules that call the function working the sanction out: the gate (it reports the
    # answer and denies on forbidden) and the verifier (it denies on forbidden). Neither decides on
    # any other answer: the next test reads their syntax trees. A third caller turns this red.
    assert _files_containing("sanction_for") == {POLICY_MODULE, *SANCTION_CALLERS}


def _names_sanction(side: ast.expr) -> bool:
    """An operand that is the sanction of a finding or the answer of the function."""
    if isinstance(side, ast.Attribute):
        return side.attr == "sanction"
    return (
        isinstance(side, ast.Call)
        and isinstance(side.func, ast.Name)
        and side.func.id == "sanction_for"
    )


@pytest.mark.parametrize("module", SANCTION_CALLERS)
def test_the_callers_decide_on_a_forbidden_sanction_and_on_no_other(module: str) -> None:
    """Every comparison of a sanction in them is with the constant `forbidden`, never a set."""
    tree = ast.parse(_sources()[module])
    compares = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Compare)
        and any(_names_sanction(side) for side in (node.left, *node.comparators))
    ]
    assert compares, f"{module} compares no sanction, so the check proves nothing"
    for node in compares:
        others = [side for side in (node.left, *node.comparators) if not _names_sanction(side)]
        assert len(others) == 1
        assert isinstance(others[0], ast.Constant)
        assert others[0].value == "forbidden"
    matches = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Match) and _names_sanction(node.subject)
    ]
    assert matches == []


FEED_LIMIT_TITLE: Final = "A revocation feed is not signed"
LEDGER_LIMIT_TITLE: Final = "The ledger has no key"
GIT_LIMIT_TITLE: Final = "Git reads the configuration of the folder it runs in"
SCALE_LIMIT_TITLE: Final = "A long ledger is slow to check"
PROC_MODULE: Final = "core/proc.py"
SLOW_TEST: Final = SRC_ROOT.parents[1] / "tests" / "supplychain" / "test_w5_ledger_scale_slow.py"
# The git keys the bullet on the folder's own configuration names: the first three are switched
# off by the process helper, the rest are the ones its docstring says can still name a program.
GIT_KEYS_SWITCHED_OFF: Final = ("core.fsmonitor", "core.hooksPath", "protocol.ext.allow")
GIT_KEYS_STILL_OPEN: Final = (
    "core.sshCommand",
    "core.pager",
    "diff.external",
    "credential.helper",
)
MEASURED_SENTENCE: Final = re.compile(
    r"chain of ([\d,]+) events was measured at under ([\d.]+) seconds to append to, "
    r"under ([\d.]+) seconds to answer an approval query and under ([\d.]+) seconds to verify"
)
LIMITS_SENTENCE: Final = re.compile(r"fails above (\d+), (\d+) and (\d+) seconds")


def _limit_bullet(title: str) -> str:
    """The text of the one bullet of the known limits that opens with `**<title>.**`."""
    opening = f"- **{title}.**"
    found = [
        squash(line)
        for line in section(read_doc(SECURITY), LIMITS_SECTION).splitlines()
        if line.startswith(opening)
    ]
    assert len(found) == 1, f"{title}: {len(found)} bullets"
    return found[0]


def _slow_test_constant(name: str) -> float:
    """A constant of the slow ledger test, read as text so that no slow module is imported."""
    found = re.findall(rf"^{name}: Final = ([0-9_.]+)$", SLOW_TEST.read_text("utf-8"), re.MULTILINE)
    assert len(found) == 1, name
    return float(found[0].replace("_", ""))


def test_security_names_the_ledger_limit_with_things_the_help_knows() -> None:
    """The two reasons and the option the bullet names exist in the code and in the command."""
    bullet = _limit_bullet(LEDGER_LIMIT_TITLE)
    for reason, home in (
        ("ledger_tampered", "supplychain/gate.py"),
        ("mirror_truncated", "supplychain/ledger.py"),
    ):
        assert f"`{reason}`" in bullet, reason
        assert home in _files_containing(reason), reason
    verify = _group_at("lock", "ledger").commands["verify"]
    assert "--anchor" in {flag for param in verify.params for flag in param.opts}
    assert "`lock ledger verify`" in bullet
    assert "`--anchor`" in bullet


def test_the_feed_limit_names_the_command_and_the_option_that_exist() -> None:
    """`lock revoke` takes `--import`, and the bullet says who wrote the feed is not checked."""
    bullet = _limit_bullet(FEED_LIMIT_TITLE)
    revoke = _group_at("lock").commands["revoke"]
    assert "--import" in {flag for param in revoke.params for flag in param.opts}
    assert "`lock revoke`" in bullet
    assert "`--import`" in bullet
    assert "not who wrote it" in bullet


def test_the_git_limit_names_only_keys_the_process_helper_knows() -> None:
    """Each key the bullet names is switched off, or listed as still open, by core/proc.py."""
    bullet = _limit_bullet(GIT_LIMIT_TITLE)
    helper = _sources()[PROC_MODULE]
    for key in (*GIT_KEYS_SWITCHED_OFF, *GIT_KEYS_STILL_OPEN):
        assert key in helper, key
    for key in ("core.fsmonitor", "core.hooksPath", *GIT_KEYS_STILL_OPEN):
        assert key in bullet, key


def test_the_ledger_scale_numbers_are_the_limits_of_the_slow_test() -> None:
    """The event count and the three limits of the sentence are the constants of the slow test."""
    bullet = _limit_bullet(SCALE_LIMIT_TITLE)
    measured = MEASURED_SENTENCE.search(bullet)
    limits = LIMITS_SENTENCE.search(bullet)
    assert measured is not None, bullet
    assert limits is not None, bullet
    count, *seen = measured.groups()
    assert int(count.replace(",", "")) == _slow_test_constant("EVENT_COUNT")
    stated = [float(each) for each in limits.groups()]
    assert stated == [
        _slow_test_constant("APPEND_LIMIT_SECONDS"),
        _slow_test_constant("APPROVALS_LIMIT_SECONDS"),
        _slow_test_constant("VERIFY_LIMIT_SECONDS"),
    ]
    # A measurement above its own limit would make the sentence contradict itself.
    assert all(float(each) < limit for each, limit in zip(seen, stated, strict=True))


CHANGELOG: Final = "CHANGELOG.md"
ADDED_SECTION: Final = "Added"
DIFFERENCES_SECTION: Final = "Differences from the design document"
BASELINE_ADD: Final = ("scan", "baseline", "add")
NO_APPROVAL_YET: Final = "No command records an approval yet"
SPEC_GOLDEN_BYTES: Final = "842"
CHOICE_OPTIONS: Final = ("--tier",)
CHOICE_REASONS: Final = ("lock_write_failed",)


def _changelog_bullets(title: str) -> list[str]:
    """The bullets of one section of the changelog, each as one line of squashed text."""
    return [
        squash(line)
        for line in section(read_doc(CHANGELOG), title).splitlines()
        if line.startswith("- ")
    ]


def _the_bullet_holding(bullets: list[str], phrase: str) -> str:
    found = [each for each in bullets if phrase in each]
    assert len(found) == 1, f"{phrase!r}: {len(found)} bullets"
    return found[0]


def test_the_changelog_names_the_choices_and_the_golden_difference() -> None:
    """The two bullets of the differences name only what the code has, and the sizes of the lock."""
    differences = _changelog_bullets(DIFFERENCES_SECTION)
    choices = _the_bullet_holding(differences, "`scan baseline add`")
    options = option_names(*BASELINE_ADD)
    for name in CHOICE_OPTIONS:
        assert f"`{name}`" in choices, name
        assert name in options, name
    tier = [
        param
        for param in command_at(*BASELINE_ADD).params
        if isinstance(param, typer.core.TyperOption) and "--tier" in param.opts
    ]
    assert len(tier) == 1
    assert (tier[0].help or "").startswith("Required.")
    known_reasons = squash(lock_help.EXIT_CODE_PARAGRAPH)
    for reason in CHOICE_REASONS:
        assert f"`{reason}`" in choices, reason
        assert reason in known_reasons, reason
    golden = _the_bullet_holding(differences, "lock file")
    # The example now has the size the document states: one figure, three times, and no other.
    assert str(GOLDEN_BYTES) == SPEC_GOLDEN_BYTES
    assert re.findall(r"\b\d{3}\b", golden) == [SPEC_GOLDEN_BYTES] * 3


def test_the_changelog_no_longer_says_that_no_command_records_an_approval() -> None:
    """The baseline bullet ends on the sentence for the command that now records one."""
    assert NO_APPROVAL_YET not in squash(read_doc(CHANGELOG))
    added = _changelog_bullets(ADDED_SECTION)
    baseline = _the_bullet_holding(added, "A baseline (`--baseline`)")
    assert baseline.endswith("The command that records an approval asks for your own terminal.")
    commands = _the_bullet_holding(added, "`yakiire scan baseline add`")
    assert "no command withdraws one" in commands


def test_security_no_longer_says_that_no_command_records_an_approval() -> None:
    """The baseline limit says who records an approval now, and the old sentence is gone."""
    assert NO_APPROVAL_YET not in squash(read_doc(SECURITY))
    assert "The command that records an approval asks for your own terminal" in squash(
        read_doc(SECURITY)
    )


def test_the_changelog_names_every_command_it_adds() -> None:
    """Each command of the two groups appears in the bullet that says the two groups are new."""
    bullet = _the_bullet_holding(_changelog_bullets(ADDED_SECTION), "`yakiire lock`")
    assert "`yakiire scan baseline add`" in bullet
    for word in LOCK_COMMANDS | LEDGER_COMMANDS | POLICY_COMMANDS:
        assert re.search(rf"\b{word}\b", bullet), word
    assert set(_group_at("scan", "baseline").commands) == {"add"}
