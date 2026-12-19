"""core.proc, review finding PROC-2, fix round: the allow-list rows of ARGUMENT_RULES are pinned.

test_proc_arguments.py shows that a row accepts what it lists and refuses what it does not list.
Both checks read the row itself, so a row that is widened (an option added to it) still passes them.
Six such widenings survived: git ls-remote or git fetch with --upload-pack, git read-tree with -u,
git update-index with --chmod, git status with --output and gh attestation verify with --hostname.
Two pins close the gap, and each one is enough alone:

* a snapshot: the switches, the valued options and the refused prefixes of every row are written out
  a second time below, and the table of proc.py must equal them exactly;
* a refusal matrix: every option that writes a file, starts a program or forces something is
  refused by every row in each of its three spellings, always as
  [verb, option, (value,) "--", positional], so that the option is the only thing that can be the
  reason for the refusal.

Changing a row is therefore a deliberate act in two places: the table in proc.py and ROW_SNAPSHOT.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.core.test_proc_arguments import ENTRIES, accepted
from yakiire.core import proc
from yakiire.core.proc import ProcRefused


@dataclass(frozen=True)
class Pinned:
    switches: frozenset[str]
    valued: frozenset[str]
    refused_prefixes: tuple[str, ...]


def pinned(switches: str = "", valued: str = "", refused: tuple[str, ...] = ()) -> Pinned:
    return Pinned(frozenset(switches.split()), frozenset(valued.split()), refused)


ROW_SNAPSHOT: dict[tuple[str, ...], Pinned] = {
    ("git", "clone"): pinned("--bare --quiet -q --no-tags --single-branch", "--depth --branch"),
    ("git", "fetch"): pinned("--quiet -q --no-tags", "--depth"),
    ("git", "ls-remote"): pinned("--heads --tags --quiet -q"),
    ("git", "archive"): pinned(valued="--format --prefix"),
    ("git", "rev-parse"): pinned(
        "--show-toplevel --is-inside-work-tree --verify --git-dir", "--git-path"
    ),
    ("git", "init"): pinned("--bare --quiet -q"),
    ("git", "show"): pinned(),
    ("git", "ls-tree"): pinned("-r -z -l --long --name-only --full-tree"),
    ("git", "diff"): pinned(
        "--name-only --name-status -z --no-ext-diff --no-textconv --no-renames --quiet --exit-code",
        "--diff-filter",
    ),
    ("git", "status"): pinned("--porcelain --short -s -z --branch -b --no-renames"),
    ("git", "cat-file"): pinned("-s -t -e -p"),
    ("git", "rev-list"): pinned("--first-parent --reverse --count", "--max-count"),
    ("git", "hash-object"): pinned("-w --stdin --no-filters"),
    ("git", "read-tree"): pinned("--empty"),
    ("git", "update-index"): pinned("--add --remove --index-info -z", "--cacheinfo"),
    ("git", "write-tree"): pinned(),
    ("git", "commit-tree"): pinned(valued="-p -m"),
    ("git", "tag"): pinned("-a --list -l", "-m"),
    ("git", "push"): pinned(
        "--porcelain --atomic --no-verify --dry-run -n --quiet -q", refused=("+", ":")
    ),
    ("gh", "attestation", "verify"): pinned(
        "--deny-self-hosted-runners",
        "--repo --owner --signer-workflow --source-ref --format --predicate-type --bundle",
    ),
    ("gh", "api"): pinned("--paginate --silent --slurp --include", "--jq --method"),
    ("gh", "pr", "create"): pinned("--draft", "--title --body --base --head --repo"),
}
ROW_KEYS = sorted(ROW_SNAPSHOT)
ROW_IDS = [" ".join(key) for key in ROW_KEYS]

# every option that writes a file, starts a program, copies a template or forces something
DANGEROUS = (
    "--upload-pack",
    "--receive-pack",
    "--exec",
    "--output",
    "--template",
    "--textconv",
    "--ext-diff",
    "-u",
    "--chmod",
    "--hostname",
    "-S",
    "-d",
    "--force",
)


def spellings(option: str) -> dict[str, list[str]]:
    """The three ways a row could come to accept `option`; the positional is always behind `--`."""
    return {
        "as a switch": [option, "--", "positional"],
        "as a valued option": [option, "v", "--", "positional"],
        "glued to its value": [f"{option}=v", "--", "positional"],
    }


# --- the snapshot ---------------------------------------------------------------------------------


def test_the_table_and_the_snapshot_have_the_same_rows() -> None:
    assert set(proc.ARGUMENT_RULES) == set(ROW_SNAPSHOT)


@pytest.mark.parametrize("key", ROW_KEYS, ids=ROW_IDS)
def test_a_row_has_exactly_the_switches_of_the_snapshot(key: tuple[str, ...]) -> None:
    row, expected = proc.ARGUMENT_RULES[key], ROW_SNAPSHOT[key]
    assert sorted(row.switches - expected.switches) == [], "switches added to the row"
    assert sorted(expected.switches - row.switches) == [], "switches taken out of the row"


@pytest.mark.parametrize("key", ROW_KEYS, ids=ROW_IDS)
def test_a_row_has_exactly_the_valued_options_of_the_snapshot(key: tuple[str, ...]) -> None:
    row, expected = proc.ARGUMENT_RULES[key], ROW_SNAPSHOT[key]
    assert sorted(row.valued - expected.valued) == [], "valued options added to the row"
    assert sorted(expected.valued - row.valued) == [], "valued options taken out of the row"


@pytest.mark.parametrize("key", ROW_KEYS, ids=ROW_IDS)
def test_a_row_has_exactly_the_refused_prefixes_of_the_snapshot(key: tuple[str, ...]) -> None:
    assert proc.ARGUMENT_RULES[key].refused_prefixes == ROW_SNAPSHOT[key].refused_prefixes


def test_the_snapshot_lists_no_dangerous_option() -> None:
    listed = {
        (" ".join(key), option)
        for key, row in ROW_SNAPSHOT.items()
        for option in (row.switches | row.valued) & set(DANGEROUS)
    }
    assert listed == set()


# --- the refusal matrix ---------------------------------------------------------------------------


@pytest.mark.parametrize("key", ROW_KEYS, ids=ROW_IDS)
def test_a_row_refuses_every_dangerous_option_in_every_spelling(
    key: tuple[str, ...], tmp_path: Path
) -> None:
    program, words = key[0], list(key[1:])
    # the control: without the option the same call passes, so only the option can be the reason
    assert accepted(program, [*words, "--", "positional"], tmp_path)
    widened = [
        f"{option} {how}"
        for option in DANGEROUS
        for how, tail in spellings(option).items()
        if accepted(program, [*words, *tail], tmp_path)
    ]
    assert widened == []


WIDENINGS = [
    pytest.param(
        "git", ["ls-remote", "--upload-pack", "/tmp/p", "--", "origin"], id="ls-remote-valued"
    ),
    pytest.param(
        "git", ["ls-remote", "--upload-pack=/tmp/p", "--", "origin"], id="ls-remote-glued"
    ),
    pytest.param("git", ["fetch", "--upload-pack", "--", "origin"], id="fetch-switch"),
    pytest.param("git", ["fetch", "--upload-pack", "/tmp/p", "--", "origin"], id="fetch-valued"),
    pytest.param("git", ["fetch", "--upload-pack=/tmp/p", "--", "origin"], id="fetch-glued"),
    pytest.param("git", ["read-tree", "-u", "--", "HEAD"], id="read-tree-u"),
    pytest.param("git", ["update-index", "--chmod", "--", "f"], id="update-index-chmod-switch"),
    pytest.param(
        "git", ["update-index", "--chmod", "+x", "--", "f"], id="update-index-chmod-value"
    ),
    pytest.param("git", ["update-index", "--chmod=+x", "--", "f"], id="update-index-chmod-glued"),
    pytest.param("git", ["status", "--output", "/tmp/o", "--", "x"], id="status-output-valued"),
    pytest.param("git", ["status", "--output=/tmp/o", "--", "x"], id="status-output-glued"),
    pytest.param(
        "gh",
        ["attestation", "verify", "--hostname", "evil.example", "--", "s"],
        id="attestation-hostname",
    ),
]


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(("program", "tail"), WIDENINGS)
def test_the_widenings_the_verifier_found_are_refused_by_every_entry_point(
    entry: Any, program: str, tail: list[str], tmp_path: Path
) -> None:
    with pytest.raises(ProcRefused):
        entry(program, tail, tmp_path)
    assert not (tmp_path / "marker").exists()


# --- the refused prefixes -------------------------------------------------------------------------

PREFIX_CASES = [
    pytest.param(key, prefix, id=f"{' '.join(key)} {prefix}")
    for key, row in sorted(ROW_SNAPSHOT.items())
    for prefix in row.refused_prefixes
]


def test_the_only_row_with_refused_prefixes_is_the_push() -> None:
    assert {key for key, row in ROW_SNAPSHOT.items() if row.refused_prefixes} == {("git", "push")}


@pytest.mark.parametrize(("key", "prefix"), PREFIX_CASES)
def test_a_positional_that_starts_with_a_refused_prefix_is_refused(
    key: tuple[str, ...], prefix: str, tmp_path: Path
) -> None:
    program, words = key[0], list(key[1:])
    assert accepted(program, [*words, "--", "origin", "main"], tmp_path)
    assert not accepted(program, [*words, "--", "origin", f"{prefix}main"], tmp_path)
    assert not accepted(program, [*words, "--", f"{prefix}origin", "main"], tmp_path)
