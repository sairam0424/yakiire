"""The probe: every git argument list that milestone M1 uses is accepted by `core.proc` and by git.

The runner and the discovery code of the marketplace (units U18b, U19a, U19b) build these argument
lists. `core.proc` vets each one against its row of ARGUMENT_RULES, and git has to understand the
`--end-of-options` marker each of them carries. A form that proc or git refuses makes the unit that
needs it impossible, so this file runs each one against a real repository and checks the output
shape (and, where an id is printed, the id against a second computation, `gitrepo.oid_of`). It stays
as a regression test: a change of the proc rows or of the git version that breaks a form shows here
first, with the form named.

The repository is built by `tests/market/support/gitrepo.py` with plumbing only, under a private
HOME, so the owner's git configuration is never read. The process is started by `proc` alone and the
tests open no socket (the module binds the no-network fixture).
"""

import io
import tarfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.market.support import fixtures, gitrepo

no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]

FIRST_WHEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
SECOND_WHEN = datetime(2026, 1, 2, 12, 0, tzinfo=UTC)
FIRST_FILES = {"a.txt": b"one\n", "sub/b.txt": b"two\n", "skills/x/SKILL.md": b"---\n"}
SECOND_FILES = {"c.txt": b"new\n", "sub/b.txt": b"three\n", "skills/x/SKILL.md": b"---\n"}
MARKER = "--end-of-options"


@dataclass(frozen=True, slots=True)
class Probe:
    repo: gitrepo.Repo
    first: str
    second: str


@pytest.fixture(scope="module")
def probe(tmp_path_factory: pytest.TempPathFactory) -> Probe:
    repo = gitrepo.make_repo(tmp_path_factory.mktemp("probe"))
    first = gitrepo.commit_files(repo, FIRST_FILES, "first", FIRST_WHEN)
    second = gitrepo.commit_files(repo, SECOND_FILES, "second", SECOND_WHEN, [first])
    return Probe(repo, first, second)


def run_ok(
    target: Probe, args: list[str], *, stdin: bytes | None = None, env: dict[str, str] | None = None
) -> bytes:
    result = gitrepo.run_git(target.repo, args, stdin=stdin, env_extra=env)
    assert result.returncode == 0, (args, result.stderr)
    return result.stdout


def nul_records(output: bytes) -> list[str]:
    assert output.endswith(b"\0")
    return output.decode().split("\0")[:-1]


def test_rev_parse_verify_peels_a_branch_and_an_id_to_the_commit(probe: Probe) -> None:
    by_branch = run_ok(probe, ["rev-parse", "--verify", MARKER, "main^{commit}"])
    by_id = run_ok(probe, ["rev-parse", "--verify", MARKER, f"{probe.first}^{{commit}}"])
    assert by_branch == f"{probe.second}\n".encode()
    assert by_id == f"{probe.first}\n".encode()


def test_show_prints_a_file_at_a_ref(probe: Probe) -> None:
    by_id = run_ok(probe, ["show", MARKER, f"{probe.second}:sub/b.txt"])
    by_branch = run_ok(probe, ["show", MARKER, "main:c.txt"])
    assert by_id == b"three\n"
    assert by_branch == b"new\n"


def test_ls_tree_recursive_lists_every_file_with_its_size_and_id(probe: Probe) -> None:
    output = run_ok(probe, ["ls-tree", "-r", "-z", "-l", MARKER, probe.second])
    rows = {}
    for record in nul_records(output):
        meta, _, path = record.partition("\t")
        mode, kind, oid, size = meta.split()
        rows[path] = (mode, kind, oid, size)
    assert rows == {
        "c.txt": ("100644", "blob", gitrepo.oid_of("blob", b"new\n"), "4"),
        "skills/x/SKILL.md": ("100644", "blob", gitrepo.oid_of("blob", b"---\n"), "4"),
        "sub/b.txt": ("100644", "blob", gitrepo.oid_of("blob", b"three\n"), "6"),
    }


def test_ls_tree_of_a_subpath_lists_paths_relative_to_it(probe: Probe) -> None:
    output = run_ok(probe, ["ls-tree", "-r", "-z", "-l", MARKER, f"{probe.second}:sub"])
    paths = [record.partition("\t")[2] for record in nul_records(output)]
    assert paths == ["b.txt"]


def test_diff_name_status_names_added_deleted_and_modified_paths(probe: Probe) -> None:
    output = run_ok(
        probe,
        [
            "diff",
            "--name-status",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            MARKER,
            probe.first,
            probe.second,
        ],
    )
    fields = nul_records(output)
    assert list(zip(fields[0::2], fields[1::2], strict=True)) == [
        ("D", "a.txt"),
        ("A", "c.txt"),
        ("M", "sub/b.txt"),
    ]


def test_archive_of_a_subpath_is_a_tar_of_the_files_below_it(probe: Probe) -> None:
    output = run_ok(probe, ["archive", "--format=tar", MARKER, f"{probe.second}:sub"])
    with tarfile.open(fileobj=io.BytesIO(output), mode="r:") as archive:
        files = {m.name: archive.extractfile(m) for m in archive.getmembers() if m.isfile()}
        assert sorted(files) == ["b.txt"]
        handle = files["b.txt"]
        assert handle is not None
        assert handle.read() == b"three\n"


def test_tag_create_writes_a_lightweight_tag_for_the_commit(probe: Probe) -> None:
    name = "created--v1.0.0"
    assert run_ok(probe, ["tag", MARKER, name, probe.second]) == b""
    ref = probe.repo.git_dir / "refs" / "tags" / name
    assert ref.read_text(encoding="ascii") == f"{probe.second}\n"


def test_tag_list_prints_the_name_of_an_existing_tag_and_nothing_for_another(
    probe: Probe,
) -> None:
    gitrepo.write_ref(probe.repo, "refs/tags/listed--v1.0.0", probe.first)
    assert run_ok(probe, ["tag", "--list", MARKER, "listed--v1.0.0"]) == b"listed--v1.0.0\n"
    assert run_ok(probe, ["tag", "--list", MARKER, "absent--v1.0.0"]) == b""


def test_a_tag_peels_to_its_commit_and_an_unknown_one_ends_with_128_not_1(probe: Probe) -> None:
    gitrepo.write_ref(probe.repo, "refs/tags/peeled--v1.0.0", probe.first)
    found = run_ok(probe, ["rev-parse", "--verify", MARKER, "refs/tags/peeled--v1.0.0^{commit}"])
    assert found == f"{probe.first}\n".encode()
    missing = gitrepo.run_git(
        probe.repo, ["rev-parse", "--verify", MARKER, "refs/tags/absent--v1.0.0^{commit}"]
    )
    assert (missing.returncode, missing.stdout) == (128, b"")


def test_hash_object_writes_the_blob_it_reads_from_stdin(probe: Probe) -> None:
    payload = b"payload for the probe\n"
    printed = run_ok(probe, ["hash-object", "-w", "--stdin", "--no-filters"], stdin=payload)
    oid = gitrepo.oid_of("blob", payload)
    assert printed == f"{oid}\n".encode()
    assert run_ok(probe, ["show", MARKER, oid]) == payload


def test_a_temporary_index_builds_the_tree_the_object_text_describes(
    probe: Probe, tmp_path: Path
) -> None:
    index = {"GIT_INDEX_FILE": str(tmp_path / "index")}
    run_ok(probe, ["read-tree", "--empty"], env=index)
    empty = run_ok(probe, ["write-tree"], env=index)
    assert empty == f"{gitrepo.oid_of('tree', b'')}\n".encode()
    blob = run_ok(probe, ["hash-object", "-w", "--stdin", "--no-filters"], stdin=b"in tree\n")
    entry = f"100755,{blob.decode().strip()},tool.sh"
    run_ok(probe, ["update-index", "--add", "--cacheinfo", entry], env=index)
    tree = run_ok(probe, ["write-tree"], env=index)
    expected = gitrepo.tree_body({"tool.sh": ("100755", gitrepo.oid_of("blob", b"in tree\n"))})
    assert tree == f"{gitrepo.oid_of('tree', expected)}\n".encode()


def test_commit_tree_with_and_without_parents_gives_the_commit_the_text_describes(
    probe: Probe, tmp_path: Path
) -> None:
    index = {"GIT_INDEX_FILE": str(tmp_path / "index")}
    run_ok(probe, ["read-tree", "--empty"], env=index)
    blob = run_ok(probe, ["hash-object", "-w", "--stdin", "--no-filters"], stdin=b"x\n")
    entry = f"100644,{blob.decode().strip()},x.txt"
    run_ok(probe, ["update-index", "--add", "--cacheinfo", entry], env=index)
    tree = run_ok(probe, ["write-tree"], env=index).decode().strip()
    stamp = gitrepo.timestamp_text(SECOND_WHEN)
    identity = {
        "GIT_AUTHOR_NAME": gitrepo.AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_NAME": gitrepo.AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_COMMITTER_DATE": stamp,
    }
    parents = [probe.first, probe.second]
    merge = run_ok(
        probe,
        ["commit-tree", "-p", parents[0], "-p", parents[1], "-m", "merge", MARKER, tree],
        env=identity,
    )
    root = run_ok(probe, ["commit-tree", "-m", "root", MARKER, tree], env=identity)
    merge_text = gitrepo.commit_body(tree, parents, "merge", SECOND_WHEN)
    root_text = gitrepo.commit_body(tree, [], "root", SECOND_WHEN)
    assert merge == f"{gitrepo.oid_of('commit', merge_text)}\n".encode()
    assert root == f"{gitrepo.oid_of('commit', root_text)}\n".encode()
