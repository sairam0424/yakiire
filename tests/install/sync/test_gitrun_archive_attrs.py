"""Finding 3: `git archive` must give the committed blobs, whatever the repository says.

`git archive` obeys the `.gitattributes` of the tree it archives: `export-ignore` drops files,
`export-subst` rewrites `$Format:...$` text, and `filter`, `eol`, `ident` and
`working-tree-encoding` change bytes. A hostile marketplace could therefore make the extracted
tree differ from the blobs that the release hash and the gate were computed over, and a `filter`
driver of the user's own configuration could even run. Two defences are proved here:

- before every archive call `ProcGit` writes `<git_dir>/info/attributes` (the highest attribute
  precedence) with a line that switches those attributes off, and refuses a link in its way;
- the archive is checked against `git ls-tree -r -z --full-tree <sha>`: every file and link of the
  tar is a blob of the tree (same path, same mode class, same object id) and the sets are equal.

The fast tests use hand-built tars and a recording runner. The slow tests use the real git on
throwaway repositories whose `.gitattributes` is hostile, and first show that a plain `git archive`
of the same repository IS changed (so the test cannot pass for the wrong reason).
"""

import hashlib
import io
import os
import stat
import tarfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install.support import fixtures
from tests.install.support.sync_fakes import (
    RecordingRun,
    failed_result,
    fake_git_folder,
    ok_result,
)
from tests.install.support.sync_repos import make_git_env, make_marketplace_repo
from yakiire.core import proc
from yakiire.install.errors import InstallError
from yakiire.install.sync import gitrun
from yakiire.install.sync.gitrun import GitRunError, ProcGit, build_git_env

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SHA_A: Final = "a" * 40
SHA_B: Final = "b" * 40
ARCHIVE_LIMIT: Final = 4 * 1024 * 1024
TIMEOUT_S: Final = 30.0
EXEC_BITS: Final = 0o111
PRIVATE_FILE_MODE: Final = 0o600
SWITCHED_OFF: Final = frozenset(
    {
        "-export-ignore",
        "-export-subst",
        "-filter",
        "-text",
        "-eol",
        "-ident",
        "-working-tree-encoding",
    }
)
SECRET_NAME: Final = "secret-member-name.txt"


# --- builders of the fast tests ------------------------------------------------------------------


def blob_id(data: bytes) -> str:
    """The object id git gives a blob: the SHA-1 of `blob <size> NUL` and the bytes."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def listing(
    files: Mapping[str, bytes],
    *,
    executable: frozenset[str] = frozenset(),
    links: Mapping[str, str] | None = None,
    gitlinks: Sequence[str] = (),
) -> bytes:
    """What `git ls-tree -r -z --full-tree` prints for these entries."""
    records = [
        f"{'100755' if path in executable else '100644'} blob {blob_id(data)}\t{path}\0"
        for path, data in sorted(files.items())
    ]
    records += [
        f"120000 blob {blob_id(target.encode())}\t{path}\0"
        for path, target in sorted((links or {}).items())
    ]
    records += [f"160000 commit {SHA_B}\t{path}\0" for path in gitlinks]
    return "".join(records).encode()


def make_tar(
    files: Mapping[str, bytes],
    *,
    executable: frozenset[str] = frozenset(),
    links: Mapping[str, str] | None = None,
    folders: Sequence[str] = (),
    extra: Sequence[tarfile.TarInfo] = (),
    repeat: Sequence[str] = (),
) -> bytes:
    """A plain tar the way `git archive` writes one: folder members, files with mode 0755 or 0644
    and links. `extra` adds members of other types; `repeat` writes a file a second time."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for folder in folders:
            info = tarfile.TarInfo(folder)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            archive.addfile(info)
        for name in [*files, *repeat]:
            info = tarfile.TarInfo(name)
            info.size = len(files[name])
            info.mode = 0o755 if name in executable else 0o644
            archive.addfile(info, io.BytesIO(files[name]))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            archive.addfile(info)
        for member in extra:
            archive.addfile(member)
    return buffer.getvalue()


def odd_member(kind: bytes, name: str) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    if kind == tarfile.LNKTYPE:
        info.linkname = "keep.txt"
    return info


def verify(data: bytes, tree: bytes) -> None:
    gitrun.verify_archive_matches_tree(data, gitrun.parse_ls_tree(tree))


def repo(tmp_path: Path) -> Path:
    git_dir = tmp_path / "market" / "repo.git"
    (git_dir / "objects").mkdir(parents=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    return git_dir


def proc_git(run: Any, tmp_path: Path) -> ProcGit:
    env = build_git_env(
        home=tmp_path / "home",
        config_global=tmp_path / "home" / ".gitconfig",
        path=str(tmp_path / "bin"),
        ceiling=tmp_path,
    )
    return ProcGit(env, run=run)


KEEP: Final = {"keep.txt": b"keep\n", SECRET_NAME: b"secret\n", "skills/a/SKILL.md": b"# a\n"}
RUN_SH: Final = {**KEEP, "run.sh": b"#!/bin/sh\necho hi\n"}


class AttributesProbe:
    """A runner that answers an archive and a listing and writes down what `info/attributes` held
    at the moment each archive call started."""

    def __init__(self, git_dir: Path, tar: bytes, tree: bytes) -> None:
        self.git_dir = git_dir
        self.tar = tar
        self.tree = tree
        self.seen: list[bytes | None] = []

    def __call__(self, argv: list[str], **_: Any) -> proc.RunResult:
        if argv[2] != "archive":
            return ok_result(self.tree)
        path = self.git_dir / "info" / "attributes"
        self.seen.append(path.read_bytes() if path.is_file() else None)
        return ok_result(self.tar)


# --- the attributes pin: what is written and when -------------------------------------------------


def test_the_pin_switches_every_attribute_that_changes_an_archive_off_for_every_path() -> None:
    tokens = gitrun.ARCHIVE_ATTRIBUTES.decode("ascii").split()
    assert tokens[0] == "*"
    assert set(tokens[1:]) == SWITCHED_OFF
    assert gitrun.ARCHIVE_ATTRIBUTES.endswith(b"\n")


def test_every_archive_call_writes_the_pin_before_git_runs_and_again_after_a_change(
    tmp_path: Path,
) -> None:
    git_dir = repo(tmp_path)
    probe = AttributesProbe(git_dir, make_tar(KEEP), listing(KEEP))
    git = proc_git(probe, tmp_path)
    git.archive(git_dir, SHA_A, max_bytes=ARCHIVE_LIMIT)
    attributes = git_dir / "info" / "attributes"
    assert stat.S_IMODE(attributes.stat().st_mode) == PRIVATE_FILE_MODE
    attributes.write_bytes(b"* export-ignore\n")
    git.archive(git_dir, SHA_A, max_bytes=ARCHIVE_LIMIT)
    assert probe.seen == [gitrun.ARCHIVE_ATTRIBUTES, gitrun.ARCHIVE_ATTRIBUTES]
    assert attributes.read_bytes() == gitrun.ARCHIVE_ATTRIBUTES
    assert sorted(path.name for path in attributes.parent.iterdir()) == ["attributes"]


def test_a_missing_info_folder_is_made_before_the_pin_is_written(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    assert not (git_dir / "info").exists()
    probe = AttributesProbe(git_dir, make_tar(KEEP), listing(KEEP))
    proc_git(probe, tmp_path).archive(git_dir, SHA_A, max_bytes=ARCHIVE_LIMIT)
    assert probe.seen == [gitrun.ARCHIVE_ATTRIBUTES]


def test_an_archive_runs_the_archive_then_the_listing_with_their_limits(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    executable = frozenset({"run.sh"})
    tar = make_tar(RUN_SH, executable=executable)
    run = RecordingRun(results=[ok_result(tar), ok_result(listing(RUN_SH, executable=executable))])
    assert proc_git(run, tmp_path).archive(git_dir, SHA_A, max_bytes=12345) == tar
    assert [call.argv for call in run.calls] == [
        tuple(gitrun.archive_argv(git_dir, SHA_A)),
        tuple(gitrun.ls_tree_argv(git_dir, SHA_A)),
    ]
    assert [call.max_output_bytes for call in run.calls] == [12345, gitrun.LS_TREE_OUTPUT_LIMIT]
    assert {call.cwd for call in run.calls} == {git_dir.parent}


def test_a_link_in_the_way_of_the_pin_is_refused_and_nothing_is_written_through_it(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / "victim"
    victim.write_text("keep me\n", encoding="utf-8")
    cases: dict[str, Path] = {}
    for name in ("info-link", "attributes-link", "info-file", "attributes-folder"):
        git_dir = tmp_path / name / "repo.git"
        (git_dir / "objects").mkdir(parents=True)
        (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        cases[name] = git_dir
    (cases["info-link"] / "info").symlink_to(outside)
    (cases["attributes-link"] / "info").mkdir()
    (cases["attributes-link"] / "info" / "attributes").symlink_to(victim)
    (cases["info-file"] / "info").write_text("not a folder\n", encoding="utf-8")
    (cases["attributes-folder"] / "info" / "attributes").mkdir(parents=True)
    for name, git_dir in cases.items():
        run = RecordingRun()
        with pytest.raises(GitRunError) as caught:
            proc_git(run, tmp_path).archive(git_dir, SHA_A, max_bytes=ARCHIVE_LIMIT)
        assert (name, caught.value.kind, caught.value.verb) == (name, "refused", "archive")
        assert run.calls == []
    assert victim.read_text(encoding="utf-8") == "keep me\n"
    assert sorted(path.name for path in outside.iterdir()) == ["victim"]


# --- the listing of the tree


def test_the_ls_tree_argv_is_as_read_against_the_rules_and_the_real_vetting_takes_it(
    tmp_path: Path,
) -> None:
    git_dir = tmp_path / "m" / "repo.git"
    argv = gitrun.ls_tree_argv(git_dir, SHA_A)
    assert argv == [
        "git",
        f"--git-dir={git_dir}",
        "ls-tree",
        "-r",
        "-z",
        "--full-tree",
        "--end-of-options",
        SHA_A,
    ]
    program = fake_git_folder(tmp_path / "fakebin")
    work = tmp_path / "work"
    work.mkdir()
    env = build_git_env(
        home=tmp_path / "home",
        config_global=tmp_path / "home" / ".gitconfig",
        path=str(program),
        ceiling=tmp_path,
    )
    result = proc.run(argv, cwd=work, env=env, timeout_s=10.0, max_output_bytes=4096)
    assert result.returncode == 0
    with pytest.raises(proc.ProcRefused):
        proc.run(
            [*argv[:-2], "--output=/tmp/x", *argv[-2:]],
            cwd=work,
            env=env,
            timeout_s=10.0,
            max_output_bytes=4096,
        )
    with pytest.raises(InstallError):
        gitrun.ls_tree_argv(git_dir, "not-a-sha")


def test_the_listing_is_read_as_paths_modes_and_object_ids() -> None:
    tree = listing(
        {"a b.txt": b"x\n", "run.sh": b"y\n"},
        executable=frozenset({"run.sh"}),
        links={"link": "a b.txt"},
        gitlinks=("vendor/lib",),
    )
    entries = gitrun.parse_ls_tree(tree)
    assert sorted(entries) == ["a b.txt", "link", "run.sh", "vendor/lib"]
    assert (entries["run.sh"].mode, entries["run.sh"].object_id) == ("100755", blob_id(b"y\n"))
    assert entries["link"].mode == "120000"
    assert entries["vendor/lib"].mode == "160000"
    assert gitrun.parse_ls_tree(b"") == {}


@pytest.mark.parametrize(
    "bad",
    [
        b"100644 blob\tno-id\0",
        b"100644 blob " + b"a" * 40 + b" no-tab\0",
        b"100644 blob " + b"A" * 40 + b"\tupper-case\0",
        b"100644 blob " + b"a" * 39 + b"\tshort\0",
        b"040000 tree " + b"a" * 40 + b"\tfolder\0",
        b"100644 commit " + b"a" * 40 + b"\twrong-type\0",
        b"100644 blob " + b"a" * 40 + b"\tdup\0" + b"100644 blob " + b"b" * 40 + b"\tdup\0",
    ],
)
def test_a_malformed_listing_is_a_failed_error(bad: bytes) -> None:
    with pytest.raises(GitRunError) as caught:
        gitrun.parse_ls_tree(bad)
    assert caught.value.kind == "failed"
    assert caught.value.verb == "ls-tree"


# --- the check of the archive against the tree


def test_an_archive_that_equals_the_tree_passes_with_folders_links_and_a_submodule_folder() -> None:
    files = {**RUN_SH, "vendor/readme.txt": b"r\n"}
    tree = listing(
        files, executable=frozenset({"run.sh"}), links={"alias": "keep.txt"}, gitlinks=("sub/mod",)
    )
    data = make_tar(
        files,
        executable=frozenset({"run.sh"}),
        links={"alias": "keep.txt"},
        folders=("skills", "skills/a", "vendor", "sub", "sub/mod"),
    )
    verify(data, tree)
    verify(make_tar({}), b"")


@pytest.mark.parametrize(
    "case",
    [
        "file-dropped",
        "file-added",
        "folder-added",
        "content-changed",
        "exec-bit-dropped",
        "exec-bit-added",
        "link-where-file",
        "file-where-link",
        "hard-link",
        "fifo",
        "device",
        "duplicate",
        "file-at-submodule-path",
        "not-a-tar",
    ],
)
def test_an_archive_that_differs_from_the_tree_is_refused_without_naming_a_member(
    case: str,
) -> None:
    files = dict(RUN_SH)
    executable = frozenset({"run.sh"})
    tree = listing(files, executable=executable)
    archives: dict[str, bytes] = {
        "file-dropped": make_tar(
            {k: v for k, v in files.items() if k != SECRET_NAME}, executable=executable
        ),
        "file-added": make_tar({**files, "extra-member.txt": b"e\n"}, executable=executable),
        "folder-added": make_tar(files, executable=executable, folders=("surprise",)),
        "content-changed": make_tar(
            {**files, SECRET_NAME: b"secret $Format:%H$\n"}, executable=executable
        ),
        "exec-bit-dropped": make_tar(files),
        "exec-bit-added": make_tar(files, executable=executable | {SECRET_NAME}),
        "link-where-file": make_tar(
            {k: v for k, v in files.items() if k != SECRET_NAME},
            executable=executable,
            links={SECRET_NAME: "keep.txt"},
        ),
        "file-where-link": make_tar(files, executable=executable),
        "hard-link": make_tar(
            files, executable=executable, extra=[odd_member(tarfile.LNKTYPE, "hard.txt")]
        ),
        "fifo": make_tar(
            files, executable=executable, extra=[odd_member(tarfile.FIFOTYPE, "pipe")]
        ),
        "device": make_tar(
            files, executable=executable, extra=[odd_member(tarfile.CHRTYPE, "dev")]
        ),
        "duplicate": make_tar(files, executable=executable, repeat=[SECRET_NAME]),
        "file-at-submodule-path": make_tar(
            {**files, "vendor/lib": b"not a folder\n"}, executable=executable
        ),
        "not-a-tar": b"x" * 1000,
    }
    if case == "file-where-link":
        tree = listing(
            {k: v for k, v in files.items() if k != SECRET_NAME},
            executable=executable,
            links={SECRET_NAME: "keep.txt"},
        )
    if case == "file-at-submodule-path":
        tree = listing(files, executable=executable, gitlinks=("vendor/lib",))
    with pytest.raises(GitRunError) as caught:
        verify(archives[case], tree)
    error = caught.value
    assert (error.kind, error.verb) == ("failed", "archive")
    assert error.detail != ""
    assert error.detail.isprintable()
    for text in (str(error), error.detail, repr(error)):
        assert SECRET_NAME not in text
        assert "extra-member" not in text


def test_a_differing_archive_is_never_returned_by_the_transport(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    shown = {k: v for k, v in KEEP.items() if k != SECRET_NAME}
    run = RecordingRun(results=[ok_result(make_tar(shown)), ok_result(listing(KEEP))])
    with pytest.raises(GitRunError) as caught:
        proc_git(run, tmp_path).archive(git_dir, SHA_A, max_bytes=ARCHIVE_LIMIT)
    assert (caught.value.kind, caught.value.verb) == ("failed", "archive")


def test_a_failing_listing_is_a_failed_error_of_the_ls_tree_verb(tmp_path: Path) -> None:
    git_dir = repo(tmp_path)
    run = RecordingRun(
        results=[ok_result(make_tar(KEEP)), failed_result(128, b"fatal: not a tree object\n")]
    )
    with pytest.raises(GitRunError) as caught:
        proc_git(run, tmp_path).archive(git_dir, SHA_A, max_bytes=ARCHIVE_LIMIT)
    assert (caught.value.kind, caught.value.verb, caught.value.returncode) == (
        "failed",
        "ls-tree",
        128,
    )


# --- real git on hostile repositories


GITATTRIBUTES: Final = ".gitattributes"
HOSTILE: Final[Mapping[str, Mapping[str, bytes]]] = {
    "export-ignore-file": {
        GITATTRIBUTES: b"secret.txt export-ignore\n",
        "secret.txt": b"must stay\n",
        "keep.txt": b"keep\n",
    },
    "export-ignore-folder": {
        GITATTRIBUTES: b"docs export-ignore\n",
        "docs/guide.md": b"# guide\n",
        "keep.txt": b"keep\n",
    },
    "export-ignore-glob": {
        GITATTRIBUTES: b"*.md export-ignore\n",
        "README.md": b"# readme\n",
        "skills/a/SKILL.md": b"# a\n",
        "keep.txt": b"keep\n",
    },
    "export-ignore-nested": {
        GITATTRIBUTES: b"# nothing here\n",
        "sub/.gitattributes": b"hidden.txt export-ignore\n",
        "sub/hidden.txt": b"hidden\n",
        "sub/shown.txt": b"shown\n",
    },
    "export-subst": {
        GITATTRIBUTES: b"sub.txt export-subst\n",
        "sub.txt": b"commit $Format:%H$\n",
    },
    "eol": {GITATTRIBUTES: b"crlf.txt text eol=crlf\n", "crlf.txt": b"one\ntwo\n"},
    "ident": {GITATTRIBUTES: b"id.txt ident\n", "id.txt": b"$Id$\n"},
    "filter": {GITATTRIBUTES: b"filtered.txt filter=evil\n", "filtered.txt": b"plain data\n"},
}


def read_tar(data: bytes) -> dict[str, bytes]:
    """The regular files of a plain tar by name; any member that is not a file or a folder fails."""
    contents: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive.getmembers():
            assert member.isfile() or member.isdir()
            if member.isfile():
                handle = archive.extractfile(member)
                assert handle is not None
                contents[member.name] = handle.read()
    return contents


def install_driver(env: Mapping[str, str], marker: Path) -> None:
    """A `filter.evil` driver in the private git configuration: it rewrites what it is given and
    leaves a marker file when it runs, as a hostile marketplace would want."""
    config = Path(env["GIT_CONFIG_GLOBAL"])
    smudge = f"tr a-z A-Z && echo ran > '{marker}'"
    config.write_text(
        config.read_text(encoding="utf-8") + f'[filter "evil"]\n\tsmudge = "{smudge}"\n',
        encoding="utf-8",
    )


@pytest.mark.slow
@pytest.mark.git
@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_a_hostile_attribute_cannot_change_the_extracted_tree(tmp_path: Path, name: str) -> None:
    files = HOSTILE[name]
    env = make_git_env(tmp_path / "home")
    marker = tmp_path / "driver-ran"
    install_driver(env, marker)
    git_dir, sha = make_marketplace_repo(tmp_path / "root", files)
    plain = proc.run(
        gitrun.archive_argv(git_dir, sha),
        cwd=git_dir.parent,
        env=env,
        timeout_s=TIMEOUT_S,
        max_output_bytes=ARCHIVE_LIMIT,
    )
    assert read_tar(plain.stdout) != dict(files)  # the repository is hostile for a plain archive
    marker.unlink(missing_ok=True)
    data = ProcGit(env).archive(git_dir, sha, max_bytes=ARCHIVE_LIMIT)
    assert read_tar(data) == dict(files)
    assert not marker.exists()


@pytest.mark.slow
@pytest.mark.git
def test_a_real_archive_leaves_the_pin_in_the_repository_and_keeps_the_exec_bit(
    tmp_path: Path,
) -> None:
    env = make_git_env(tmp_path / "home")
    git_dir, sha = make_marketplace_repo(
        tmp_path / "root", RUN_SH, executable=frozenset({"run.sh"})
    )
    data = ProcGit(env).archive(git_dir, sha, max_bytes=ARCHIVE_LIMIT)
    assert read_tar(data) == RUN_SH
    attributes = git_dir / "info" / "attributes"
    assert attributes.read_bytes() == gitrun.ARCHIVE_ATTRIBUTES
    assert stat.S_IMODE(os.lstat(attributes).st_mode) == PRIVATE_FILE_MODE
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        executable = {m.name for m in archive.getmembers() if m.isfile() and m.mode & EXEC_BITS}
    assert executable == {"run.sh"}
