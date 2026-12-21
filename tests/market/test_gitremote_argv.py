"""GitRemote builds three argument lists and refuses hostile input; FakeRemote is the net.

What is pinned here:

- `remote_head`, `push` and `fetch` run exactly `ls-remote --quiet --heads --tags -- <remote>
  <ref>`, `push --porcelain --atomic --no-verify -- <remote> <refspec>...` and `fetch --quiet
  --no-tags -- <remote> <refspec>`, once, with no stdin and no extra environment, and `push` and
  `fetch` return None.
- A hostile remote (option look-alike, whitespace, `::`, another scheme, a password in a URL), a
  forced, deleting, short, malformed or mismatched refspec, a fetch into a branch of another
  name, a bare string or an empty list of refspecs, and a ref that is not a full head or tag name
  are `GitRefusal` before any process (a recording run is never called), with a text that holds
  nothing of the input.
- `ls-remote` parsing keeps the id of the line whose ref is exactly the one asked for: a peeled
  `^{}` line, a near match, a short or upper-case id and a line of another shape are ignored.
- A failed run is raised untouched by every method; `push` does not classify it.
- Every argument list passes the argument rules of `core.proc`: it runs through a real `GitExec`
  against an empty bare repository with a remote that git refuses locally, and the exit status is
  positive (git's own refusal), never -1 (a refusal of proc). A control shows that a forced or a
  `--force` push does end as -1. Real transport is blocker B4 and is not tested.
- `FakeRemote` accepts a fast-forward, rejects a non-fast-forward atomically (nothing of that push
  lands), never moves a tag, lets a hook move the tip between a plan and the push, logs every
  refspec, runs `on_fetch` and refuses what the adapter refuses; `ancestors` walks real commits.

Git is started by `core.proc` only. The tests that use a real repository carry the `git` marker.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tests.market.support import fixtures, gitrepo, m3env
from tests.market.support.fakeremote import FakeRemote, ancestors, ancestry_of
from yakiire.market.errors import GitError
from yakiire.market.git_port import GitRefusal
from yakiire.market.gitexec import NOT_COMPLETED_RETURNCODE, GitExec
from yakiire.market.gitremote import GitRemote, parse_ls_remote
from yakiire.market.remote_port import (
    RELEASE_REF,
    SYNC_FETCH_REFSPEC,
    TIP_FETCH_REFSPEC,
    TIP_REF,
    RemoteGit,
    validate_fetch_refspec,
    validate_head_ref,
    validate_push_refspec,
    validate_remote,
)

no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = pytest.mark.usefixtures("no_network", "clean_git_env")

SHA = "a1" * 20
OTHER_SHA = "b2" * 20
REMOTE = "origin"
MISSING_REMOTE = "nosuchremote"
TAG = "yakiire--v1.2.3"
TAG_REF = f"refs/tags/{TAG}"
TAG_SPEC = f"{TAG_REF}:{TAG_REF}"
BRANCH_SPEC = f"{SHA}:{RELEASE_REF}"
WHEN = datetime(2001, 9, 9, 1, 46, 40, tzinfo=UTC)
PUSH_ARGV = ("push", "--porcelain", "--atomic", "--no-verify", "--")
FETCH_ARGV = ("fetch", "--quiet", "--no-tags", "--")
HEAD_ARGV = ("ls-remote", "--quiet", "--heads", "--tags", "--")

GOOD_REMOTES = (
    "origin",
    "upstream-2",
    "a.b_c",
    "x" * 64,
    "https://github.com/owner/repo.git",
    "ssh://git@github.com/owner/repo.git",
    "https://host:8443/p",
    "git@github.com:owner/repo.git",
)
HOSTILE_REMOTES = (
    "",
    "-x",
    "--upload-pack=touch x",
    "a b",
    "a\tb",
    "a\nb",
    "a\x00b",
    "origin\n",
    ".",
    "..",
    ".hidden",
    "x" * 65,
    "https://host::x/p",
    "user@host::p",
    "ext::sh -c x",
    "https://-evil/x",
    "ssh://-oProxyCommand=x/p",
    "ssh://host/p q",
    "file:///tmp/x",
    "http://host/p",
    "https://user:secret@host/p",
    "https://",
    "git@host:",
    "-git@host:p",
    "git@-host:p",
    "git@host:p q",
    "git@host:p\nq",
    "git@host:p\tq",
    "git@host:p\x00q",
    "https://host/" + "p" * 600,
)
HOSTILE_PUSH_REFSPECS = (
    f"+{SHA}:{RELEASE_REF}",
    f":{RELEASE_REF}",
    f"+{TAG_SPEC}",
    SHA,
    f"{SHA}:",
    f"{SHA[:7]}:{RELEASE_REF}",
    f"{SHA.upper()}:{RELEASE_REF}",
    f"{SHA}:refs/heads/a b",
    f"{SHA}:{RELEASE_REF}\n",
    f"{SHA}:refs/heads/",
    f"{SHA}:refs/heads/../x",
    f"{SHA}:refs/heads/.x",
    f"{SHA}:refs/heads/a.lock",
    f"{SHA}:refs/heads/x:y",
    f"{SHA}:refs/tags/{TAG}",
    f"{SHA}:HEAD",
    f"HEAD:{RELEASE_REF}",
    f"release:{RELEASE_REF}",
    f"refs/heads/main:{RELEASE_REF}",
    f"{TAG_REF}:refs/tags/other--v1.0.0",
    f"{TAG_REF}:refs/heads/{TAG}",
    "refs/tags/not-a-tag:refs/tags/not-a-tag",
    "refs/tags/:refs/tags/",
    "",
)
HOSTILE_FETCH_REFSPECS = (
    f"+{SYNC_FETCH_REFSPEC}",
    f"{RELEASE_REF}:refs/heads/other",
    RELEASE_REF,
    f":{RELEASE_REF}",
    f"{RELEASE_REF}:refs/tags/x",
    f"{RELEASE_REF}:refs/yakiire/",
    f"{RELEASE_REF}:refs/yakiire/..",
    f"{RELEASE_REF}:refs/yakiire/a b",
    f"{RELEASE_REF}:{RELEASE_REF}:x",
    f"{TAG_REF}:refs/yakiire/x",
    f"{SHA}:{RELEASE_REF}",
    "main:refs/yakiire/x",
)
HOSTILE_HEAD_REFS = (
    "release",
    "HEAD",
    SHA,
    "-x",
    "refs/remotes/origin/x",
    "refs/heads/",
    "refs/tags/",
    "refs/heads/../x",
    "refs/heads/a b",
    "refs/heads/x.lock",
)


class RecordingRun:
    """A `GitRun` that records the argument lists and answers a fixed reply or a fixed error."""

    def __init__(self, reply: bytes = b"", error: GitError | None = None) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.extras: list[tuple[bytes | None, Mapping[str, str] | None]] = []
        self._reply = reply
        self._error = error

    def run(
        self,
        args: Sequence[str],
        *,
        stdin: bytes | None = None,
        env_extra: Mapping[str, str] | None = None,
    ) -> bytes:
        self.calls.append(tuple(args))
        self.extras.append((stdin, env_extra))
        if self._error is not None:
            raise self._error
        return self._reply


def returned(call: Callable[[], object]) -> object:
    """What a call returns, for the methods that must return None (mypy bars `x = f()` on those)."""
    return call()


def listing(*pairs: tuple[str, str]) -> bytes:
    return "".join(f"{sha}\t{ref}\n" for sha, ref in pairs).encode()


CALLS: dict[str, Callable[[GitRemote], object]] = {
    "head": lambda remote: remote.remote_head(REMOTE, RELEASE_REF),
    "push": lambda remote: remote.push(REMOTE, [BRANCH_SPEC]),
    "fetch": lambda remote: remote.fetch(REMOTE, SYNC_FETCH_REFSPEC),
}
HOSTILE_CALLS: dict[str, Callable[[GitRemote, str], object]] = {
    "remote of head": lambda remote, bad: remote.remote_head(bad, RELEASE_REF),
    "remote of push": lambda remote, bad: remote.push(bad, [BRANCH_SPEC]),
    "remote of fetch": lambda remote, bad: remote.fetch(bad, SYNC_FETCH_REFSPEC),
}


def test_each_method_runs_one_exact_argument_list() -> None:
    run = RecordingRun(listing((SHA, RELEASE_REF)))
    adapter = GitRemote(run)
    assert adapter.remote_head(REMOTE, RELEASE_REF) == SHA
    assert returned(lambda: adapter.push(REMOTE, [BRANCH_SPEC, TAG_SPEC])) is None
    assert returned(lambda: adapter.fetch(REMOTE, SYNC_FETCH_REFSPEC)) is None
    assert returned(lambda: adapter.fetch(REMOTE, TIP_FETCH_REFSPEC)) is None
    assert run.calls == [
        (*HEAD_ARGV, REMOTE, RELEASE_REF),
        (*PUSH_ARGV, REMOTE, BRANCH_SPEC, TAG_SPEC),
        (*FETCH_ARGV, REMOTE, "refs/heads/release:refs/heads/release"),
        (*FETCH_ARGV, REMOTE, "refs/heads/release:refs/yakiire/release-tip"),
    ]
    assert run.extras == [(None, None)] * 4
    assert not any(arg.startswith(("+", "--force")) for call in run.calls for arg in call)


def test_the_constants_and_the_validators_agree() -> None:
    assert RELEASE_REF == "refs/heads/release"
    assert TIP_REF == "refs/yakiire/release-tip"
    assert validate_fetch_refspec(SYNC_FETCH_REFSPEC) == SYNC_FETCH_REFSPEC
    assert validate_fetch_refspec(TIP_FETCH_REFSPEC) == TIP_FETCH_REFSPEC
    assert validate_push_refspec(BRANCH_SPEC) == BRANCH_SPEC
    assert validate_push_refspec(TAG_SPEC) == TAG_SPEC
    assert validate_head_ref(TAG_REF) == TAG_REF
    assert validate_head_ref("refs/heads/feat/x") == "refs/heads/feat/x"
    assert [validate_remote(good) for good in GOOD_REMOTES] == list(GOOD_REMOTES)


@pytest.mark.parametrize("bad", HOSTILE_REMOTES)
@pytest.mark.parametrize("name", sorted(HOSTILE_CALLS))
def test_a_hostile_remote_is_refused_before_any_process(name: str, bad: str) -> None:
    run = RecordingRun()
    with pytest.raises(GitRefusal) as info:
        HOSTILE_CALLS[name](GitRemote(run), bad)
    assert str(info.value) == "remote refused"
    assert run.calls == []


@pytest.mark.parametrize("bad", HOSTILE_PUSH_REFSPECS)
def test_a_hostile_push_refspec_is_refused_before_any_process(bad: str) -> None:
    run = RecordingRun()
    with pytest.raises(GitRefusal) as info:
        GitRemote(run).push(REMOTE, [BRANCH_SPEC, bad])
    assert str(info.value) == "refspec refused"
    assert run.calls == []


@pytest.mark.parametrize("refspecs", [[], "", BRANCH_SPEC, (), [""]])
def test_no_refspec_and_a_bare_string_are_refused(refspecs: Sequence[str]) -> None:
    run = RecordingRun()
    with pytest.raises(GitRefusal):
        GitRemote(run).push(REMOTE, refspecs)
    assert run.calls == []


@pytest.mark.parametrize("bad", HOSTILE_FETCH_REFSPECS)
def test_a_hostile_fetch_refspec_is_refused_before_any_process(bad: str) -> None:
    run = RecordingRun()
    with pytest.raises(GitRefusal) as info:
        GitRemote(run).fetch(REMOTE, bad)
    assert str(info.value) == "refspec refused"
    assert run.calls == []


@pytest.mark.parametrize("bad", HOSTILE_HEAD_REFS)
def test_a_ref_that_is_not_a_full_head_or_tag_name_is_refused(bad: str) -> None:
    run = RecordingRun()
    with pytest.raises(GitRefusal) as info:
        GitRemote(run).remote_head(REMOTE, bad)
    assert str(info.value) == "ref refused"
    assert run.calls == []


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        (listing((SHA, RELEASE_REF)), SHA),
        (listing((OTHER_SHA, "refs/heads/release-2"), (SHA, RELEASE_REF)), SHA),
        (listing((OTHER_SHA, "refs/heads/x/refs/heads/release"), (SHA, RELEASE_REF)), SHA),
        (b"\xff\xfe\n" + listing((SHA, RELEASE_REF)), SHA),
        (listing((OTHER_SHA, "refs/heads/release-2"), (OTHER_SHA, "refs/tags/release")), None),
        (listing((OTHER_SHA, "refs/heads/releas"), (OTHER_SHA, "refs/heads/x/release")), None),
        (listing((SHA, f"{RELEASE_REF}^{{}}")), None),
        (listing((SHA[:39], RELEASE_REF), (SHA.upper(), RELEASE_REF)), None),
        (f"{SHA} {RELEASE_REF}\n".encode(), None),
        (b"", None),
        (b"\n\nnot a line\n", None),
    ],
)
def test_ls_remote_output_is_matched_on_the_exact_ref(output: bytes, expected: str | None) -> None:
    assert parse_ls_remote(output, RELEASE_REF) == expected
    assert GitRemote(RecordingRun(output)).remote_head(REMOTE, RELEASE_REF) == expected


def test_a_peeled_tag_line_is_ignored_and_the_exact_tag_line_is_kept() -> None:
    both = listing((OTHER_SHA, TAG_REF), (SHA, f"{TAG_REF}^{{}}"))
    assert parse_ls_remote(both, TAG_REF) == OTHER_SHA
    assert parse_ls_remote(listing((SHA, f"{TAG_REF}^{{}}")), TAG_REF) is None


@pytest.mark.parametrize("name", sorted(CALLS))
def test_a_failed_run_is_raised_untouched(name: str) -> None:
    failure = GitError("push", 1, "remote rejected")
    run = RecordingRun(error=failure)
    with pytest.raises(GitError) as info:
        CALLS[name](GitRemote(run))
    assert info.value is failure
    assert len(run.calls) == 1


@dataclass(frozen=True, slots=True)
class History:
    """Real commits of an empty bare repository: c1 <- c2 <- c3, a side commit on c1, a merge."""

    run: GitExec
    c1: str
    c2: str
    c3: str
    side: str
    merge: str


@pytest.fixture
def repo(tmp_path: Path) -> gitrepo.Repo:
    return gitrepo.make_repo(tmp_path)


@pytest.fixture
def history(repo: gitrepo.Repo) -> History:
    def commit(name: str, parents: tuple[str, ...], minute: int) -> str:
        when = WHEN + timedelta(minutes=minute)
        return gitrepo.commit_files(
            repo, {"f.txt": name.encode()}, name, when, parents, branch=None
        )

    c1 = commit("c1", (), 1)
    c2 = commit("c2", (c1,), 2)
    c3 = commit("c3", (c2,), 3)
    side = commit("side", (c1,), 4)
    merge = commit("merge", (c3, side), 5)
    return History(GitExec(repo.git_dir, env=repo.env), c1, c2, c3, side, merge)


VETTING_CASES = (
    "head",
    "head-tag",
    "push-branch",
    "push-branch-and-tag",
    "fetch-sync",
    "fetch-tip",
)


def vetting_call(case: str, remote: GitRemote, commit: str) -> object:
    branch = f"{commit}:{RELEASE_REF}"
    calls: dict[str, Callable[[], object]] = {
        "head": lambda: remote.remote_head(MISSING_REMOTE, RELEASE_REF),
        "head-tag": lambda: remote.remote_head(MISSING_REMOTE, TAG_REF),
        "push-branch": lambda: remote.push(MISSING_REMOTE, [branch]),
        "push-branch-and-tag": lambda: remote.push(MISSING_REMOTE, [branch, TAG_SPEC]),
        "fetch-sync": lambda: remote.fetch(MISSING_REMOTE, SYNC_FETCH_REFSPEC),
        "fetch-tip": lambda: remote.fetch(MISSING_REMOTE, TIP_FETCH_REFSPEC),
    }
    return calls[case]()


@pytest.mark.git
@pytest.mark.parametrize("case", VETTING_CASES)
def test_every_argument_list_passes_the_argument_rules_of_proc(case: str, history: History) -> None:
    with pytest.raises(GitError) as info:
        vetting_call(case, GitRemote(history.run), history.c3)
    assert info.value.returncode > 0, "git itself refused: proc let the argument list through"
    assert info.value.returncode != NOT_COMPLETED_RETURNCODE


@pytest.mark.git
@pytest.mark.parametrize(
    "argv",
    [
        (*PUSH_ARGV, MISSING_REMOTE, f"+{SHA}:{RELEASE_REF}"),
        ("push", "--force", "--porcelain", "--", MISSING_REMOTE, BRANCH_SPEC),
        ("push", "--porcelain", MISSING_REMOTE, BRANCH_SPEC),
    ],
)
def test_the_oracle_tells_a_proc_refusal_from_a_git_failure(
    argv: tuple[str, ...], history: History
) -> None:
    with pytest.raises(GitError) as info:
        history.run.run(argv)
    assert info.value.returncode == NOT_COMPLETED_RETURNCODE


@pytest.mark.git
def test_ancestors_walk_real_commits_without_rev_list(history: History) -> None:
    h = history
    assert ancestors(h.run, h.c1) == {h.c1}
    assert ancestors(h.run, h.merge) == {h.merge, h.c3, h.c2, h.c1, h.side}
    assert ancestry_of(h.run)(h.c2, h.c3) and not ancestry_of(h.run)(h.side, h.c3)
    with pytest.raises(ValueError, match="walk limit"):
        ancestors(h.run, h.merge, limit=3)
    with pytest.raises(GitError):
        ancestors(h.run, "c0" * 20)


@pytest.mark.git
def test_a_fast_forward_is_accepted_and_logged(history: History) -> None:
    h = history
    fake = FakeRemote({RELEASE_REF: h.c1}, is_ancestor=ancestry_of(h.run))
    adapter: RemoteGit = fake
    spec = f"{h.c3}:{RELEASE_REF}"
    adapter.push(REMOTE, [spec])
    assert fake.refs == {RELEASE_REF: h.c3}
    assert [call.accepted for call in fake.push_log] == [True]
    assert list(fake.pushed_refspecs) == [spec]
    adapter.push(REMOTE, [spec])
    assert list(fake.pushed_refspecs) == [spec, spec]


@pytest.mark.git
def test_a_non_fast_forward_is_rejected_and_nothing_of_that_push_lands(history: History) -> None:
    h = history
    fake = FakeRemote(
        {RELEASE_REF: h.side},
        local_tags={TAG_REF: h.c3},
        is_ancestor=ancestry_of(h.run),
    )
    with pytest.raises(GitError) as info:
        fake.push(REMOTE, [TAG_SPEC, f"{h.c3}:{RELEASE_REF}"])
    assert (info.value.verb, info.value.returncode, info.value.detail) == ("push", 1, "rejected")
    assert fake.refs == {RELEASE_REF: h.side}
    assert fake.pushed_refspecs == ()
    assert [call.accepted for call in fake.push_log] == [False]
    assert fake.remote_head(REMOTE, RELEASE_REF) == h.side


def test_a_tag_is_created_never_moved_and_must_exist_locally() -> None:
    fake = FakeRemote(local_tags={TAG_REF: SHA})
    fake.push(REMOTE, [TAG_SPEC])
    assert fake.refs == {TAG_REF: SHA}
    fake.push(REMOTE, [TAG_SPEC])
    assert fake.pushed_refspecs == (TAG_SPEC, TAG_SPEC)
    moved = FakeRemote({TAG_REF: OTHER_SHA}, local_tags={TAG_REF: SHA})
    with pytest.raises(GitError, match=r"push failed \(exit 1\)"):
        moved.push(REMOTE, [TAG_SPEC])
    assert moved.refs == {TAG_REF: OTHER_SHA}
    with pytest.raises(GitError):
        FakeRemote().push(REMOTE, [TAG_SPEC])


def test_a_hook_moves_the_tip_between_the_plan_and_the_push() -> None:
    def other_pusher_wins(remote: FakeRemote) -> None:
        remote.set_ref(RELEASE_REF, OTHER_SHA)

    plain = FakeRemote({RELEASE_REF: SHA})
    assert plain.remote_head(REMOTE, RELEASE_REF) == SHA
    plain.push(REMOTE, [BRANCH_SPEC])
    assert plain.refs == {RELEASE_REF: SHA}
    raced = FakeRemote({RELEASE_REF: SHA}, before_push=other_pusher_wins)
    assert raced.remote_head(REMOTE, RELEASE_REF) == SHA
    with pytest.raises(GitError):
        raced.push(REMOTE, [f"{SHA}:{RELEASE_REF}"])
    assert raced.remote_head(REMOTE, RELEASE_REF) == OTHER_SHA


@pytest.mark.parametrize("refspec", [SYNC_FETCH_REFSPEC, TIP_FETCH_REFSPEC])
def test_a_fetch_runs_the_callback_and_records_the_local_ref(refspec: str) -> None:
    seen: list[tuple[str, str]] = []
    fake = FakeRemote({RELEASE_REF: SHA}, on_fetch=lambda ref, tip: seen.append((ref, tip)))
    fake.fetch(REMOTE, refspec)
    destination = refspec.partition(":")[2]
    assert seen == [(destination, SHA)]
    assert fake.fetched == {destination: SHA}
    with pytest.raises(GitError) as info:
        FakeRemote(on_fetch=lambda ref, tip: seen.append((ref, tip))).fetch(REMOTE, refspec)
    assert info.value.returncode == 128
    assert len(seen) == 1


FAKE_REFUSALS: tuple[tuple[str, Callable[[FakeRemote, str], object], tuple[str, ...]], ...] = (
    ("remote", lambda fake, bad: fake.push(bad, [BRANCH_SPEC]), HOSTILE_REMOTES),
    ("push refspec", lambda fake, bad: fake.push(REMOTE, [bad]), HOSTILE_PUSH_REFSPECS),
    ("fetch refspec", lambda fake, bad: fake.fetch(REMOTE, bad), HOSTILE_FETCH_REFSPECS),
    ("head ref", lambda fake, bad: fake.remote_head(REMOTE, bad), HOSTILE_HEAD_REFS),
)
FAKE_CASES = [
    pytest.param(call, bad, id=f"{label}: {bad!r}")
    for label, call, hostile in FAKE_REFUSALS
    for bad in hostile
]


@pytest.mark.parametrize(("call", "bad"), FAKE_CASES)
def test_the_fake_refuses_what_the_adapter_refuses(
    call: Callable[[FakeRemote, str], object], bad: str
) -> None:
    fake = FakeRemote({RELEASE_REF: SHA})
    with pytest.raises(GitRefusal):
        call(fake, bad)
    assert fake.push_log == () and fake.refs == {RELEASE_REF: SHA}
