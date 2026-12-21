"""GitRemote: the `RemoteGit` port over a `GitRun`, which builds three argument lists and no more.

Every method validates its inputs with the validators of `remote_port` first, so a hostile remote,
ref or refspec is a `GitRefusal` before any process exists, and then makes exactly one call to
`GitRun.run`. The adapter never reads `core.proc` (only `gitexec` does) and never forces anything:
there is no `--force`, no refspec that starts with `+` or `:`, and `--atomic` makes a push of
several refs all or nothing.

    remote_head -> ls-remote --quiet --heads --tags -- <remote> <ref>
    push        -> push --porcelain --atomic --no-verify -- <remote> <refspec>...
    fetch       -> fetch --quiet --no-tags -- <remote> <refspec>

Failures are not classified here. `GitExec` drops git's stdout on a non-zero exit and keeps only the
first sanitized stderr line, so any text read from a failed call would be a guess: `push` and
`fetch` let the `GitError` of the run go out untouched and the caller decides (the release step
asks `remote_head` after a failed push whether the branch moved). `push` returns None, and so does
`fetch`; success is the absence of an error.

`ls-remote` prints one `<40hex>\t<ref>` line per match, and its pattern is a suffix match, so
`refs/heads/release` also lists `refs/heads/x/refs/heads/release` and a peeled tag adds a
`refs/tags/<t>^{}` line. `remote_head` keeps only the line whose ref is exactly the one asked for,
and ignores every line of another shape. The tests prove each argument list against the argument
rules of `core.proc` by running it through a real `GitExec` with a remote that git refuses locally
(no network), because real transport is not testable (blocker B4).
"""

import re
from collections.abc import Sequence
from typing import Final

from yakiire.market.remote_port import (
    GitRun,
    validate_fetch_refspec,
    validate_head_ref,
    validate_push_refspecs,
    validate_remote,
)

__all__ = ["GitRemote", "parse_ls_remote"]

_MK_LS_REMOTE_LINE: Final = re.compile(r"([0-9a-f]{40})\t(\S+)")


def parse_ls_remote(output: bytes, ref: str) -> str | None:
    """The id on the first line of `ls-remote` output whose ref is exactly `ref`, else None.

    A peeled line (`<ref>^{}`), a longer or shorter ref, an id that is not 40 lowercase hex and a
    line of any other shape are ignored.
    """
    for line in output.decode("utf-8", errors="replace").splitlines():
        match = _MK_LS_REMOTE_LINE.fullmatch(line)
        if match is not None and match.group(2) == ref:
            return match.group(1)
    return None


class GitRemote:
    """The remote operations of the release step, built on one `GitRun`."""

    __slots__ = ("_run",)

    def __init__(self, run: GitRun) -> None:
        self._run = run

    def remote_head(self, remote: str, ref: str) -> str | None:
        """The 40-hex id the remote holds at exactly `ref`, or None when it holds none."""
        argv = ["ls-remote", "--quiet", "--heads", "--tags", "--"]
        argv += [validate_remote(remote), validate_head_ref(ref)]
        return parse_ls_remote(self._run.run(argv), ref)

    def push(self, remote: str, refspecs: Sequence[str]) -> None:
        """Push the refspecs in one atomic, fast-forward-only call; a failure is the run's error."""
        specs = validate_push_refspecs(refspecs)
        argv = ["push", "--porcelain", "--atomic", "--no-verify", "--"]
        self._run.run([*argv, validate_remote(remote), *specs])

    def fetch(self, remote: str, refspec: str) -> None:
        """Fetch one branch, no tags; a failure is the run's error."""
        argv = ["fetch", "--quiet", "--no-tags", "--"]
        self._run.run([*argv, validate_remote(remote), validate_fetch_refspec(refspec)])
