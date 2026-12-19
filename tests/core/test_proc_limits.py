"""core.proc, fix round: gh api only reads, git itself refuses the ext transport, no forced ceiling.

* gh api: `--method` may only be GET. Any other value (POST, DELETE, a lower-case get, an empty
  value, a second `--method`) is refused by every entry point and starts nothing.
* git clone of an `ext::<program>` URL, started through `proc.run` with the full pins, is refused by
  git itself ("transport 'ext' not allowed") and the program named in the URL never runs. What this
  test catches is a widening of the pinned GIT_ALLOW_PROTOCOL list so that it includes ext. It does
  not catch the removal of the pins: git refuses ext by default, so with no pins at all the clone
  is still refused. The pins themselves are held by tests/core/test_proc_git_env.py.
* proc never sets GIT_CEILING_DIRECTORIES itself (a forced ceiling would break
  `git rev-parse --show-toplevel` from a project subfolder): the decision is pinned here, and
  recorded in the module docstring as a known limit of PROC-3.
"""

import os
import shutil
from pathlib import Path
from typing import Any

import pytest

from tests.core.test_proc import CAP, gh_env, marker_program, pinned_env
from tests.core.test_proc_arguments import ENTRIES, accepted
from tests.core.test_proc_git_env import TOPLEVEL, seen_by
from yakiire.core import proc
from yakiire.core.proc import ProcRefused

REAL_GIT = shutil.which("git")
ENDPOINT = ["--", "repos/o/r"]

OTHER_METHODS = [
    pytest.param(["--method", "POST", *ENDPOINT], id="post"),
    pytest.param(["--method=POST", *ENDPOINT], id="post-glued"),
    pytest.param(["--method", "DELETE", *ENDPOINT], id="delete"),
    pytest.param(["--method=PATCH", *ENDPOINT], id="patch-glued"),
    pytest.param(["--method", "PUT", *ENDPOINT], id="put"),
    pytest.param(["--method", "get", *ENDPOINT], id="lower-case-get"),
    pytest.param(["--method", "GET ", *ENDPOINT], id="get-and-a-space"),
    pytest.param(["--method", "GETX", *ENDPOINT], id="get-and-more"),
    pytest.param(["--method=", *ENDPOINT], id="empty-glued"),
    pytest.param(["--method", "GET", "--method", "POST", *ENDPOINT], id="get-then-post"),
    pytest.param(["--method", "POST", "--method", "GET", *ENDPOINT], id="post-then-get"),
]


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("tail", OTHER_METHODS)
def test_gh_api_refuses_every_method_but_get_and_nothing_starts(
    entry: Any, tail: list[str], tmp_path: Path
) -> None:
    with pytest.raises(ProcRefused):
        entry("gh", ["api", *tail], tmp_path)
    assert not (tmp_path / "marker").exists()


@pytest.mark.parametrize(
    "tail",
    [
        pytest.param(["--method", "GET", *ENDPOINT], id="get"),
        pytest.param(["--method=GET", *ENDPOINT], id="get-glued"),
        pytest.param(["--paginate", "--method", "GET", "--jq", ".[]", *ENDPOINT], id="with-more"),
        pytest.param(["--paginate", *ENDPOINT], id="no-method-at-all"),
    ],
)
def test_gh_api_with_get_or_no_method_still_passes(tail: list[str], tmp_path: Path) -> None:
    assert accepted("gh", ["api", *tail], tmp_path)


@pytest.mark.skipif(REAL_GIT is None, reason="git itself is needed")
def test_git_itself_refuses_an_ext_transport_clone_and_the_program_never_runs(
    tmp_path: Path,
) -> None:
    assert REAL_GIT is not None
    marker = tmp_path / "marker"
    helper = marker_program(tmp_path / "helper", "ext-helper", marker)
    url = "ext" + "::" + helper  # the transport git would run, built here and never typed whole
    result = proc.run(
        [REAL_GIT, "clone", "--", url, str(tmp_path / "dest")],
        cwd=tmp_path,
        env=pinned_env(tmp_path),
        timeout_s=30.0,
        max_output_bytes=CAP,
        trusted_dirs=[os.path.dirname(REAL_GIT)],
    )
    assert result.returncode != 0
    assert b"not allowed" in result.stderr.lower()
    assert not marker.exists()


@pytest.mark.parametrize(
    ("program", "tail"),
    [
        pytest.param("git", TOPLEVEL, id="git"),
        pytest.param("gh", ["api", *ENDPOINT], id="gh"),
    ],
)
def test_proc_never_sets_a_git_ceiling_itself(
    program: str, tail: list[str], tmp_path: Path
) -> None:
    env = gh_env(tmp_path) if program == "gh" else pinned_env(tmp_path)
    assert "GIT_CEILING_DIRECTORIES" not in seen_by(program, tmp_path, env, tail)
