"""`--no-record` and `--no-claude-validate`: the two switches that turn an opt-in off again.

Each of the two flags has a negated spelling, and the last of the pair on the command line wins.
Turning one off must be accepted (an option that does not exist is a usage error, exit 2, which
a test that only looks for "nothing was recorded" cannot tell from a run that did nothing), must
leave no trace of the feature, and must not stop the feature from being turned on again later.
"""

import os
from pathlib import Path

import pytest

from tests.core.lint.claude_fakes import PRINT_ANSWER, calls, canned, install_fake
from tests.core.lint.cli_helpers import SPEC, bad_colon, lint
from tests.support.trees import copy_fixture

RECORDED = "note: recorded run "


@pytest.fixture
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    return tmp_path


def _recorded(stderr: str) -> bool:
    return any(line.startswith(RECORDED) for line in stderr.splitlines())


def test_no_record_is_accepted_and_records_nothing(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    state = in_tmp / "state"
    result = lint("check", "bad-colon", *SPEC, "--no-record", "--home", str(state))
    assert result.exit_code == 2
    plain_run = lint("check", "bad-colon", *SPEC, "--no-record")
    assert plain_run.exit_code == 1 and plain_run.stderr == ""
    assert plain_run.stdout.splitlines()[0].startswith("bad-colon/SKILL.md:3:33: error")
    assert not state.exists()


def test_the_last_of_record_and_no_record_wins(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    state = in_tmp / "state"
    off = lint("check", "bad-colon", *SPEC, "--record", "--no-record", "--home", str(state))
    assert off.exit_code == 2 and not state.exists()
    off_alone = lint("check", "bad-colon", *SPEC, "--record", "--no-record")
    assert off_alone.exit_code == 1 and not _recorded(off_alone.stderr)
    on = lint("check", "bad-colon", *SPEC, "--no-record", "--record", "--home", str(state))
    assert on.exit_code == 1 and _recorded(on.stderr) and (state / "yakiire.db").is_file()


def _fake_claude(in_tmp: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    plugin = copy_fixture("plugins/minimal", in_tmp / "plugin")
    fake = install_fake(
        in_tmp / "bin", validate=PRINT_ANSWER, answer=canned("ok", plugin.resolve())
    )
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    return fake


def test_no_claude_validate_is_accepted_and_starts_no_program(
    in_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _fake_claude(in_tmp, monkeypatch)
    result = lint("check", "plugin", "--no-claude-validate", "--json")
    assert result.exit_code == 0 and result.stderr == ""
    assert calls(fake) == ()


def test_the_last_of_claude_validate_and_no_claude_validate_wins(
    in_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _fake_claude(in_tmp, monkeypatch)
    off = lint("check", "plugin", "--claude-validate", "--no-claude-validate", "--json")
    assert off.exit_code == 0 and calls(fake) == ()
    on = lint("check", "plugin", "--no-claude-validate", "--claude-validate", "--json")
    assert on.exit_code == 0 and on.stderr == ""
    assert ("--version",) in [call.args for call in calls(fake)]
