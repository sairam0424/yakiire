"""The adapter around `claude plugin validate --json` (S01 2 and 7, D-S01-18, KU-S01-3).

The adapter is the only place of the lint code that starts a process. These tests start a fake
`claude` (a shell script of `claude_fakes.py`, which records what it was given) and pin how the
adapter starts it: one argument list and no shell, the five words of the plan and never
`--strict`, a path that starts with a hyphen refused before anything starts, an environment made of
five named variables and a fresh configuration folder, the 30 second timeout that also ends what
the program started, the cap on what it prints and the outcome of each way a run can go wrong
(which is `skipped` with a reason, never an error). What the JSON means is in
`test_claude_validate_mapping.py`.
"""

import dataclasses
import os
import stat
import subprocess
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.core.lint.claude_fakes import (
    ANSWER_FILE,
    PRINT_ANSWER,
    PRINT_ANSWER_AND_FAIL,
    calls,
    canned,
    exits_with,
    install_fake,
)
from tests.core.lint.helpers import write_files
from yakiire.core.lint import claude_validate
from yakiire.core.lint.claude_validate import (
    CLAUDE_BINARY,
    MAX_OUTPUT_BYTES,
    SANDBOX_PREFIX,
    VALIDATE_TIMEOUT_S,
    ValidateOutcome,
    run_validate,
)
from yakiire.core.skillfmt.errors import UsageError

STDIN_FD = 0
SHELL_ADDED = frozenset({"PWD", "OLDPWD", "SHLVL", "_"})
ALLOWED = frozenset({"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "CLAUDE_CONFIG_DIR"})
PLANTED = ("USER", "SHELL", "LOGNAME", "TERM", "ANTHROPIC_API_KEY", "AWS_PROFILE", "YK_PLANTED")
SLOW_CHILD_SECONDS = 30
SHORT_TIMEOUT_S = 0.3
GROUP_TIMEOUT_S = 5.0
GRACE_SECONDS = 15


def _plugin(tmp_path: Path) -> Path:
    return write_files(tmp_path / "plugin", {".claude-plugin/plugin.json": '{"name": "demo"}'})


def _fake(tmp_path: Path, *, validate: str = PRINT_ANSWER, answer: str | None = None) -> Path:
    document = canned("ok", tmp_path / "plugin") if answer is None else answer
    return install_fake(tmp_path / "bin", validate=validate, answer=document)


@pytest.fixture
def stdin_is_a_pipe() -> Iterator[None]:
    """File descriptor 0 is a pipe for the length of the test, so a child that inherits it shows."""
    read_end, write_end = os.pipe()
    saved = os.dup(STDIN_FD)
    os.dup2(read_end, STDIN_FD)
    try:
        yield
    finally:
        os.dup2(saved, STDIN_FD)
        for descriptor in (saved, read_end, write_end):
            os.close(descriptor)


# --- the argument list ---------------------------------------------------------------------------


def test_the_validate_call_is_the_four_words_of_the_plan_after_the_program(tmp_path: Path) -> None:
    root = _plugin(tmp_path)
    fake = _fake(tmp_path)
    run_validate(root, claude_bin=str(fake))
    version_call, validate_call = calls(fake)
    assert validate_call.args == ("plugin", "validate", os.fspath(root), "--json")
    assert version_call.args == ("--version",)


def test_no_call_carries_the_strict_flag(tmp_path: Path) -> None:
    fake = _fake(tmp_path)
    run_validate(_plugin(tmp_path), claude_bin=str(fake))
    words = [word for call in calls(fake) for word in call.args]
    assert "--strict" not in words
    assert not any(word.startswith("--strict") for word in words)


def test_the_root_is_one_word_whatever_characters_it_holds(tmp_path: Path) -> None:
    name = "a b;touch pwned $(touch pwned2) `touch pwned3` \"q\" 'r' *"
    root = write_files(tmp_path / name, {".claude-plugin/plugin.json": "{}"})
    fake = _fake(tmp_path)
    run_validate(root, claude_bin=str(fake))
    assert calls(fake)[-1].args[2] == os.fspath(root)
    assert sorted(item.name for item in tmp_path.iterdir()) == sorted(["bin", name])
    assert not list(Path.cwd().glob("pwned*"))


def test_a_relative_root_is_made_absolute_before_it_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _plugin(tmp_path)
    fake = _fake(tmp_path)
    monkeypatch.chdir(tmp_path)
    run_validate(Path("plugin"), claude_bin=str(fake))
    given = calls(fake)[-1].args[2]
    assert given == os.path.join(os.getcwd(), "plugin")
    assert os.path.isabs(given)


def test_dots_in_the_root_are_folded_but_a_link_is_not_followed(tmp_path: Path) -> None:
    real = _plugin(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(real)
    fake = _fake(tmp_path)
    run_validate(tmp_path / "plugin" / ".." / "link", claude_bin=str(fake))
    assert calls(fake)[-1].args[2] == os.fspath(link)


@pytest.mark.parametrize("root", ["-x", "-", "--json", "-rf", "-\x1b[2Jx"])
def test_a_root_that_starts_with_a_hyphen_is_refused_before_any_process_starts(
    tmp_path: Path, root: str
) -> None:
    fake = _fake(tmp_path)
    with pytest.raises(UsageError) as raised:
        run_validate(Path(root), claude_bin=str(fake))
    assert calls(fake) == ()
    assert "\x1b" not in str(raised.value)
    assert str(raised.value).startswith("a path must not start with a hyphen: ")


def test_a_root_that_holds_a_hyphen_later_is_not_refused(tmp_path: Path) -> None:
    root = write_files(tmp_path / "a-b" / "-c", {"x": "y"})
    fake = _fake(tmp_path)
    assert run_validate(root, claude_bin=str(fake)).status == "ok"


# --- the environment and the folder the program runs in -----------------------------------------


def test_the_program_sees_the_five_named_variables_and_the_config_variable_and_nothing_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in PLANTED:
        monkeypatch.setenv(name, "planted")
    fake = _fake(tmp_path)
    run_validate(_plugin(tmp_path), claude_bin=str(fake))
    for call in calls(fake):
        assert call.names <= ALLOWED | SHELL_ADDED
        assert call.names & set(PLANTED) == set()
        assert {"PATH", "CLAUDE_CONFIG_DIR"} <= call.names


def test_each_named_variable_that_is_set_goes_through_with_its_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", "/planted/home")
    monkeypatch.setenv("LANG", "xx_XX.UTF-8")
    monkeypatch.setenv("LC_ALL", "yy_YY.UTF-8")
    monkeypatch.setenv("TMPDIR", os.fspath(tmp_path))
    fake = _fake(tmp_path)
    run_validate(_plugin(tmp_path), claude_bin=str(fake))
    values = calls(fake)[-1].values
    assert values["HOME"] == "/planted/home"
    assert values["LANG"] == "xx_XX.UTF-8"
    assert values["LC_ALL"] == "yy_YY.UTF-8"
    assert values["TMPDIR"] == os.fspath(tmp_path)
    assert values["PATH"] == os.environ["PATH"]


def test_a_named_variable_that_is_not_set_is_not_made_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("LANG", "LC_ALL"):
        monkeypatch.delenv(name, raising=False)
    fake = _fake(tmp_path)
    run_validate(_plugin(tmp_path), claude_bin=str(fake))
    for call in calls(fake):
        assert "LANG" not in call.names
        assert "LC_ALL" not in call.names


def test_the_config_folder_is_fresh_empty_outside_the_plugin_and_gone_after_the_run(
    tmp_path: Path,
) -> None:
    root = _plugin(tmp_path)
    fake = _fake(tmp_path)
    run_validate(root, claude_bin=str(fake))
    for call in calls(fake):
        config = Path(call.values["CLAUDE_CONFIG_DIR"])
        assert config.is_absolute()
        assert call.config_entries == 0
        assert not config.exists()
        assert root.resolve() not in config.resolve().parents
        assert fake.parent.resolve() not in config.resolve().parents
        assert config.resolve().parent == Path(tempfile.gettempdir()).resolve()


def test_the_version_call_and_the_validate_call_share_one_config_folder(tmp_path: Path) -> None:
    fake = _fake(tmp_path)
    run_validate(_plugin(tmp_path), claude_bin=str(fake))
    version_call, validate_call = calls(fake)
    assert version_call.values["CLAUDE_CONFIG_DIR"] == validate_call.values["CLAUDE_CONFIG_DIR"]


def test_each_run_gets_its_own_config_folder(tmp_path: Path) -> None:
    fake = _fake(tmp_path)
    root = _plugin(tmp_path)
    run_validate(root, claude_bin=str(fake))
    run_validate(root, claude_bin=str(fake))
    folders = {call.values["CLAUDE_CONFIG_DIR"] for call in calls(fake)}
    assert len(folders) == 2


def test_the_program_runs_in_the_config_folder_not_in_the_working_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    fake = _fake(tmp_path)
    run_validate(_plugin(tmp_path), claude_bin=str(fake))
    for call in calls(fake):
        assert Path(call.pwd).resolve() == Path(call.values["CLAUDE_CONFIG_DIR"]).resolve()
        assert Path(call.pwd).resolve() != elsewhere.resolve()


def test_the_standard_input_of_the_program_is_not_the_one_of_the_caller(
    tmp_path: Path, stdin_is_a_pipe: None
) -> None:
    fake = _fake(tmp_path)
    run_validate(_plugin(tmp_path), claude_bin=str(fake))
    assert [call.stdin for call in calls(fake)] == ["other", "other"]


def test_what_the_program_writes_to_standard_error_is_not_passed_on(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    noisy = f"echo noise-from-claude >&2\n{PRINT_ANSWER}"
    fake = _fake(tmp_path, validate=noisy)
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake))
    assert outcome.status == "ok"
    captured = capfd.readouterr()
    assert captured.err == ""
    assert captured.out == ""


def test_the_program_is_not_run_through_a_shell(tmp_path: Path) -> None:
    root = write_files(tmp_path / "plug$(touch shell-ran)", {"a": "b"})
    fake = _fake(tmp_path)
    run_validate(root, claude_bin=str(fake))
    assert not (Path.cwd() / "shell-ran").exists()
    assert not (tmp_path / "shell-ran").exists()


# --- what a run ends with ------------------------------------------------------------------------


def test_exit_status_zero_with_json_is_an_ok_outcome(tmp_path: Path) -> None:
    fake = _fake(tmp_path)
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake))
    assert (outcome.status, outcome.findings, outcome.reason) == ("ok", (), None)
    assert outcome.version == "2.1.337"


def test_exit_status_one_with_json_is_read_like_zero(tmp_path: Path) -> None:
    root = tmp_path / "plugin"
    fake = _fake(tmp_path, validate=PRINT_ANSWER_AND_FAIL, answer=canned("bad", root))
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake))
    assert outcome.status == "ok"
    assert outcome.reason is None
    assert len(outcome.findings) == 5
    assert outcome.version == "2.1.337"


@pytest.mark.parametrize("status", [2, 3, 64, 127, 255])
def test_any_other_exit_status_is_a_skip_that_names_it(tmp_path: Path, status: int) -> None:
    fake = _fake(tmp_path, validate=f'cat "$here/{ANSWER_FILE}"\n{exits_with(status)}')
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake))
    assert outcome.status == "skipped"
    assert outcome.findings == ()
    assert outcome.reason == f"claude plugin validate exited with status {status}"
    assert outcome.version == "2.1.337"


def test_a_program_ended_by_a_signal_is_a_skip(tmp_path: Path) -> None:
    fake = _fake(tmp_path, validate="kill -TERM $$")
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake))
    assert outcome.status == "skipped"
    assert outcome.reason == "claude plugin validate exited with status -15"


@pytest.mark.parametrize(
    "printed",
    [
        "not json at all\n",
        "",
        " ",
        "\n",
        "{",
        '{"success": tru}',
        "[1, 2",
        "'single': 'quotes'",
    ],
)
def test_output_that_is_not_json_is_a_skip(tmp_path: Path, printed: str) -> None:
    fake = _fake(tmp_path, answer=printed)
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake))
    assert outcome.status == "skipped"
    assert outcome.findings == ()
    assert outcome.reason == "claude plugin validate did not print JSON"


def test_output_that_is_not_utf8_is_a_skip(tmp_path: Path) -> None:
    fake = install_fake(tmp_path / "bin", answer=b'{"success": "\xff\xfe"}')
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake))
    assert outcome.status == "skipped"
    assert outcome.reason == "claude plugin validate did not print JSON"


def test_json_nested_past_the_recursion_limit_is_a_skip_not_a_crash(tmp_path: Path) -> None:
    fake = _fake(tmp_path, answer="[" * 200_000)
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake))
    assert outcome.status == "skipped"
    assert outcome.reason == "claude plugin validate did not print JSON"


def test_a_json_that_is_not_what_the_program_prints_is_a_skip_whatever_the_exit_status(
    tmp_path: Path,
) -> None:
    root = tmp_path / "plugin"
    for status_shell in (PRINT_ANSWER, PRINT_ANSWER_AND_FAIL):
        fake = _fake(tmp_path, validate=status_shell, answer=canned("drift", root))
        outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake))
        assert outcome.status == "skipped"
        assert outcome.findings == ()
        assert outcome.reason == (
            "claude plugin validate printed JSON this adapter does not know: "
            "manifest is missing or not an object"
        )


# --- what the program prints: its size -----------------------------------------------------------


def _padded(document: str, size: int) -> str:
    return document + " " * (size - len(document.encode()))


def test_output_of_exactly_the_cap_is_read(tmp_path: Path) -> None:
    fake = _fake(tmp_path, answer=_padded(canned("ok", tmp_path / "plugin"), MAX_OUTPUT_BYTES))
    assert (tmp_path / "bin" / ANSWER_FILE).stat().st_size == MAX_OUTPUT_BYTES
    assert run_validate(_plugin(tmp_path), claude_bin=str(fake)).status == "ok"


def test_output_one_byte_over_the_cap_is_a_skip(tmp_path: Path) -> None:
    fake = _fake(tmp_path, answer=_padded(canned("ok", tmp_path / "plugin"), MAX_OUTPUT_BYTES + 1))
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake))
    assert outcome.status == "skipped"
    assert outcome.reason == "claude printed more than 1,048,576 bytes"


def test_the_cap_is_one_mebibyte() -> None:
    assert MAX_OUTPUT_BYTES == 1_048_576


# --- the timeout ---------------------------------------------------------------------------------


def test_the_timeout_of_a_validate_is_thirty_seconds() -> None:
    assert VALIDATE_TIMEOUT_S == 30.0


def test_a_program_that_runs_past_the_timeout_is_a_skip_that_says_so(tmp_path: Path) -> None:
    fake = _fake(tmp_path, validate="exec sleep 30")
    started = time.monotonic()
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake), timeout_s=SHORT_TIMEOUT_S)
    assert time.monotonic() - started < GRACE_SECONDS
    assert outcome.status == "skipped"
    assert outcome.findings == ()
    assert outcome.reason == "claude timed out after 0.3 s"
    assert outcome.version == "2.1.337"


def test_a_whole_number_of_seconds_reads_without_a_fraction_in_the_reason(tmp_path: Path) -> None:
    fake = _fake(tmp_path, validate="exec sleep 30")
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake), timeout_s=1.0)
    assert outcome.reason == "claude timed out after 1 s"


def _process_state(pid_file: Path) -> str:
    """What `ps` says of the process whose number the file holds: empty when it is gone."""
    done = subprocess.run(
        ["ps", "-o", "stat=", "-p", pid_file.read_text(encoding="utf-8").strip()],
        capture_output=True,
        text=True,
        check=False,
    )
    return done.stdout.strip()


def test_what_the_program_started_is_ended_with_it_and_the_program_itself_is_reaped(
    tmp_path: Path,
) -> None:
    children = "\n".join(
        [
            f"sleep {SLOW_CHILD_SECONDS} &",
            'echo $! > "$here/child.pid"',
            'echo $$ > "$here/leader.pid"',
            "wait",
        ]
    )
    fake = _fake(tmp_path, validate=children)
    started = time.monotonic()
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake), timeout_s=GROUP_TIMEOUT_S)
    assert time.monotonic() - started < GRACE_SECONDS
    assert outcome.status == "skipped"
    child_state = _process_state(tmp_path / "bin" / "child.pid")
    assert child_state == "" or child_state.startswith("Z")
    assert _process_state(tmp_path / "bin" / "leader.pid") == ""


def test_a_version_call_that_hangs_does_not_stop_the_validate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(claude_validate, "VERSION_TIMEOUT_S", SHORT_TIMEOUT_S)
    fake = install_fake(
        tmp_path / "bin", version="exec sleep 30", answer=canned("ok", tmp_path / "plugin")
    )
    started = time.monotonic()
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake))
    assert time.monotonic() - started < GRACE_SECONDS
    assert outcome.status == "ok"
    assert outcome.version is None


def test_the_timeout_of_a_version_call_is_ten_seconds() -> None:
    assert claude_validate.VERSION_TIMEOUT_S == 10.0


@pytest.mark.parametrize("timeout", [0.0, -1.0, -0.001])
def test_a_timeout_that_is_not_positive_is_refused(tmp_path: Path, timeout: float) -> None:
    fake = _fake(tmp_path)
    with pytest.raises(ValueError, match="timeout_s must be positive"):
        run_validate(_plugin(tmp_path), claude_bin=str(fake), timeout_s=timeout)
    assert calls(fake) == ()


# --- the program itself --------------------------------------------------------------------------


def test_a_program_that_is_not_there_is_a_skip_that_names_it(tmp_path: Path) -> None:
    missing = tmp_path / "nowhere" / "claude"
    outcome = run_validate(_plugin(tmp_path), claude_bin=os.fspath(missing))
    assert outcome.status == "skipped"
    assert outcome.findings == ()
    assert outcome.version is None
    assert outcome.reason == f'claude was not found or cannot be run: "{missing}"'


def test_a_program_name_with_a_control_code_is_shown_escaped(tmp_path: Path) -> None:
    outcome = run_validate(_plugin(tmp_path), claude_bin="no\x1b[2Jthere")
    assert outcome.reason is not None
    assert "\x1b" not in outcome.reason
    assert "\\x1b" in outcome.reason


def test_a_file_that_cannot_be_executed_is_a_skip(tmp_path: Path) -> None:
    fake = _fake(tmp_path)
    fake.chmod(stat.S_IRUSR | stat.S_IWUSR)
    outcome = run_validate(_plugin(tmp_path), claude_bin=os.fspath(fake))
    assert outcome.status == "skipped"
    assert outcome.reason == f'claude was not found or cannot be run: "{fake}"'


def test_an_empty_program_name_is_not_taken_for_the_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _fake(tmp_path)
    monkeypatch.setenv("PATH", os.fspath(fake.parent) + os.pathsep + os.environ["PATH"])
    outcome = run_validate(_plugin(tmp_path), claude_bin="")
    assert outcome.status == "skipped"
    assert outcome.reason == 'claude was not found or cannot be run: ""'
    assert calls(fake) == ()


def test_no_program_name_means_claude_on_the_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _fake(tmp_path)
    monkeypatch.setenv("PATH", os.fspath(fake.parent) + os.pathsep + os.environ["PATH"])
    outcome = run_validate(_plugin(tmp_path))
    assert outcome.status == "ok"
    assert len(calls(fake)) == 2
    assert CLAUDE_BINARY == "claude"


def test_a_path_without_claude_is_a_skip_that_names_the_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", os.fspath(empty))
    outcome = run_validate(_plugin(tmp_path))
    assert outcome.status == "skipped"
    assert outcome.reason == 'claude was not found or cannot be run: "claude"'


def test_a_program_that_cannot_be_started_is_a_skip(tmp_path: Path) -> None:
    broken = tmp_path / "bin" / "claude"
    broken.parent.mkdir()
    broken.write_text("#!/nonexistent/interpreter\n", encoding="utf-8")
    broken.chmod(0o755)
    outcome = run_validate(_plugin(tmp_path), claude_bin=os.fspath(broken))
    assert outcome.status == "skipped"
    assert outcome.findings == ()
    assert outcome.version is None
    assert outcome.reason is not None
    assert outcome.reason.startswith("claude could not be started: ")


# --- the whole thing through a lint run -----------------------------------------------------------


def test_nothing_is_written_below_the_plugin_root(tmp_path: Path) -> None:
    root = _plugin(tmp_path)
    before = sorted(item.relative_to(root) for item in root.rglob("*"))
    fake = _fake(tmp_path, validate=PRINT_ANSWER_AND_FAIL, answer=canned("bad", root))
    run_validate(root, claude_bin=str(fake))
    assert sorted(item.relative_to(root) for item in root.rglob("*")) == before


def test_a_relative_program_path_is_looked_for_where_the_caller_is_not_where_it_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _fake(tmp_path)
    monkeypatch.chdir(fake.parent)
    outcome = run_validate(_plugin(tmp_path), claude_bin="./claude")
    assert outcome.status == "ok"
    assert len(calls(fake)) == 2


def test_a_folder_is_not_a_program(tmp_path: Path) -> None:
    folder = tmp_path / "claude"
    folder.mkdir()
    outcome = run_validate(_plugin(tmp_path), claude_bin=os.fspath(folder))
    assert outcome.status == "skipped"
    assert outcome.reason == f'claude was not found or cannot be run: "{folder}"'


def test_an_operating_system_error_with_no_text_is_named_by_its_class(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        raise OSError

    fake = _fake(tmp_path)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    outcome = run_validate(_plugin(tmp_path), claude_bin=os.fspath(fake))
    assert outcome.status == "skipped"
    assert outcome.reason == "claude could not be started: OSError"


def test_an_operating_system_error_with_a_text_gives_the_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        raise PermissionError(13, "Permission denied")

    fake = _fake(tmp_path)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    outcome = run_validate(_plugin(tmp_path), claude_bin=os.fspath(fake))
    assert outcome.reason == "claude could not be started: Permission denied"


def test_the_config_folder_is_made_by_the_tempfile_module_with_the_adapter_prefix(
    tmp_path: Path,
) -> None:
    fake = _fake(tmp_path)
    run_validate(_plugin(tmp_path), claude_bin=os.fspath(fake))
    assert SANDBOX_PREFIX == "yakiire-claude-"
    for call in calls(fake):
        assert Path(call.values["CLAUDE_CONFIG_DIR"]).name.startswith(SANDBOX_PREFIX)


def test_an_outcome_is_a_frozen_value_with_no_room_for_another_field() -> None:
    outcome = ValidateOutcome("ok")
    assert (outcome.findings, outcome.reason, outcome.version) == ((), None, None)
    with pytest.raises(dataclasses.FrozenInstanceError):
        delattr(outcome, "status")
    assert not hasattr(outcome, "__dict__")


def test_a_program_that_ignores_the_polite_signal_is_ended_all_the_same(tmp_path: Path) -> None:
    stubborn = "trap '' TERM HUP INT\nexec sleep 30"
    fake = _fake(tmp_path, validate=stubborn)
    started = time.monotonic()
    outcome = run_validate(_plugin(tmp_path), claude_bin=str(fake), timeout_s=GROUP_TIMEOUT_S)
    assert time.monotonic() - started < GRACE_SECONDS
    assert outcome.reason == f"claude timed out after {GROUP_TIMEOUT_S:g} s"


@pytest.mark.parametrize(
    ("blank", "shown"), [(" ", " "), ("\t", "\\t"), ("\n", "\\n"), ("\r\n", "\\r\\n"), ("  ", "  ")]
)
def test_a_program_name_that_is_only_blank_is_a_skip_that_shows_it_escaped(
    tmp_path: Path, blank: str, shown: str
) -> None:
    outcome = run_validate(_plugin(tmp_path), claude_bin=blank)
    assert outcome.status == "skipped"
    assert outcome.reason == f'claude was not found or cannot be run: "{shown}"'


@pytest.mark.parametrize("blank", [" ", "\t", "\n"])
def test_a_blank_only_program_name_gives_no_version(blank: str) -> None:
    assert claude_validate.claude_version(blank) is None
