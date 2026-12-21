"""Wave 2 / S12-C, unit 1: the terminal rule, the per-call challenge and the R-INERT rule.

What is pinned for `terminal_gate` (S12G-1 option A: the rule is accident prevention):

- the terminal table: an approval needs standard input AND standard output on a terminal; a refusal
  (`ApprovalRequiresTerminal`, reason `approval_requires_terminal`) prints nothing and reads
  nothing, and comes before anything else, a bad hash included;
- the challenge is `<first 8 hex of the hash>-<6 hex nonce>`, built from `secrets.token_hex(3)`,
  fresh at each call; a hash with the `sha256:` scheme gives the same prefix; a hash or a nonce
  that is not lowercase hex is `BadUsage`;
- the order is the screen lines, then the prompt with the challenge, then exactly ONE read of at
  most 1024 characters; there is no retry;
- EOF, an empty, a wrong, a too long (cut by the limit), a NUL, a non-ASCII or a homoglyph answer
  is `ApprovalChallengeFailed` and never a `TypeError`; the right answer, padded with spaces or a
  carriage return, returns the channel `tty_challenge`;
- the comparison is `hmac.compare_digest` over the UTF-8 bytes;
- `SystemTerminal` reads `sys.stdin` and writes `sys.stdout` at call time, and an unreadable or
  closed stream is "not a terminal" or "no answer", never a crash;
- the pty, `expect` and `script` cases PASS the rule and are documented as passing: the module text
  says so and a test pins that sentence; the real pty runs are in the test of the command line;
- R-INERT: no new module reads a setting, names the inert key in code or names the config file;
  the checker itself is run on small synthetic modules, with and without the token.
"""

import ast
import hmac
import re
import secrets
import sys
from pathlib import Path
from typing import Final

import pytest

import yakiire.supplychain.terminal_gate as terminal_gate
from tests.supplychain.lock_cli_support import (
    HEAVY_MODULES,
    NEW_MODULE_GLOBS,
    SRC_PACKAGE,
    FakeTerminal,
    challenge_from_writes,
    inert_rule_violations,
    loaded_after_import,
    new_module_paths,
)
from yakiire.supplychain.errors import ApprovalRequiresTerminal
from yakiire.supplychain.lock_errors import ApprovalChallengeFailed, BadUsage
from yakiire.supplychain.terminal_gate import (
    CHANNEL_TTY_CHALLENGE,
    MAX_ANSWER_CHARS,
    SystemTerminal,
    make_challenge,
    require_approval,
)

HASH: Final = "ab12cd34" + "ef" * 28
NONCE: Final = "0a1b2c"
CHALLENGE: Final = f"{HASH[:8]}-{NONCE}"
SCREEN: Final = ["tier: external", "key: demo/skill"]
ALLOWED_IMPORTS: Final = frozenset(
    {"yakiire.supplychain.errors", "yakiire.supplychain.lock_errors", "yakiire.core.terminal"}
)

# id -> an answer that must be refused; each is built from the challenge so it is a near miss
BAD_ANSWERS: Final = {
    "eof": None,
    "empty": "",
    "blank": "   ",
    "wrong-nonce": f"{HASH[:8]}-ffffff",
    "prefix-only": HASH[:8],
    "no-dash": CHALLENGE.replace("-", ""),
    "challenge-plus-x": CHALLENGE + "x",
    "challenge-minus-last": CHALLENGE[:-1],
    "upper-case": CHALLENGE.upper(),
    "inner-space": CHALLENGE.replace("-", " "),
    "over-long-after-the-challenge": CHALLENGE + " " * 2000,
    "very-long": "x" * 5000,
    "nul-suffix": CHALLENGE + "\x00",
    "nul-only": "\x00",
    "non-ascii": "\u00e9" * len(CHALLENGE),
    "homoglyph": CHALLENGE.replace("a", "\u0430"),
    "nbsp-padded": "\u00a0" + CHALLENGE,
    "lone-surrogate": "\ud800" + CHALLENGE,
}


def _approve(terminal: FakeTerminal) -> str:
    return require_approval(terminal, screen_lines=SCREEN, subject_hash=HASH, nonce=NONCE)


@pytest.mark.parametrize(
    ("stdin_tty", "stdout_tty", "allowed"),
    [(True, True, True), (True, False, False), (False, True, False), (False, False, False)],
    ids=["both", "stdin-only", "stdout-only", "neither"],
)
def test_the_terminal_table(stdin_tty: bool, stdout_tty: bool, allowed: bool) -> None:
    terminal = FakeTerminal(stdin_tty=stdin_tty, stdout_tty=stdout_tty, answers=[CHALLENGE])
    if allowed:
        assert _approve(terminal) == CHANNEL_TTY_CHALLENGE
        return
    with pytest.raises(ApprovalRequiresTerminal) as caught:
        _approve(terminal)
    assert caught.value.reason == "approval_requires_terminal"
    assert caught.value.exit_code == 2
    assert terminal.events == []


def test_the_terminal_check_comes_before_the_hash_is_looked_at() -> None:
    terminal = FakeTerminal(stdin_tty=False, answers=[CHALLENGE])
    with pytest.raises(ApprovalRequiresTerminal):
        require_approval(terminal, screen_lines=SCREEN, subject_hash="not a hash", nonce=NONCE)
    assert terminal.events == []


def test_the_channel_constant_is_tty_challenge() -> None:
    assert CHANNEL_TTY_CHALLENGE == "tty_challenge"
    assert MAX_ANSWER_CHARS == 1024


def test_the_challenge_is_eight_hex_of_the_hash_a_dash_and_the_nonce() -> None:
    assert make_challenge(HASH, nonce=NONCE) == CHALLENGE
    assert make_challenge("sha256:" + HASH, nonce=NONCE) == CHALLENGE
    assert re.fullmatch(r"ab12cd34-[0-9a-f]{6}", make_challenge(HASH))


def test_the_nonce_is_fresh_at_every_call() -> None:
    challenges = {make_challenge(HASH) for _ in range(40)}
    assert len(challenges) > 1
    assert all(re.fullmatch(r"ab12cd34-[0-9a-f]{6}", challenge) for challenge in challenges)


def test_the_nonce_comes_from_secrets_token_hex_of_three_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[int] = []

    def fake_token_hex(nbytes: int) -> str:
        calls.append(nbytes)
        return "abcdef"

    monkeypatch.setattr(secrets, "token_hex", fake_token_hex)
    assert make_challenge(HASH) == "ab12cd34-abcdef"
    assert calls == [3]


def test_each_prompt_a_program_reads_holds_its_own_nonce() -> None:
    seen: set[str] = set()
    for _ in range(12):
        terminal = FakeTerminal(answers=[challenge_from_writes])
        assert require_approval(terminal, screen_lines=SCREEN, subject_hash=HASH) == "tty_challenge"
        seen.add(challenge_from_writes(terminal.writes))
    assert len(seen) > 1
    assert all(challenge.startswith("ab12cd34-") for challenge in seen)


@pytest.mark.parametrize("subject", ["", "abc123", "AB12CD34" + "EF" * 28, "zz" * 32, "sha256:xy"])
def test_a_hash_that_is_not_lowercase_hex_is_bad_usage(subject: str) -> None:
    with pytest.raises(BadUsage) as caught:
        make_challenge(subject, nonce=NONCE)
    assert caught.value.reason == "bad_usage"
    assert subject not in str(caught.value) or subject == ""


@pytest.mark.parametrize("nonce", ["", "12345", "1234567", "ABCDEF", "xyz123", "12 456"])
def test_a_nonce_that_is_not_six_lowercase_hex_is_bad_usage(nonce: str) -> None:
    with pytest.raises(BadUsage):
        make_challenge(HASH, nonce=nonce)


@pytest.mark.parametrize("answer", list(BAD_ANSWERS.values()), ids=list(BAD_ANSWERS))
def test_a_bad_answer_is_a_refusal_and_never_a_type_error(answer: str | None) -> None:
    terminal = FakeTerminal(answers=[answer])
    with pytest.raises(ApprovalChallengeFailed) as caught:
        _approve(terminal)
    assert caught.value.reason == "approval_challenge_failed"
    assert caught.value.exit_code == 2
    assert CHALLENGE not in str(caught.value)


@pytest.mark.parametrize(
    "answer",
    [CHALLENGE, f"  {CHALLENGE}  ", f"{CHALLENGE}\r", f"\t{CHALLENGE}\t"],
    ids=["exact", "spaces", "carriage-return", "tabs"],
)
def test_the_right_answer_returns_the_channel(answer: str) -> None:
    assert _approve(FakeTerminal(answers=[answer])) == "tty_challenge"


def test_the_screen_comes_first_then_the_prompt_then_exactly_one_read() -> None:
    terminal = FakeTerminal(answers=[CHALLENGE])
    _approve(terminal)
    assert [kind for kind, _ in terminal.events] == ["write", "write", "write", "read"]
    assert terminal.writes == [
        "tier: external\n",
        "key: demo/skill\n",
        f"Type {CHALLENGE} to approve, anything else cancels: ",
    ]
    assert terminal.read_limits == [1024]


def test_there_is_no_retry() -> None:
    terminal = FakeTerminal(answers=[f"{HASH[:8]}-ffffff", CHALLENGE])
    with pytest.raises(ApprovalChallengeFailed):
        _approve(terminal)
    assert terminal.read_limits == [1024]


def test_the_comparison_is_compare_digest_over_utf8_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, object]] = []
    real = hmac.compare_digest

    def spy(left: bytes, right: bytes) -> bool:
        calls.append((left, right))
        return real(left, right)

    monkeypatch.setattr(hmac, "compare_digest", spy)
    _approve(FakeTerminal(answers=[f"  {CHALLENGE} "]))
    non_ascii = "\u00e9" * 15
    with pytest.raises(ApprovalChallengeFailed):
        _approve(FakeTerminal(answers=[non_ascii]))
    assert calls == [
        (CHALLENGE.encode("utf-8"), CHALLENGE.encode("utf-8")),
        (non_ascii.encode("utf-8"), CHALLENGE.encode("utf-8")),
    ]
    assert all(type(item) is bytes for pair in calls for item in pair)


class _Stream:
    """A text stream stand-in with a chosen `isatty` and a scripted `readline`."""

    def __init__(self, text: str = "", *, tty: bool = False) -> None:
        self._lines = text.splitlines(keepends=True)
        self._tty = tty
        self.written: list[str] = []
        self.flushes = 0

    def isatty(self) -> bool:
        return self._tty

    def readline(self, limit: int = -1) -> str:
        if not self._lines:
            return ""
        line = self._lines.pop(0)
        if 0 <= limit < len(line):
            self._lines.insert(0, line[limit:])
            return line[:limit]
        return line

    def write(self, text: str) -> int:
        self.written.append(text)
        return len(text)

    def flush(self) -> None:
        self.flushes += 1


class _BrokenStream(_Stream):
    def isatty(self) -> bool:
        raise ValueError("I/O operation on closed file")

    def readline(self, limit: int = -1) -> str:
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")


def test_the_system_terminal_follows_sys_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    stdin = _Stream("first line\nsecond\n", tty=True)
    stdout = _Stream(tty=True)
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    terminal = SystemTerminal()
    assert terminal.stdin_is_tty() is True
    assert terminal.stdout_is_tty() is True
    assert terminal.read_line(1024) == "first line\n"
    assert terminal.read_line(3) == "sec"
    terminal.write("hello")
    assert stdout.written == ["hello"]
    assert stdout.flushes == 1


def test_the_system_terminal_reports_end_of_input_as_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", _Stream("", tty=True))
    assert SystemTerminal().read_line(1024) is None


def test_the_system_terminal_with_a_pipe_is_not_a_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", _Stream("x\n", tty=False))
    monkeypatch.setattr(sys, "stdout", _Stream(tty=False))
    assert SystemTerminal().stdin_is_tty() is False
    assert SystemTerminal().stdout_is_tty() is False


def test_a_missing_or_broken_stream_is_not_a_terminal_and_gives_no_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "stdin", None)
    monkeypatch.setattr(sys, "stdout", _BrokenStream())
    terminal = SystemTerminal()
    assert terminal.stdin_is_tty() is False
    assert terminal.stdout_is_tty() is False
    monkeypatch.setattr(sys, "stdin", _BrokenStream())
    assert terminal.read_line(1024) is None


def test_the_system_terminal_in_a_script_run_refuses_without_printing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stdin = _Stream(CHALLENGE + "\n", tty=False)
    stdout = _Stream(tty=True)
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    with pytest.raises(ApprovalRequiresTerminal):
        require_approval(SystemTerminal(), screen_lines=SCREEN, subject_hash=HASH, nonce=NONCE)
    assert stdout.written == []
    assert stdin.readline(1024) == CHALLENGE + "\n"


def test_the_module_text_documents_that_a_pseudo_terminal_passes() -> None:
    text = terminal_gate.__doc__ or ""
    flat = " ".join(text.split())
    assert "ACCIDENT PREVENTION" in flat
    assert "NOT A SECURITY BOUNDARY" in flat
    for program in ("pty", "expect", "script"):
        assert program in flat
    assert "passes both checks" in flat


def test_terminal_gate_imports_only_the_standard_library_and_the_error_modules() -> None:
    tree = ast.parse((SRC_PACKAGE / "terminal_gate.py").read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.add(node.module or "")
    foreign = {name for name in modules if name.split(".")[0] not in sys.stdlib_module_names}
    assert foreign <= ALLOWED_IMPORTS
    assert {"hmac", "secrets"} <= modules


@pytest.mark.parametrize(
    "module", ["yakiire.supplychain.terminal_gate", "yakiire.supplychain.lock_errors"]
)
def test_importing_a_new_module_in_a_fresh_interpreter_is_cheap(
    module: str, tmp_path: Path
) -> None:
    loaded = loaded_after_import(module, cwd=tmp_path)
    assert module in loaded
    heavy = sorted(name for name in loaded if name.split(".")[0] in HEAVY_MODULES)
    assert heavy == []
    assert "yakiire.supplychain.homecheck" not in loaded


def test_no_new_module_reads_a_setting_or_names_the_inert_key() -> None:
    paths = new_module_paths()
    assert {"terminal_gate.py", "lock_errors.py"} <= {path.name for path in paths}
    assert len(NEW_MODULE_GLOBS) == 5
    problems = {path.name: inert_rule_violations(path) for path in paths}
    assert {name: found for name, found in problems.items() if found} == {}


def _violations(tmp_path: Path, name: str, source: str) -> list[str]:
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    return inert_rule_violations(path)


SETTINGS_IMPORTS: Final = {
    "from-module": "from yakiire.core.settings_file import load_settings\n",
    "from-name": "from yakiire.core import settings\n",
    "plain": "import yakiire.core.settings as loaded\n",
    "nested": "def f() -> None:\n    from yakiire.core.settings import load\n",
    "relative": "from . import settings\n",
}
TOKEN_USES: Final = {
    "name": "approve_without_tty = True\n",
    "attribute": "value = settings_object.approve_without_tty\n",
    "keyword": "call(approve_without_tty=True)\n",
    "string": 'KEY = "approve_without_tty"\n',
    "f-string": 'text = f"{a} approve_without_tty"\n',
    "argument": "def f(approve_without_tty):\n    return 1\n",
    "definition": "def approve_without_tty():\n    return 1\n",
    "import-name": "from somewhere import approve_without_tty\n",
}


@pytest.mark.parametrize("source", list(SETTINGS_IMPORTS.values()), ids=list(SETTINGS_IMPORTS))
def test_the_checker_finds_an_import_of_settings(tmp_path: Path, source: str) -> None:
    found = _violations(tmp_path, "module.py", source)
    assert found
    assert all("(i)" in line for line in found)


@pytest.mark.parametrize("source", list(TOKEN_USES.values()), ids=list(TOKEN_USES))
def test_the_checker_finds_the_token_in_code(tmp_path: Path, source: str) -> None:
    found = _violations(tmp_path, "module.py", source)
    assert found
    assert any("(ii)" in line for line in found)


def test_the_checker_finds_the_config_file_name_in_a_string(tmp_path: Path) -> None:
    found = _violations(tmp_path, "module.py", 'path = home / "config.yaml"\n')
    assert [line.split(": ", 1)[1] for line in found] == ["(iii) string holds config.yaml"]


def test_the_checker_ignores_docstrings_comments_and_clean_code(tmp_path: Path) -> None:
    source = (
        '"""The key approve_without_tty and the file config.yaml."""\n\n'
        "NAME = 'settings'  # approve_without_tty config.yaml\n\n\n"
        "def f() -> int:\n"
        '    """Not code: approve_without_tty."""\n'
        "    return 1\n"
    )
    assert _violations(tmp_path, "module.py", source) == []


def test_the_help_module_may_state_the_key_only_in_a_final_string_constant(tmp_path: Path) -> None:
    final = 'from typing import Final\n\nHELP: Final = "the key approve_without_tty is inert"\n'
    subscripted = (
        'from typing import Final\n\nHELP: Final[str] = "approve_without_tty config.yaml"\n'
    )
    dotted = 'import typing\n\nHELP: typing.Final = ("approve_without_tty " "config.yaml")\n'
    assert _violations(tmp_path, "lock_help.py", final) == []
    assert _violations(tmp_path, "lock_help.py", subscripted) == []
    assert _violations(tmp_path, "lock_help.py", dotted) == []
    assert _violations(tmp_path, "lock_help.py", 'LOOSE = "x" + "config.yaml"\n') == []


@pytest.mark.parametrize(
    "source",
    [
        'HELP = "approve_without_tty"\n',
        'def f() -> str:\n    return "approve_without_tty"\n',
        "approve_without_tty = 1\n",
        "from typing import Final\n\nHELP: Final = settings.approve_without_tty\n",
        "from yakiire.core.settings import load\n",
    ],
    ids=["not-final", "in-function", "as-name", "as-attribute", "settings-import"],
)
def test_the_help_module_is_not_exempt_outside_a_final_string(tmp_path: Path, source: str) -> None:
    assert _violations(tmp_path, "lock_help.py", source)


def test_another_module_is_never_exempt(tmp_path: Path) -> None:
    source = 'from typing import Final\n\nHELP: Final = "approve_without_tty config.yaml"\n'
    found = _violations(tmp_path, "terminal_gate.py", source)
    assert sorted(line.split(": ", 1)[1].split(" ", 1)[0] for line in found) == ["(ii)", "(iii)"]
