"""The lint lane's typed errors: all of them are YakiireError, so `main()` prints `error: ...` and
exits with their own code, and none of them can carry a raw terminal control code in its message."""

import unicodedata
from pathlib import Path

import pytest

from yakiire.core.errors import YakiireError
from yakiire.core.skillfmt.errors import SkillIOError, UsageError, YakiireLintError
from yakiire.core.terminal import printable

HOSTILE_NAME = "evil\x1b[2J\x1b]0;title\x07dir\nforged: line\r\u202e"
UNSAFE_CATEGORIES = {"Cc", "Cf", "Cs", "Zl", "Zp"}


def test_every_lint_error_is_a_yakiire_error() -> None:
    for error_class in (YakiireLintError, UsageError, SkillIOError):
        assert issubclass(error_class, YakiireError)
    assert issubclass(UsageError, YakiireLintError)
    assert issubclass(SkillIOError, YakiireLintError)


def test_the_exit_codes_are_the_spec_s() -> None:
    assert YakiireLintError.exit_code == 1
    assert UsageError.exit_code == 2
    assert SkillIOError.exit_code == 2


def test_a_usage_error_prints_as_its_message() -> None:
    assert str(UsageError("no PATH given")) == "no PATH given"


def test_a_lint_error_can_be_caught_as_the_shared_base() -> None:
    with pytest.raises(YakiireError) as raised:
        raise UsageError("bad --tier")
    assert raised.value.exit_code == 2


def test_a_skill_io_error_names_the_path_and_the_reason() -> None:
    error = SkillIOError(Path("/work/skills/pdf/SKILL.md"), "Permission denied")
    assert str(error) == "cannot read /work/skills/pdf/SKILL.md: Permission denied"
    assert error.path == "/work/skills/pdf/SKILL.md"
    assert error.reason == "Permission denied"


def test_a_skill_io_error_accepts_a_text_path_too() -> None:
    assert SkillIOError("skills/pdf/SKILL.md", "Is a directory").path == "skills/pdf/SKILL.md"


def test_a_skill_io_error_carries_the_escaped_path_not_the_raw_one() -> None:
    error = SkillIOError(Path("/work") / HOSTILE_NAME / "SKILL.md", "denied")
    assert error.path == printable(f"/work/{HOSTILE_NAME}/SKILL.md")
    assert "\x1b" not in error.path
    assert "\\x1b" in error.path


def test_no_character_that_drives_a_terminal_survives_in_the_message() -> None:
    error = SkillIOError(Path("/work") / HOSTILE_NAME, f"failed: {HOSTILE_NAME}")
    assert not [c for c in str(error) if unicodedata.category(c) in UNSAFE_CATEGORIES]
    assert not [c for c in error.reason if unicodedata.category(c) in UNSAFE_CATEGORIES]


def test_a_hostile_path_cannot_forge_a_second_line() -> None:
    error = SkillIOError(f"a\nerror: forged\n{HOSTILE_NAME}", "denied")
    assert "\n" not in str(error)
    assert "\r" not in str(error)


def test_a_skill_io_error_is_a_yakiire_error_with_exit_code_2() -> None:
    with pytest.raises(YakiireError) as raised:
        raise SkillIOError("x/SKILL.md", "denied")
    assert raised.value.exit_code == 2
