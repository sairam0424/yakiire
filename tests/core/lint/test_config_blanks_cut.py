"""The two classes of input every verifier round found a gap in, for `yakiire-lint.toml`.

Blank-only text (one space, one tab, a newline written as an escape) in a key or a value, and text
so long that a message must cut it: an unknown key is shown cut to 80 characters with an ellipsis
(and one of exactly 80 whole), a blank-only key is shown as the escape of what it holds.
"""

from pathlib import Path
from typing import Final

import pytest

from yakiire.core.lint.config import CONFIG_FILE_NAME, SHOWN_KEY_CHARS, load_config
from yakiire.core.skillfmt.errors import UsageError

BLANKS: Final = [(" ", " "), ("\\t", "\\t"), ("\\n", "\\n"), ("  ", "  ")]


def _write(folder: Path, text: str) -> None:
    (folder / CONFIG_FILE_NAME).write_text(text, encoding="utf-8")


@pytest.mark.parametrize(("written", "shown"), BLANKS)
def test_a_blank_only_key_is_an_unknown_key_shown_as_it_is_escaped(
    tmp_path: Path, written: str, shown: str
) -> None:
    _write(tmp_path, f'"{written}" = 1\n')
    with pytest.raises(UsageError) as caught:
        load_config(tmp_path, None)
    assert f"unknown key '{shown}';" in str(caught.value)


def test_the_limit_of_a_shown_key_is_eighty_characters() -> None:
    assert SHOWN_KEY_CHARS == 80


def test_a_key_of_exactly_the_limit_is_shown_whole(tmp_path: Path) -> None:
    key = "k" * SHOWN_KEY_CHARS
    _write(tmp_path, f"{key} = 1\n")
    with pytest.raises(UsageError) as caught:
        load_config(tmp_path, None)
    assert f"unknown key '{key}';" in str(caught.value)


def test_a_key_one_over_the_limit_is_cut_with_an_ellipsis(tmp_path: Path) -> None:
    key = "k" * (SHOWN_KEY_CHARS + 1)
    _write(tmp_path, f"{key} = 1\n")
    with pytest.raises(UsageError) as caught:
        load_config(tmp_path, None)
    assert f"unknown key '{'k' * SHOWN_KEY_CHARS}...';" in str(caught.value)


def test_a_key_of_thousands_of_characters_does_not_fill_the_message(tmp_path: Path) -> None:
    key = "x" * 50_000
    _write(tmp_path, f"{key} = 1\n")
    with pytest.raises(UsageError) as caught:
        load_config(tmp_path, None)
    assert len(str(caught.value)) < 400


def test_a_key_is_cut_before_it_is_escaped(tmp_path: Path) -> None:
    key = "\\u001b" * 100
    _write(tmp_path, f'"{key}" = 1\n')
    with pytest.raises(UsageError) as caught:
        load_config(tmp_path, None)
    assert ("\\x1b" * SHOWN_KEY_CHARS + "...") in str(caught.value)
    assert ("\\x1b" * (SHOWN_KEY_CHARS + 1)) not in str(caught.value)


@pytest.mark.parametrize("blank", [" ", "\\t", "\\n", "   "])
def test_a_blank_only_tier_is_not_a_tier(tmp_path: Path, blank: str) -> None:
    _write(tmp_path, f'tier = "{blank}"\n')
    with pytest.raises(UsageError, match="tier must be one of"):
        load_config(tmp_path, None)


@pytest.mark.parametrize("blank", [" ", "\\t", "\\n"])
def test_a_blank_only_target_is_not_a_target(tmp_path: Path, blank: str) -> None:
    _write(tmp_path, f'targets = ["{blank}"]\n')
    with pytest.raises(UsageError, match="targets must be a non-empty list"):
        load_config(tmp_path, None)


@pytest.mark.parametrize("blank", [" ", "\\t", "\\n"])
def test_a_blank_only_ignore_entry_is_kept_for_the_engine_to_refuse(
    tmp_path: Path, blank: str
) -> None:
    _write(tmp_path, f'ignore = ["{blank}"]\n')
    found = load_config(tmp_path, None)
    assert found is not None and found.ignore == (blank.encode().decode("unicode_escape"),)


def test_a_long_target_is_not_a_target(tmp_path: Path) -> None:
    _write(tmp_path, f'targets = ["{"codex" * 5_000}"]\n')
    with pytest.raises(UsageError, match="targets must be a non-empty list"):
        load_config(tmp_path, None)


def test_a_long_tier_is_not_a_tier_and_does_not_fill_the_message(tmp_path: Path) -> None:
    _write(tmp_path, f'tier = "{"core" * 10_000}"\n')
    with pytest.raises(UsageError) as caught:
        load_config(tmp_path, None)
    assert len(str(caught.value)) < 400
