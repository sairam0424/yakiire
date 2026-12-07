"""What the config reader says when it refuses a file, word for word.

`test_config.py` looks for the key words of each message, so a word added at the end of one, or
a separator that changed, goes unseen. Here the whole message is compared. The reason of a TOML
syntax error is the one `tomllib` gives for the same text, taken from the library at test time
so that no wording of it is written down here.
"""

import tomllib
from pathlib import Path

from yakiire.core.lint.config import CONFIG_FILE_NAME, load_config
from yakiire.core.skillfmt.constants import TARGETS
from yakiire.core.skillfmt.errors import UsageError


def _refusal(tmp_path: Path, text: str) -> tuple[Path, str]:
    written = tmp_path / CONFIG_FILE_NAME
    written.write_text(text, encoding="utf-8")
    try:
        load_config(tmp_path, None)
    except UsageError as error:
        return written, str(error)
    raise AssertionError(f"the config {text!r} was accepted")


def test_a_wrong_tier_is_refused_with_the_three_tiers_named(tmp_path: Path) -> None:
    written, message = _refusal(tmp_path, 'tier = "weekly"\n')
    assert message == f"{written}: tier must be one of domain, core, always-on"


def test_wrong_targets_are_refused_with_every_target_named(tmp_path: Path) -> None:
    written, message = _refusal(tmp_path, 'targets = ["nope"]\n')
    expected = f"{written}: targets must be a non-empty list of names from {', '.join(TARGETS)}"
    assert message == expected


def test_a_wrong_ignore_is_refused_in_one_sentence(tmp_path: Path) -> None:
    written, message = _refusal(tmp_path, "ignore = [1]\n")
    assert message == f"{written}: ignore must be a list of rule ids"


def test_an_unknown_key_is_refused_with_the_known_keys_named(tmp_path: Path) -> None:
    written, message = _refusal(tmp_path, 'select = ["SK-FM"]\n')
    assert message == f"{written}: unknown key 'select'; the keys are targets, tier and ignore"


def test_text_that_is_not_toml_is_refused_with_the_reason_of_the_library(tmp_path: Path) -> None:
    text = "tier = \n"
    with_library = ""
    try:
        tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        with_library = str(error)
    assert with_library
    written, message = _refusal(tmp_path, text)
    assert message == f"{written}: not valid TOML: {with_library}"


def test_a_value_nested_too_deeply_is_refused_in_one_sentence(tmp_path: Path) -> None:
    written, message = _refusal(tmp_path, "a = " + "[" * 30_000 + "\n")
    assert message == f"{written}: the TOML is nested too deeply"
