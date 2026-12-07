"""SK-PLG-001 on blank input and on text that is cut (S01 5.4).

A value of `experimental.evals` that is only blank (one space, one tab, one newline, or blanks
inside a list) is not a folder name, and the finding shows the blank as it is; blanks around a good
name are part of the name, because a folder can be called that. The path of a finding and the text
it quotes are cut to 80 characters and ended with `...` in the message and in the data: 80 are
shown whole and 81 are cut.
"""

import json
from pathlib import Path

import pytest

from tests.core.lint.helpers import context, write_files
from yakiire.core.lint.engine import lint_plugin
from yakiire.core.lint.models import SkillResult
from yakiire.core.skillfmt.models import PluginRef

MANIFEST = ".claude-plugin/plugin.json"
SHOWN = 80
FAR_OVER = 300
BOUNDARY = [SHOWN - 1, SHOWN, SHOWN + 1, FAR_OVER]
BLANKS = {"a space": " ", "a tab": "\t", "a newline": "\n"}
BLANK_VALUES = list(BLANKS.values())
BLANK_IDS = list(BLANKS)


def _shown(text: str) -> str:
    """What a text is shown as: whole up to 80 characters, else its first 80 and `...`."""
    return text if len(text) <= SHOWN else text[:SHOWN] + "..."


def _evals(
    tmp_path: Path, value: object, files: dict[str, str | bytes] | None = None
) -> SkillResult:
    manifest = json.dumps({"experimental": {"evals": value}})
    root = write_files(tmp_path / "plug", {MANIFEST: manifest, **(files or {})})
    return lint_plugin(PluginRef(path=root, display="plug"), context(select=("SK-PLG-001",)))


# --- blanks ----------------------------------------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_value_of_blanks_is_a_bad_value_shown_as_it_is(tmp_path: Path, blank: str) -> None:
    for number, value in enumerate((blank, blank * 3, blank * 50)):
        (item,) = _evals(tmp_path / str(number), value).findings
        assert item.message == f'experimental.evals must name a folder, found "{value}"'
        assert dict(item.data) == {"reason": "bad_value", "found": f'"{value}"'}


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_first_entry_of_blanks_is_a_bad_value_and_a_later_one_is_not_read(
    tmp_path: Path, blank: str
) -> None:
    (item,) = _evals(tmp_path, [blank, "evals"], {"evals/case.md": "x"}).findings
    assert dict(item.data) == {"reason": "bad_value", "found": f'"{blank}"'}


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["a space", "a tab"])
def test_blanks_around_a_name_are_part_of_the_name(tmp_path: Path, blank: str) -> None:
    name = f"{blank}evals{blank}"
    (item,) = _evals(tmp_path / "a", name, {"evals/case.md": "x"}).findings
    assert dict(item.data) == {"reason": "eval_dir_missing", "path": name}
    assert _evals(tmp_path / "b", name, {f"{name}/case.md": "x"}).findings == ()


# --- cut text --------------------------------------------------------------------------------


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_missing_folder_is_cut_in_the_message_and_in_the_data(
    tmp_path: Path, length: int
) -> None:
    path = "e" * length
    (item,) = _evals(tmp_path, path).findings
    assert item.message == (
        f"experimental.evals names {_shown(path)}, which is not a folder in the plugin"
    )
    assert dict(item.data) == {"reason": "eval_dir_missing", "path": _shown(path)}


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_folder_outside_the_plugin_is_cut_in_the_message_and_in_the_data(
    tmp_path: Path, length: int
) -> None:
    path = "../" + "e" * (length - 3)
    (item,) = _evals(tmp_path, path).findings
    assert item.message == (
        f"experimental.evals names {_shown(path)}, which is outside the plugin folder"
    )
    assert dict(item.data) == {"reason": "outside_plugin_root", "path": _shown(path)}


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_text_that_is_not_a_folder_name_is_cut_inside_the_quotes(
    tmp_path: Path, length: int
) -> None:
    value = " " * length
    (item,) = _evals(tmp_path, value).findings
    found = f'"{_shown(value)}"'
    assert item.message == f"experimental.evals must name a folder, found {found}"
    assert dict(item.data) == {"reason": "bad_value", "found": found}


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_first_entry_that_is_not_a_folder_name_is_cut_inside_the_quotes(
    tmp_path: Path, length: int
) -> None:
    value = "\t" * length
    (item,) = _evals(tmp_path, [value]).findings
    assert dict(item.data)["found"] == f'"{_shown(value)}"'
