"""SK-PLG-001 keeps the blanks of the folder name it reports (S01 5.4).

A folder can be called ` evals` or `evals `, and `../evals ` leaves the plugin by its first two
characters: the message and the `path` of the finding quote the name exactly as the manifest has
it, blanks included, in the finding of a missing folder and in the one of a folder outside.
"""

import json
from pathlib import Path

import pytest

from tests.core.lint.helpers import context, write_files
from yakiire.core.lint.engine import lint_plugin
from yakiire.core.lint.models import SkillResult
from yakiire.core.skillfmt.models import PluginRef

MANIFEST = ".claude-plugin/plugin.json"
BLANKS = [" ", "\t", " \t "]
BLANK_IDS = ["a space", "a tab", "mixed"]


def _evals(tmp_path: Path, value: object) -> SkillResult:
    manifest = json.dumps({"experimental": {"evals": value}})
    root = write_files(tmp_path / "plug", {MANIFEST: manifest})
    return lint_plugin(PluginRef(path=root, display="plug"), context(select=("SK-PLG-001",)))


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_missing_folder_is_quoted_with_the_blanks_around_its_name(
    tmp_path: Path, blank: str
) -> None:
    for number, name in enumerate((f"evals{blank}", f"{blank}evals", f"{blank}evals{blank}")):
        (item,) = _evals(tmp_path / str(number), name).findings
        assert (
            item.message == f"experimental.evals names {name}, which is not a folder in the plugin"
        )
        assert dict(item.data) == {"reason": "eval_dir_missing", "path": name}


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_name_that_only_starts_with_blanks_before_the_dots_stays_in_the_plugin(
    tmp_path: Path, blank: str
) -> None:
    name = f"{blank}../evals"
    (item,) = _evals(tmp_path, name).findings
    assert dict(item.data) == {"reason": "eval_dir_missing", "path": name}


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_folder_outside_the_plugin_is_quoted_with_the_blanks_after_its_name(
    tmp_path: Path, blank: str
) -> None:
    for number, name in enumerate((f"../evals{blank}", f"/abs/evals{blank}")):
        (item,) = _evals(tmp_path / str(number), name).findings
        assert item.message == (
            f"experimental.evals names {name}, which is outside the plugin folder"
        )
        assert dict(item.data) == {"reason": "outside_plugin_root", "path": name}


@pytest.mark.parametrize("blank", BLANKS, ids=BLANK_IDS)
def test_a_name_that_leaves_the_plugin_by_its_first_characters_is_outside_with_its_blanks(
    tmp_path: Path, blank: str
) -> None:
    name = f"../{blank}evals{blank}"
    (item,) = _evals(tmp_path, name).findings
    assert item.message == f"experimental.evals names {name}, which is outside the plugin folder"
    assert dict(item.data) == {"reason": "outside_plugin_root", "path": name}
