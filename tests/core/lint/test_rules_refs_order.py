"""SK-REF-001 and SK-REF-002: the order the rules report in and how often they look (S01 5.4).

SK-REF-002 reads the Markdown files the body names in the order of their paths, whatever order the
body names them in, so the rule gives the same findings in the same order on every run (a set of
names has no order of its own, and the engine sorts the findings only afterwards, so the rule is
called directly here). SK-REF-001 looks up each distinct path once, however many lines name it: a
body that names one path on every line must not cost one look-up per line.
"""

import os
from pathlib import Path
from typing import Any

import pytest

from tests.core.lint.folders import Files, ctx_of, folder_facts, lint_body, skill_folder
from yakiire.core.lint.rules.refs import ref_002

FILE_COUNT = 8
MENTIONS = 40
SHUFFLE = (3, 0, 6, 1, 7, 4, 2, 5)
TARGET = "references/target.md"


def _names() -> list[str]:
    return [f"references/f{number}.md" for number in range(FILE_COUNT)]


def _files() -> Files:
    files: Files = {name: "see [t](target.md)\n" for name in _names()}
    files[TARGET] = "# Target\n"
    return files


def _order_of_findings(tmp_path: Path, body: str) -> list[str]:
    facts = folder_facts(skill_folder(tmp_path, body, _files()))
    return [item.file for item in ref_002(facts, ctx_of("SK-REF-002"))]


def test_the_files_the_body_names_are_read_in_the_order_of_their_paths(tmp_path: Path) -> None:
    names = _names()
    body = "".join(f"read [x]({name})\n" for name in reversed(names))
    assert _order_of_findings(tmp_path, body) == names


def test_the_findings_do_not_depend_on_the_order_the_body_names_the_files_in(
    tmp_path: Path,
) -> None:
    names = _names()
    shuffled = [names[index] for index in SHUFFLE]
    forward = _order_of_findings(tmp_path / "a", "".join(f"[x]({n})\n" for n in names))
    mixed = _order_of_findings(tmp_path / "b", "".join(f"[x]({n})\n" for n in shuffled))
    assert forward == mixed == names


def test_a_path_named_on_many_lines_is_looked_up_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []
    real_lstat = os.lstat

    def lstat_spy(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        asked.append(os.fspath(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat_spy)
    body = "".join(f"line {number}: run scripts/ghost.py\n" for number in range(MENTIONS))
    result = lint_body(tmp_path, body, "SK-REF-001")
    assert len(result.findings) == MENTIONS
    assert len([path for path in asked if path.endswith(("scripts", "ghost.py"))]) == 1
