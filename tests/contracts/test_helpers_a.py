"""What `helpers_a` promises the contract files that use it.

Not a contract: a few tests of the shared builders and readers, because every contract of lane A
stands on them. A helper that quietly did less than its name says (touched the real home, built a
skill that fails the gate, narrowed a JSON value without looking) would make a contract pass for
the wrong reason.
"""

import os
from pathlib import Path

import pytest

from tests.contracts.helpers_a import (
    add_symlink,
    as_dict,
    as_int,
    as_list,
    as_str,
    flat,
    invoke,
    isolate,
    lint_report,
    parse_object,
    relative_to_root,
    scan_report,
    skill_md,
    write_plugin,
    write_skill,
)

ISOLATED_VARIABLES = ("HOME", "YAKIIRE_HOME", "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR", "TMPDIR")


def test_flat_takes_out_colour_codes_and_box_lines_and_folds_blanks() -> None:
    boxed = "\x1b[1;31m╭────╮\n│ No  such\n option: --x │\x1b[0m\n╰────╯"
    assert flat(boxed) == "No such option: --x"


def test_isolate_points_every_folder_at_the_temporary_home_and_moves_the_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, cwd = tmp_path / "h", tmp_path / "w"
    assert isolate(monkeypatch, home, cwd) == cwd
    assert {os.environ[name] for name in ISOLATED_VARIABLES} == {str(home)}
    assert Path.cwd().resolve() == cwd.resolve()
    assert home.is_dir()


def test_the_json_readers_refuse_the_wrong_type() -> None:
    assert as_dict({"a": 1}) == {"a": 1}
    assert as_list([1]) == [1]
    assert as_str("x") == "x"
    assert as_int(3) == 3
    for bad in (as_dict, as_list, as_str, as_int):
        with pytest.raises(AssertionError):
            bad(None)
    with pytest.raises(AssertionError):
        as_int(True)  # a boolean is not a count
    with pytest.raises(AssertionError):
        as_dict([])
    with pytest.raises(AssertionError):
        as_list({})
    assert parse_object('{"a": [1]}') == {"a": [1]}


def test_relative_to_root_cuts_the_root_and_refuses_a_path_outside_it() -> None:
    assert relative_to_root("demo/a/b.md", "demo") == "a/b.md"
    assert relative_to_root("demo/a/b.md", "demo/") == "a/b.md"
    with pytest.raises(AssertionError):
        relative_to_root("demonstrate/a.md", "demo")


def test_skill_md_writes_the_name_the_description_the_extra_lines_and_the_body() -> None:
    text = skill_md("pdf", frontmatter=("hooks: {}",), body="# T\n", description="D.")
    assert text == "---\nname: pdf\ndescription: D.\nhooks: {}\n---\n# T\n"


def test_a_built_skill_and_a_built_plugin_pass_both_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = isolate(monkeypatch, tmp_path / "home", tmp_path / "work")
    skill = write_skill(work, "demo", files={"references/a.md": b"alpha\n"})
    plugin = write_plugin(work, "plug", files={"extra.txt": b"x"})
    assert (skill / "references" / "a.md").read_bytes() == b"alpha\n"
    assert (plugin / "extra.txt").read_bytes() == b"x"
    assert (plugin / "skills" / "one" / "SKILL.md").is_file()
    assert (plugin / ".claude-plugin" / "plugin.json").is_file()
    for run, _ in (lint_report("demo"), lint_report("plug"), scan_report("skill", "demo")):
        assert run.exit_code == 0, run.stderr
    run, _ = scan_report("plugin", "plug")
    assert run.exit_code == 0, run.stderr


def test_a_symlink_need_not_point_at_anything(tmp_path: Path) -> None:
    add_symlink(tmp_path, "sub/deeper/link", "nowhere")
    link = tmp_path / "sub" / "deeper" / "link"
    assert link.is_symlink()
    assert not link.exists()
    assert os.readlink(link) == "nowhere"


def test_invoke_keeps_the_two_streams_apart() -> None:
    run = invoke("lint", "explain", "SK-NOPE-999")
    assert run.exit_code == 2
    assert run.stdout == ""
    assert "unknown rule" in run.stderr
    assert run.exception is None or isinstance(run.exception, SystemExit)
