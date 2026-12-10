"""The child-process probes and the folder snapshots the contracts IC-12, IC-13 and IC-17 use.

Not a contract. A contract that says "nothing was written" is only as good as the instrument that
looks, so each instrument is shown here to see what it is meant to see: a snapshot sees a created,
a removed, a changed and a touched file (and a folder that had something written in it and removed
again), and does not hang on a pipe; the audit probe reports every kind of write and none for a
read; the import probe lists what a fresh interpreter loads; the clock probe fixes the clock of
the program and moves every other source of time.
"""

import os
import sys
from pathlib import Path

import pytest

from tests.contracts.helpers_a import skill_md
from tests.contracts.helpers_a_probe import (
    console_script,
    differences,
    loaded_modules,
    run_audited,
    run_audited_code,
    run_fixed_clock,
    snapshot,
)

LONG_AGO_NS = 1_000_000_000 * 1_000_000_000
FIXED_MS = 1_700_000_000_000
MOVED_S = 86_400.0 * 400


def _dirs(tmp_path: Path) -> dict[str, Path]:
    made = {name: tmp_path / name for name in ("home", "state", "cwd", "tmp", "probe")}
    for path in made.values():
        path.mkdir()
    return made


# --- snapshots ------------------------------------------------------------------------------


def test_a_folder_that_nothing_touched_has_an_equal_snapshot(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("one")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.txt").write_text("two")
    assert differences(snapshot(tmp_path), snapshot(tmp_path)) == ()


def test_a_created_file_is_seen(tmp_path: Path) -> None:
    before = snapshot(tmp_path)
    (tmp_path / "new.txt").write_text("x")
    found = differences(before, snapshot(tmp_path))
    assert "created new.txt" in found


def test_a_removed_file_is_seen(tmp_path: Path) -> None:
    (tmp_path / "old.txt").write_text("x")
    before = snapshot(tmp_path)
    (tmp_path / "old.txt").unlink()
    assert "removed old.txt" in differences(before, snapshot(tmp_path))


def test_a_changed_byte_is_seen_even_when_the_size_and_the_time_are_kept(tmp_path: Path) -> None:
    target = tmp_path / "f.txt"
    target.write_text("aaaa")
    stamp = target.stat()
    before = snapshot(tmp_path)
    target.write_text("aaab")
    os.utime(target, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert "changed f.txt" in differences(before, snapshot(tmp_path))


def test_a_changed_mode_is_seen(tmp_path: Path) -> None:
    target = tmp_path / "f.txt"
    target.write_text("a")
    target.chmod(0o644)
    before = snapshot(tmp_path)
    target.chmod(0o755)
    assert "changed f.txt" in differences(before, snapshot(tmp_path))


def test_a_symlink_that_points_elsewhere_is_seen(tmp_path: Path) -> None:
    link = tmp_path / "link"
    os.symlink("one", link)
    before = snapshot(tmp_path)
    link.unlink()
    os.symlink("two", link)
    assert "changed link" in differences(before, snapshot(tmp_path))


def test_a_file_written_and_removed_again_leaves_a_trace_on_its_folder(tmp_path: Path) -> None:
    os.utime(tmp_path, ns=(LONG_AGO_NS, LONG_AGO_NS))
    before = snapshot(tmp_path)
    (tmp_path / "scratch").write_text("x")
    (tmp_path / "scratch").unlink()
    assert "changed ." in differences(before, snapshot(tmp_path))


def test_a_pipe_is_listed_and_never_opened(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe")
    found = snapshot(tmp_path)
    assert found["pipe"].kind == "other"


def test_a_snapshot_without_content_does_not_read_files(tmp_path: Path) -> None:
    target = tmp_path / "big.bin"
    with target.open("wb") as handle:
        handle.truncate(1 << 30)
    entry = snapshot(tmp_path, content=False)["big.bin"]
    assert (entry.kind, entry.size, entry.digest) == ("file", 1 << 30, "")


def test_the_entries_name_the_kind_of_each_path(tmp_path: Path) -> None:
    (tmp_path / "f").write_text("x")
    (tmp_path / "d").mkdir()
    os.symlink("f", tmp_path / "l")
    kinds = {name: entry.kind for name, entry in snapshot(tmp_path).items()}
    assert kinds == {".": "dir", "f": "file", "d": "dir", "l": "symlink"}


# --- the audit probe ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("event", "statement"),
    [
        ("open", "open(os.path.join(os.getcwd(), 'a.txt'), 'w').close()"),
        ("open", "open(os.path.join(os.getcwd(), 'b.txt'), 'a').close()"),
        ("open", "open(os.path.join(os.getcwd(), 'c.txt'), 'x').close()"),
        ("open", "os.close(os.open('d.txt', os.O_WRONLY | os.O_CREAT))"),
        ("open", "pathlib.Path('e.txt').write_text('x')"),
        ("open", "pathlib.Path('rw.txt').write_text('x')\nos.close(os.open('rw.txt', os.O_RDWR))"),
        ("open", "os.close(os.open('created.txt', os.O_RDONLY | os.O_CREAT, 0o644))"),
        (
            "open",
            "pathlib.Path('t.txt').write_text('x')\n"
            "os.close(os.open('t.txt', os.O_RDONLY | os.O_TRUNC))",
        ),
        (
            "open",
            "pathlib.Path('ap.txt').write_text('x')\n"
            "os.close(os.open('ap.txt', os.O_RDONLY | os.O_APPEND))",
        ),
        ("os.mkdir", "os.mkdir('f')"),
        ("os.rename", "pathlib.Path('g.txt').write_text('x')\nos.rename('g.txt', 'h.txt')"),
        ("os.remove", "pathlib.Path('i.txt').write_text('x')\nos.remove('i.txt')"),
        ("os.symlink", "os.symlink('x', 'j')"),
        ("os.chmod", "pathlib.Path('k.txt').write_text('x')\nos.chmod('k.txt', 0o600)"),
        ("os.truncate", "pathlib.Path('l.txt').write_text('x')\nos.truncate('l.txt', 0)"),
        ("os.utime", "pathlib.Path('m.txt').write_text('x')\nos.utime('m.txt', (1, 1))"),
        ("sqlite3.connect", "sqlite3.connect(os.path.join(os.getcwd(), 'n.db')).close()"),
        ("tempfile.mkstemp", "os.close(tempfile.mkstemp()[0])"),
        ("tempfile.mkdtemp", "tempfile.mkdtemp()"),
        (
            "shutil.copyfile",
            "pathlib.Path('o.txt').write_text('x')\nshutil.copyfile('o.txt', 'p.txt')",
        ),
    ],
)
def test_the_audit_probe_reports_each_kind_of_write(
    tmp_path: Path, event: str, statement: str
) -> None:
    dirs = _dirs(tmp_path)
    source = f"import os, pathlib, shutil, sqlite3, tempfile\n{statement}\n"
    done = run_audited_code(
        source,
        cwd=dirs["cwd"],
        home=dirs["home"],
        state=dirs["state"],
        tmp=dirs["tmp"],
        probe=dirs["probe"],
    )
    assert event in {write.event for write in done.writes}


def test_the_audit_probe_reports_nothing_for_reads(tmp_path: Path) -> None:
    dirs = _dirs(tmp_path)
    (dirs["cwd"] / "r.txt").write_text("x")
    source = (
        "import os, pathlib\n"
        "pathlib.Path('r.txt').read_text()\n"
        "open('r.txt', 'rb').close()\n"
        "os.stat('r.txt'); os.lstat('r.txt'); os.listdir('.')\n"
        "os.close(os.open('r.txt', os.O_RDONLY))\n"
    )
    done = run_audited_code(
        source,
        cwd=dirs["cwd"],
        home=dirs["home"],
        state=dirs["state"],
        tmp=dirs["tmp"],
        probe=dirs["probe"],
    )
    assert (done.returncode, done.writes) == (0, ())


def test_the_audit_probe_runs_the_program_and_sees_no_write_for_a_read_only_command(
    tmp_path: Path,
) -> None:
    dirs = _dirs(tmp_path)
    done = run_audited(
        ["--version"],
        cwd=dirs["cwd"],
        home=dirs["home"],
        state=dirs["state"],
        tmp=dirs["tmp"],
        probe=dirs["probe"],
    )
    assert done.returncode == 0
    assert done.stdout.startswith("yakiire ")
    assert done.writes == ()


def test_the_audit_probe_sees_the_writes_of_the_command_that_writes(tmp_path: Path) -> None:
    dirs = _dirs(tmp_path)
    skill = dirs["cwd"] / "demo"
    skill.mkdir()
    (skill / "SKILL.md").write_text(skill_md("demo"))
    report = dirs["cwd"] / "out.txt"
    done = run_audited(
        ["lint", "check", str(skill), "--output", str(report)],
        cwd=dirs["cwd"],
        home=dirs["home"],
        state=dirs["state"],
        tmp=dirs["tmp"],
        probe=dirs["probe"],
    )
    assert done.returncode == 0
    assert report.is_file()
    assert "os.rename" in {write.event for write in done.writes}


def test_the_audit_probe_passes_standard_input_to_the_program(tmp_path: Path) -> None:
    dirs = _dirs(tmp_path)
    done = run_audited(
        ["scan", "text", "--json"],
        cwd=dirs["cwd"],
        home=dirs["home"],
        state=dirs["state"],
        tmp=dirs["tmp"],
        probe=dirs["probe"],
        stdin=b"hello\n",
    )
    assert done.returncode == 0
    assert '"is_complete": true' in done.stdout or '"is_complete":true' in done.stdout


# --- the import probe -----------------------------------------------------------------------


def test_a_fresh_interpreter_lists_what_an_import_loads(tmp_path: Path) -> None:
    found = loaded_modules("import json.tool", cwd=tmp_path)
    assert {"json", "json.tool", "sys"} <= found
    assert "yakiire" not in found


def test_the_import_probe_reads_the_last_line_so_that_earlier_output_does_not_matter(
    tmp_path: Path,
) -> None:
    found = loaded_modules("print('some help text')\nimport json", cwd=tmp_path)
    assert "json" in found


def test_the_import_probe_ignores_the_working_folder(tmp_path: Path) -> None:
    (tmp_path / "json.py").write_text("raise RuntimeError('planted')\n")
    assert "json" in loaded_modules("import json", cwd=tmp_path)


# --- the clock probe and the console script -------------------------------------------------


def test_the_clock_probe_fixes_the_clock_of_the_program_and_moves_the_other_sources(
    tmp_path: Path,
) -> None:
    dirs = _dirs(tmp_path)
    skill = dirs["cwd"] / "demo"
    skill.mkdir()
    (skill / "SKILL.md").write_text(skill_md("demo"))
    runs = [
        run_fixed_clock(
            ["lint", "check", str(skill), "--json"],
            cwd=dirs["cwd"],
            home=dirs["home"],
            fixed_ms=FIXED_MS,
            skew_s=skew,
        )
        for skew in (0.0, MOVED_S)
    ]
    assert [run.returncode for run in runs] == [0, 0]
    assert '"generated_at": "2023-11-14T22:13:20Z"' in runs[0].stdout
    assert runs[0].stdout == runs[1].stdout


def test_the_console_script_is_found_next_to_the_interpreter() -> None:
    script = console_script()
    assert script is not None
    assert script.name == "yakiire"
    assert script.parent == Path(sys.executable).parent
    assert os.access(script, os.X_OK)


def test_the_console_script_is_none_where_the_interpreter_has_none_beside_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "python").write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python"))
    assert console_script() is None
    script = tmp_path / "yakiire"
    script.write_text("#!/bin/sh\n", encoding="utf-8")
    script.chmod(0o644)
    assert console_script() is None
    script.chmod(0o755)
    assert console_script() == script


@pytest.mark.parametrize(
    "flag",
    ["os.O_WRONLY", "os.O_RDWR", "os.O_RDONLY | os.O_TRUNC", "os.O_RDONLY | os.O_APPEND"],
    ids=["write-only", "read-write", "truncate", "append"],
)
def test_the_audit_probe_reports_a_file_that_is_there_opened_with_each_flag_of_a_write(
    tmp_path: Path, flag: str
) -> None:
    dirs = _dirs(tmp_path)
    (dirs["cwd"] / "there.txt").write_text("x", encoding="utf-8")
    done = run_audited_code(
        f"import os\nos.close(os.open('there.txt', {flag}))\n",
        cwd=dirs["cwd"],
        home=dirs["home"],
        state=dirs["state"],
        tmp=dirs["tmp"],
        probe=dirs["probe"],
    )
    assert [write.event for write in done.writes] == ["open"]
    assert done.writes[0].detail.endswith("there.txt")


def test_the_audit_probe_reports_a_file_that_is_there_opened_to_read_and_write_by_its_mode(
    tmp_path: Path,
) -> None:
    dirs = _dirs(tmp_path)
    (dirs["cwd"] / "there.txt").write_text("x", encoding="utf-8")
    done = run_audited_code(
        "open('there.txt', 'r+').close()\n",
        cwd=dirs["cwd"],
        home=dirs["home"],
        state=dirs["state"],
        tmp=dirs["tmp"],
        probe=dirs["probe"],
    )
    assert [write.event for write in done.writes] == ["open"]
