"""`top --all`, `top --by agent|user`, and the guarantee that plain `top` and `unused` did not move.

Group A pins today's default output (it passes before and after the change). Group B is the new
behaviour. Every test points CLAUDE_CONFIG_DIR and HOME at nothing, so none can read a real
~/.claude, and every `--all` test names its config directory.
"""

import json
import re
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from tests.telemetry.inventory_helpers import make_config
from tests.telemetry.transcript_helpers import (
    assistant_skill,
    expansion,
    skill_result,
    typed,
    write_transcript,
)
from yakiire.cli import app
from yakiire.core.clock import format_utc_ms
from yakiire.telemetry import inventory

runner = CliRunner()
ANSI_CODES = re.compile(r"\x1b\[[0-9;]*m")
DATE = re.compile(r"\d{4}-\d\d-\d\d")
HEADER = "skill                             usage  agent  user  attempts  users"
TOP_KEYS = ["source", "window_days", "unreadable_lines", "invalid_name_skills", "eval_excluded"]
TRANSCRIPT_KEYS = [
    "transcript_files_read",
    "unreadable_files",
    "unreadable_directories",
    "symlinks_skipped",
    "special_skipped",
    "oldest_session_file",
]
ROW_KEYS = ["skill", "usage", "agent", "user", "attempts", "users"]


@pytest.fixture(autouse=True)
def _isolated_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "no-home"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "no-config"))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)


def invoke(*args: str) -> Any:
    return runner.invoke(app, ["telemetry", *args])


def flat(text: str) -> str:
    """Output with colours and box characters taken out and line breaks made into spaces."""
    return " ".join(re.sub(r"[│╭╮╰╯─]", " ", ANSI_CODES.sub("", text)).split())


def _stamped(rows: list[dict[str, Any]], hours: float = 1) -> list[dict[str, Any]]:
    when = format_utc_ms(int(time.time() * 1000) - int(hours * 3_600_000))
    for row in rows:
        row["timestamp"] = when
    return rows


def history(
    projects: Path,
    *,
    chosen: dict[str, int] | None = None,
    typed_counts: dict[str, int] | None = None,
    attempted: tuple[str, ...] = (),
    name: str = "s.jsonl",
) -> Path:
    """A session file with exactly these completed model-chosen calls, typed commands, attempts."""
    rows: list[dict[str, Any]] = []
    tick = 0
    for skill, count in (typed_counts or {}).items():
        for _ in range(count):
            tick += 1
            rows += [typed(skill, f"p{tick}", tick), expansion(1000 + tick)]
    for skill, count in (chosen or {}).items():
        for _ in range(count):
            tick += 1
            rows += [assistant_skill(skill, f"t{tick}", tick), skill_result(f"t{tick}", tick)]
    for skill in attempted:
        tick += 1
        rows.append(assistant_skill(skill, f"t{tick}", tick))
    write_transcript(projects / "project", name, _stamped(rows))
    return projects


def sample_history(projects: Path) -> Path:
    """alpha-report 5 chosen + 1 typed, release-notes 6 typed (a tie at 6 with alpha-report),
    team-tools:review 3 chosen, loop 2 typed (built in), beta-notes attempted once."""
    return history(
        projects,
        chosen={"alpha-report": 5, "team-tools:review": 3},
        typed_counts={"alpha-report": 1, "release-notes": 6, "loop": 2},
        attempted=("beta-notes",),
    )


def table(output: str) -> list[list[str]]:
    """The rows of the table on stdout, each split into cells (the header is row 0)."""
    return [line.split() for line in output.splitlines() if line.strip()]


# --- A: today's default output does not move ------------------------------------------------------


def test_default_top_text_is_unchanged(tmp_path: Path) -> None:
    projects = sample_history(tmp_path / "projects")
    result = invoke("top", "--projects-dir", str(projects))
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert lines[0] == HEADER
    assert [line.split()[0] for line in lines[1:]] == [
        "alpha-report",
        "release-notes",
        "team-tools:review",
        "loop",
        "beta-notes",
    ]
    assert all(len(line.split()) == 6 for line in lines[1:])
    assert "from" not in result.stdout
    explicit = invoke("top", "--projects-dir", str(projects), "--by", "usage")
    assert explicit.stdout == result.stdout


def test_default_top_json_is_unchanged(tmp_path: Path) -> None:
    projects = sample_history(tmp_path / "projects")
    payload = json.loads(invoke("top", "--projects-dir", str(projects), "--json").stdout)
    assert list(payload) == [
        *TOP_KEYS,
        *TRANSCRIPT_KEYS,
        "skills_total",
        "truncated",
        "skills",
    ]
    assert all(list(row) == ROW_KEYS for row in payload["skills"])


def test_default_top_json_from_the_spool_is_unchanged(tmp_path: Path) -> None:
    home = tmp_path / "state"
    invoke("init", "--home", str(home))
    result = invoke("top", "--source", "spool", "--home", str(home), "--json")
    payload = json.loads(result.stdout)
    assert list(payload) == [
        *TOP_KEYS,
        "unreadable_files",
        "spool_capped",
        "skills_total",
        "truncated",
        "skills",
    ]


def test_default_top_never_reads_the_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("plain top must not read the skill inventory")

    monkeypatch.setattr(inventory, "read_inventory", refuse)
    projects = sample_history(tmp_path / "projects")
    for extra in ([], ["--json"]):
        result = invoke("top", "--projects-dir", str(projects), *extra)
        assert result.exit_code == 0, result.output
    assert not (tmp_path / "no-home").exists()


def test_default_top_limit_is_still_twenty(tmp_path: Path) -> None:
    projects = history(tmp_path / "projects", typed_counts={f"skill-{n:02d}": 1 for n in range(25)})
    result = invoke("top", "--projects-dir", str(projects))
    assert len(table(result.stdout)) == 21  # header and 20 rows
    assert "showing 20 of 25" in result.stderr
    payload = json.loads(invoke("top", "--projects-dir", str(projects), "--json").stdout)
    assert payload["truncated"] is True and len(payload["skills"]) == 20
    assert len(table(invoke("top", "--projects-dir", str(projects), "--limit", "3").stdout)) == 4


def test_default_top_on_an_empty_spool_still_prints_the_hint(tmp_path: Path) -> None:
    home = tmp_path / "state"
    invoke("init", "--home", str(home))
    result = invoke("top", "--source", "spool", "--home", str(home))
    assert result.exit_code == 0
    assert "(no skill invocations in the window)" in result.stdout
    assert "No hooks installed?" in result.stderr


def test_the_config_dir_refusal_for_the_spool_keeps_its_prefix(tmp_path: Path) -> None:
    home = tmp_path / "state"
    result = invoke("top", "--source", "spool", "--config-dir", str(tmp_path), "--home", str(home))
    assert result.exit_code == 2
    assert "--config-dir only applies to --source transcripts" in flat(result.output)


def _unused_fixture(tmp_path: Path) -> tuple[Path, Path]:
    config = make_config(
        tmp_path / "cfg",
        user_skills=["alpha", "beta", "gamma", "switched"],
        overrides=["switched"],
        plugins={
            "live@m": {"skills": ["one"], "enabled": True},
            "dead@m": {"skills": ["two"], "enabled": False},
        },
    )
    registry = config / "plugins" / "installed_plugins.json"
    loaded = json.loads(registry.read_text())
    loaded["plugins"]["broken@m"] = [{"version": "1"}]
    registry.write_text(json.dumps(loaded))
    projects = history(
        config / "projects", chosen={"alpha": 1}, typed_counts={"loop": 1}, attempted=("beta",)
    )
    return config, projects


UNUSED_JSON_KEYS = [
    "source",
    "window_days",
    "available",
    "used",
    "never_used",
    "switched_off",
    "switched_off_skills",
    "plugins_read",
    "plugins_disabled",
    "disabled_plugin_skills",
    "unreadable",
    "settings_readable",
    "skills_dirs_without_skills",
    "not_in_available",
    "attempt_only",
    "eval_excluded",
    "unreadable_lines",
    *TRANSCRIPT_KEYS,
    "truncated",
    "unused",
]


def test_unused_json_key_order_is_unchanged(tmp_path: Path) -> None:
    config, _ = _unused_fixture(tmp_path)
    payload = json.loads(invoke("unused", "--config-dir", str(config), "--json").stdout)
    assert list(payload) == UNUSED_JSON_KEYS


def _normalised(text: str, tmp_path: Path) -> list[str]:
    return [DATE.sub("<DATE>", line).replace(str(tmp_path), "<TMP>") for line in text.splitlines()]


def test_unused_stdout_and_stderr_are_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, _ = _unused_fixture(tmp_path)
    project = tmp_path / "project"
    (project / ".claude").mkdir(parents=True)
    (project / ".claude" / "settings.local.json").write_text("{}")
    monkeypatch.chdir(project)
    empty = tmp_path / "empty-skills"
    empty.mkdir()
    result = invoke("unused", "--config-dir", str(config), "--skills-dir", str(empty), "--all")
    assert result.exit_code == 0, result.output
    assert _normalised(result.stdout, tmp_path) == UNUSED_STDOUT
    assert _normalised(result.stderr, tmp_path) == UNUSED_STDERR


UNUSED_STDOUT = [
    "available     4   (1 switched off and 1 from disabled plugins are not counted)",
    "used          2   in the last 28 days",
    "never used    2   (not seen in the last 28 days)",
    "",
    "skill                                    from",
    "gamma                                    yours",
    "live:one                                 live",
]

UNUSED_STDERR = [
    "scanning <TMP>/cfg/projects (a long history can take a minute) ...",
    "note: read 1 transcript file(s); nothing was stored or changed",
    (
        "note: the oldest session file was last written <DATE>, after this window starts "
        "(<DATE>): earlier use may not be recorded (Claude Code deletes old sessions)"
    ),
    "note: switched off: 1 (read from <TMP>/cfg/settings.json); plugins read: 2 (1 disabled)",
    (
        "note: .claude/settings.local.json in this folder is not read: skills you "
        "switched off there still count as available"
    ),
    (
        "note: 1 skill(s) counted as used were only attempted (the model called them but "
        "no result came back): beta"
    ),
    "note: 1 skill folder(s) or plugin(s) could not be read",
    (
        "note: --skills-dir <TMP>/empty-skills: no skill folders found (missing, not a "
        "directory, or no <name>/SKILL.md inside)"
    ),
    (
        "note: 1 skill name(s) were used but are not among the available skills (built-in "
        "skills, plugin commands, or switched off): loop"
    ),
]


def test_an_empty_skills_dir_note_escapes_control_characters(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    history(config / "projects", chosen={"alpha": 1})
    hostile = tmp_path / "bad\x1b[31mname"
    hostile.mkdir()
    result = invoke("unused", "--config-dir", str(config), "--skills-dir", str(hostile))
    assert "\x1b" not in result.stderr
    assert "bad\\x1b[31mname" in result.stderr and "no skill folders found" in result.stderr
