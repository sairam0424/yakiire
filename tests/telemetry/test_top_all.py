"""`top --all`, `top --by agent|user`, and the guarantee that plain `top` and `unused` did not move.

Group A pins today's default output (it passes before and after the change). Group B is the new
behaviour. Every test points CLAUDE_CONFIG_DIR and HOME at nothing, so none can read a real
~/.claude, and every `--all` test names its config directory.
"""

import inspect
import json
import os
import re
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from tests.telemetry.inventory_helpers import make_config, skill_folder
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


# --- B: the new behaviour -------------------------------------------------------------------------

BY_MESSAGE = "--by must be one of: usage, agent, user"
INVENTORY_KEYS = [
    "switched_off",
    "switched_off_skills",
    "plugins_read",
    "plugins_disabled",
    "disabled_plugin_skills",
    "unreadable",
    "settings_readable",
    "skills_dirs_without_skills",
]


def catalog(root: Path, *, extra_skills: tuple[str, ...] = ()) -> Path:
    """A config with alpha, beta, gamma (own), switched (off), live:one (plugin), dead:two (off)."""
    config = make_config(
        root / "cfg",
        user_skills=["alpha", "beta", "gamma", "switched", *extra_skills],
        overrides=["switched"],
        plugins={
            "live@m": {"skills": ["one"], "enabled": True},
            "dead@m": {"skills": ["two"], "enabled": False},
        },
    )
    history(config / "projects", chosen={"alpha": 1}, typed_counts={"loop": 1}, attempted=("beta",))
    return config


def top_all(config: Path, *extra: str) -> Any:
    return invoke("top", "--all", "--config-dir", str(config), *extra)


def skills(result: Any) -> list[dict[str, Any]]:
    assert result.exit_code == 0, result.output
    rows = json.loads(result.stdout)["skills"]
    assert isinstance(rows, list)
    return rows


@pytest.mark.parametrize("value", ["cost", "attempts", "users", "Agent", ""])
def test_by_refuses_unknown_values_before_reading_anything(tmp_path: Path, value: str) -> None:
    result = invoke("top", "--projects-dir", str(tmp_path / "missing"), "--by", value)
    assert result.exit_code == 2
    assert result.stdout == "" and BY_MESSAGE in flat(result.output)
    assert "No transcripts directory" not in result.output


def ranking_history(projects: Path) -> Path:
    """gamma typed 6, alpha chosen 5 and typed 1, beta chosen 1."""
    return history(projects, chosen={"alpha": 5, "beta": 1}, typed_counts={"gamma": 6, "alpha": 1})


def order(result: Any) -> list[str]:
    assert result.exit_code == 0, result.output
    return [row[0] for row in table(result.stdout)[1:]]


def test_by_agent_and_by_user_rank_by_that_column(tmp_path: Path) -> None:
    projects = ranking_history(tmp_path / "projects")
    base = ("top", "--projects-dir", str(projects))
    assert order(invoke(*base)) == ["alpha", "gamma", "beta"]  # a tie at 6 goes to the name
    assert order(invoke(*base, "--by", "usage")) == ["alpha", "gamma", "beta"]
    assert order(invoke(*base, "--by", "agent")) == ["alpha", "beta", "gamma"]
    assert order(invoke(*base, "--by", "user")) == ["gamma", "alpha", "beta"]


def test_by_without_all_only_reorders_and_adds_the_by_key(tmp_path: Path) -> None:
    projects = ranking_history(tmp_path / "projects")
    base = ("top", "--projects-dir", str(projects))
    default = invoke(*base)
    for key in ("agent", "user"):
        result = invoke(*base, "--by", key)
        assert sorted(result.stdout.splitlines()[1:]) == sorted(default.stdout.splitlines()[1:])
        assert all(len(line.split()) == 6 for line in result.stdout.splitlines()[1:])
        payload = json.loads(invoke(*base, "--by", key, "--json").stdout)
        assert payload["by"] == key
        assert list(payload).index("by") == list(payload).index("window_days") + 1
        assert all("origin" not in row for row in payload["skills"])
    for plain in ([], ["--by", "usage"]):
        assert "by" not in json.loads(invoke(*base, *plain, "--json").stdout)


def test_by_is_reported_in_the_json_of_every_all_run(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    payload = json.loads(top_all(config, "--json").stdout)
    assert list(payload)[:3] == ["source", "window_days", "by"] and payload["by"] == "usage"


def test_all_lists_every_available_skill_with_zero_counts(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    result = top_all(config)
    assert result.exit_code == 0, result.output
    rows = [row for row in table(result.stdout) if len(row) == 7]
    assert rows[0] == [*HEADER.split(), "from"]
    assert [row[0] for row in rows[1:]] == ["alpha", "loop", "beta", "gamma", "live:one"]
    assert all(len(row) == 7 for row in rows[1:])
    by_name = {row[0]: row for row in rows[1:]}
    assert by_name["gamma"][1:] == ["0", "0", "0", "0", "0", "yours"]
    assert by_name["live:one"][1:] == ["0", "0", "0", "0", "0", "live"]
    assert by_name["loop"][-1] == "-" and by_name["alpha"][-1] == "yours"
    assert "switched" not in by_name and "dead:two" not in by_name


def test_all_zero_rows_are_exactly_what_unused_lists(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    zero = {
        (row["skill"], row["origin"])
        for row in skills(top_all(config, "--json"))
        if row["usage"] == 0 and row["attempts"] == 0 and row["origin"] is not None
    }
    unused = json.loads(invoke("unused", "--config-dir", str(config), "--all", "--json").stdout)
    assert zero == {(item["skill"], item["origin"]) for item in unused["unused"]}


def test_all_json_rows_carry_origin_last_and_nothing_is_called_from(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    project = tmp_path / "project-skills"
    skill_folder(project, "proj")
    result = top_all(config, "--skills-dir", str(project), "--json")
    rows = {row["skill"]: row for row in skills(result)}
    assert rows["alpha"]["origin"] == "yours" and rows["live:one"]["origin"] == "live"
    assert rows["loop"]["origin"] is None and rows["proj"]["origin"] == "project"
    assert all(list(row) == [*ROW_KEYS, "origin"] for row in rows.values())
    assert '"from"' not in result.stdout
    for absent in ("seen", "all", "used", "never_used", "not_in_available"):
        assert absent not in json.loads(result.stdout)


def test_all_json_carries_the_inventory_facts_of_unused(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    payload = json.loads(top_all(config, "--json").stdout)
    unused = json.loads(invoke("unused", "--config-dir", str(config), "--json").stdout)
    assert [key for key in payload if key in INVENTORY_KEYS] == INVENTORY_KEYS
    assert all(payload[key] == unused[key] for key in INVENTORY_KEYS)
    assert payload["available"] == unused["available"] == 4  # not the number of rows
    assert payload["skills_total"] == len(payload["skills"]) == 5  # four available plus loop
    assert payload["truncated"] is False
    keys = list(payload)
    assert keys.index("available") < keys.index("switched_off") < keys.index("skills_total")


def test_all_json_unreadable_groups_are_independent(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    registry = config / "plugins" / "installed_plugins.json"
    loaded = json.loads(registry.read_text())
    loaded["plugins"]["broken@m"] = [{"version": "1"}]
    registry.write_text(json.dumps(loaded))
    payload = json.loads(top_all(config, "--json").stdout)
    assert payload["unreadable"] == 1 and payload["unreadable_files"] == 0


def test_all_text_has_a_from_column_and_its_notes_on_stderr(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    result = top_all(config)
    assert result.stdout.splitlines()[0].endswith(" from")
    assert "note:" not in result.stdout
    assert "switched off: 1" in result.stderr
    assert "are not among the available skills" in result.stderr and "loop" in result.stderr
    first_six = [row[:6] for row in table(result.stdout)[1:] if len(row) == 7]
    plain = table(invoke("top", "--projects-dir", str(config / "projects")).stdout)[1:]
    assert [row for row in first_six if row[0] in {p[0] for p in plain}] == plain


def test_all_json_stdout_is_one_clean_document_with_a_broken_settings_file(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    (config / "settings.json").write_text("{PRIVATE-GARBAGE-CANARY")
    result = top_all(config, "--json")
    payload = json.loads(result.stdout)
    assert payload["settings_readable"] is False
    assert "PRIVATE-GARBAGE-CANARY" not in result.stdout and "note:" not in result.stdout


def test_all_lifts_the_default_cap_but_honours_limit(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=[f"skill-{n:02d}" for n in range(30)])
    (config / "projects").mkdir()
    everything = json.loads(top_all(config, "--json").stdout)
    assert len(everything["skills"]) == 30 and everything["truncated"] is False
    cut = top_all(config, "--limit", "5", "--json")
    payload = json.loads(cut.stdout)
    assert len(payload["skills"]) == 5 and payload["skills_total"] == 30
    assert payload["truncated"] is True
    assert "showing 5 of 30" in top_all(config, "--limit", "5").stderr
    assert json.loads(top_all(config, "--limit", "99", "--json").stdout)["truncated"] is False


def test_all_puts_an_attempt_only_skill_before_every_zero_row(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["aaa-zero", "beta", "zzz-zero"])
    history(config / "projects", attempted=("beta",))
    for key in ("usage", "agent", "user"):
        rows = skills(top_all(config, "--by", key, "--json"))
        assert [row["skill"] for row in rows] == ["beta", "aaa-zero", "zzz-zero"]
        assert rows[0]["attempts"] == 1


def test_all_reports_option_mistakes_before_the_config_directory(tmp_path: Path) -> None:
    state = tmp_path / "state"
    other = tmp_path / "projects"
    for args, message in (
        (["top", "--all", "--home", str(state)], "--home only applies to --source spool"),
        (["top", "--all", "--source", "cloud"], "source must be one of"),
        (
            ["top", "--all", "--source", "spool", "--projects-dir", str(other)],
            "--projects-dir only applies",
        ),
        (["top", "--by", "cost", "--all"], BY_MESSAGE),
    ):
        result = invoke(*args)
        assert result.exit_code == 2, args
        assert message in flat(result.output), args
        assert "No Claude config directory" not in result.output, args
    plain = invoke("top", "--config-dir", str(tmp_path / "missing"))
    assert plain.exit_code == 2 and "No Claude config directory" in plain.output


def test_all_needs_a_config_directory_like_unused_does(tmp_path: Path) -> None:
    projects = history(tmp_path / "projects", chosen={"alpha": 1})
    for extra in (["--config-dir", str(tmp_path / "missing")], ["--projects-dir", str(projects)]):
        result = invoke("top", "--all", *extra)
        assert result.exit_code == 2 and "No Claude config directory" in result.output
        assert result.stdout == "" and "scanning" not in result.output


def _spool(home: Path, rows: list[dict[str, Any]]) -> None:
    folder = home / "telemetry" / "spool"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "20261126.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))


def _spool_row(skill: str) -> dict[str, Any]:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000Z"
    return {
        "event": "skill.user_typed",
        "skill": skill,
        "emitted_at": stamp,
        "envelope_id": f"e-{skill}",
        "user_ref": "ur-a",
        "is_eval": False,
    }


def test_all_works_with_the_spool_and_a_config_directory(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha", "beta"])
    home = tmp_path / "state"
    invoke("init", "--home", str(home))
    _spool(home, [_spool_row("alpha")])
    base = ("top", "--source", "spool", "--home", str(home))
    result = invoke(*base, "--all", "--config-dir", str(config), "--json")
    assert [(row["skill"], row["usage"]) for row in skills(result)] == [("alpha", 1), ("beta", 0)]
    refused = invoke(*base, "--config-dir", str(config))
    assert refused.exit_code == 2 and "--config-dir only applies" in flat(refused.output)


def test_all_on_an_empty_spool_keeps_the_hint(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    home = tmp_path / "state"
    invoke("init", "--home", str(home))
    base = ("top", "--all", "--source", "spool", "--home", str(home), "--config-dir", str(config))
    result = invoke(*base)
    assert result.exit_code == 0
    assert "alpha" in result.stdout and "(no skill invocations in the window)" in result.stdout
    assert "No hooks installed?" in result.stderr
    assert json.loads(invoke(*base, "--json").stdout)["skills"][0]["usage"] == 0


def test_skills_dir_needs_all(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    empty = tmp_path / "empty"
    empty.mkdir()
    refused = invoke("top", "--projects-dir", str(config / "projects"), "--skills-dir", str(empty))
    assert refused.exit_code == 2 and "--skills-dir only applies with --all" in flat(refused.output)
    result = top_all(config, "--skills-dir", str(empty), "--json")
    assert json.loads(result.stdout)["skills_dirs_without_skills"] == [str(empty)]
    assert "no skill folders found" in top_all(config, "--skills-dir", str(empty)).stderr


def test_a_project_skill_shows_only_with_skills_dir(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    project = tmp_path / "project-skills"
    skill_folder(project, "proj")
    skill_folder(project, "idle")
    history(config / "projects", typed_counts={"proj": 1})
    without = {row["skill"]: row["origin"] for row in skills(top_all(config, "--json"))}
    assert without == {"proj": None, "alpha": "yours"}
    with_dir = top_all(config, "--skills-dir", str(project), "--json")
    assert {row["skill"]: row["origin"] for row in skills(with_dir)} == {
        "proj": "project",
        "alpha": "yours",
        "idle": "project",
    }


def test_a_plugin_skill_typed_by_its_bare_name_gets_two_rows(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", plugins={"live@m": {"skills": ["one"], "enabled": True}})
    history(config / "projects", typed_counts={"one": 1})
    assert {row["skill"]: row["origin"] for row in skills(top_all(config, "--json"))} == {
        "one": None,
        "live:one": "live",
    }


def test_all_with_nothing_at_all(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg")
    (config / "projects").mkdir()
    result = top_all(config)
    assert result.exit_code == 0
    assert result.stdout.splitlines() == [f"{HEADER} from", "(no skill invocations in the window)"]
    payload = json.loads(top_all(config, "--json").stdout)
    assert payload["skills"] == [] and payload["available"] == 0


def _tree(root: Path) -> dict[str, tuple[int, int]]:
    return {
        str(path): (path.stat().st_mtime_ns, path.stat().st_size)
        for path in sorted(root.rglob("*"))
    }


def test_all_writes_nothing(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    before = _tree(tmp_path)
    for extra in ([], ["--json"], ["--by", "agent"]):
        assert top_all(config, *extra).exit_code == 0
    assert _tree(tmp_path) == before
    assert not (tmp_path / "no-home").exists()


def test_the_help_lists_the_new_options_and_keeps_the_old_words() -> None:
    shown = flat(invoke("top", "--help").output)
    for word in ("--all", "--skills-dir", "agent", "user", "from", "completed model-chosen"):
        assert word in shown, word
    for word in ("usage", "attempts", "typed", "completed", "users", "attempt-only"):
        assert word in shown, word
    assert "[default: transcripts]" in shown and "20, or every row with --all" in shown
    assert "always 1" not in shown and "experimental" not in shown


# --- E: what the review and the testers found --------------------------------------------------

LONG_PATH = "/tmp/" + "x" * 5000


@pytest.mark.parametrize(
    "args",
    [
        ["unused", "--config-dir", LONG_PATH],
        ["top", "--projects-dir", LONG_PATH],
        ["top", "--config-dir", LONG_PATH],
        ["top", "--all", "--config-dir", LONG_PATH],
        ["top", "--source", "spool", "--home", LONG_PATH],
        ["unused", "--source", "spool", "--home", LONG_PATH],
    ],
)
def test_a_path_longer_than_the_system_allows_is_a_usage_error_not_a_traceback(
    args: list[str],
) -> None:
    result = invoke(*args)
    assert result.exit_code == 2, result.output
    assert not isinstance(result.exception, OSError)
    assert result.stdout == ""


def test_the_config_directory_message_says_where_the_path_came_from(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "missing"
    given = invoke("top", "--all", "--config-dir", str(missing))
    assert "the path you gave with --config-dir" in flat(given.output)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(missing))
    from_env = invoke("top", "--all")
    assert "$CLAUDE_CONFIG_DIR" in from_env.output and "unset it or pass --config-dir" in flat(
        from_env.output
    )
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    by_default = invoke("top", "--all")
    assert (
        "pass --config-dir" in by_default.output and "$CLAUDE_CONFIG_DIR" not in by_default.output
    )


def test_the_config_directory_message_escapes_control_characters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "bad\x07\rFAKE"))
    result = invoke("top", "--all")
    assert result.exit_code == 2
    assert "\x07" not in result.stderr and "\r" not in result.stderr
    assert "bad\\x07\\rFAKE" in result.stderr


def test_a_plain_top_with_a_missing_config_directory_says_so_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "missing"))
    result = invoke("top")
    assert result.exit_code == 2
    assert "No Claude config directory" in result.output and "first session" not in result.output


def test_all_says_what_a_zero_row_means_on_stderr_and_in_the_table(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    result = top_all(config, "--days", "1")
    assert "2 of 5 row(s) have all zeros" in result.stderr
    assert "last 1 day, which is not the same as never used" in result.stderr
    assert "zeros" not in top_all(config, "--json").stderr
    busy = make_config(tmp_path / "busy", user_skills=["alpha"])
    history(busy / "projects", chosen={"alpha": 1})
    assert "all zeros" not in top_all(busy).stderr


def test_a_colon_in_a_skill_folder_or_a_plugin_name_cannot_pass_for_a_plugin_skill(
    tmp_path: Path,
) -> None:
    config = make_config(
        tmp_path / "cfg",
        user_skills=["alpha", "team-tools:review", "invalid:0123456789ab"],
        plugins={"a:b@m": {"skills": ["c"], "enabled": True}},
    )
    history(config / "projects", chosen={"alpha": 1})
    payload = json.loads(top_all(config, "--json").stdout)
    assert [row["skill"] for row in payload["skills"]] == ["alpha"]
    assert payload["unreadable"] == 3


def test_a_real_plugin_skill_is_not_shadowed_by_a_folder_with_a_colon(tmp_path: Path) -> None:
    config = make_config(
        tmp_path / "cfg",
        user_skills=["team-tools:review"],
        plugins={"team-tools@m": {"skills": ["review"], "enabled": True}},
    )
    history(config / "projects", typed_counts={"team-tools:review": 1})
    rows = skills(top_all(config, "--json"))
    assert [(row["skill"], row["origin"]) for row in rows] == [("team-tools:review", "team-tools")]


def test_the_help_text_of_top_wraps_cleanly_at_eighty_columns() -> None:
    from yakiire.telemetry import cli

    docstring = inspect.getdoc(cli.top) or ""  # the same text on every Python version
    legend = docstring.splitlines()[1:]  # the first line is a sentence the help re-wraps
    assert max(len(line) for line in legend) <= 76
    assert "bare name" in flat(invoke("top", "--help").output)


# --- F: gaps the independent mutation testing found -----------------------------------------------


def test_limit_applies_after_sorting_by_the_chosen_column(tmp_path: Path) -> None:
    projects = ranking_history(tmp_path / "projects")
    base = ("top", "--projects-dir", str(projects))
    assert order(invoke(*base, "--by", "user", "--limit", "1")) == ["gamma"]
    assert order(invoke(*base, "--by", "agent", "--limit", "2")) == ["alpha", "beta"]
    assert order(invoke(*base, "--limit", "1")) == ["alpha"]


def test_all_finds_the_config_directory_from_the_environment_and_from_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = catalog(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(config))
    from_env = invoke("top", "--all")
    assert from_env.stdout.splitlines()[0].endswith(" from")
    assert [row[0] for row in table(from_env.stdout)[1:] if len(row) == 7] == [
        "alpha",
        "loop",
        "beta",
        "gamma",
        "live:one",
    ]
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    home = tmp_path / "home"
    make_config(home / ".claude", user_skills=["solo"])
    (home / ".claude" / "projects").mkdir()
    monkeypatch.setenv("HOME", str(home))
    from_home = invoke("top", "--all")
    assert [row[0] for row in table(from_home.stdout)[1:] if len(row) == 7] == ["solo"]


def _spool_with_trouble(home: Path) -> None:
    invoke("init", "--home", str(home))
    folder = home / "telemetry" / "spool"
    rows = [
        {**_spool_row("alpha"), "is_eval": True},
        _spool_row("bad name"),
        _spool_row("beta"),
    ]
    text = "".join(json.dumps(row) + "\n" for row in rows) + '{"event": "skill.user_typed" broken\n'
    (folder / "20261126.jsonl").write_text(text)


def test_all_keeps_the_honesty_notes_and_counters_of_plain_top(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha", "beta"])
    home = tmp_path / "state"
    _spool_with_trouble(home)
    args = ["top", "--all", "--source", "spool", "--home", str(home), "--config-dir", str(config)]
    stderr = invoke(*args).stderr
    assert "eval-tagged event(s) were left out" in stderr
    assert "line(s) could not be read" in stderr and "were not valid names" in stderr
    payload = json.loads(invoke(*args, "--json").stdout)
    assert payload["eval_excluded"] == 1 and payload["invalid_name_skills"] == 1
    assert payload["unreadable_lines"] == 1


def test_all_says_when_no_session_file_was_written_in_the_window(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    old = history(config / "projects", chosen={"alpha": 1}) / "project" / "s.jsonl"
    long_ago = time.time() - 40 * 86_400
    os.utime(old, (long_ago, long_ago))
    assert "no session file was written in this window" in top_all(config, "--days", "7").stderr


def test_all_lists_a_name_that_was_only_attempted_and_is_not_available(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    history(config / "projects", attempted=("ghost",))
    result = top_all(config)
    assert "ghost" in result.stdout
    assert "not among the available skills" in result.stderr and "ghost" in result.stderr


def test_the_default_rows_keep_their_exact_spacing(tmp_path: Path) -> None:
    projects = sample_history(tmp_path / "projects")
    lines = invoke("top", "--projects-dir", str(projects)).stdout.splitlines()
    assert lines[1:] == [
        "alpha-report                          6      5     1         0      1",
        "release-notes                         6      0     6         0      1",
        "team-tools:review                     3      3     0         0      1",
        "loop                                  2      0     2         0      1",
        "beta-notes                            0      0     0         1      0",
    ]


def test_all_rows_add_exactly_one_space_and_the_origin(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    lines = top_all(config).stdout.splitlines()
    assert lines[1] == "alpha                                 1      1     0         0      1 yours"
    assert lines[2] == "loop                                  1      0     1         0      1 -"
    assert lines[5] == "live:one                              0      0     0         0      0 live"


def test_the_notes_say_which_settings_file_was_read_and_json_prints_no_notes(
    tmp_path: Path,
) -> None:
    config = catalog(tmp_path)
    assert f"read from {config}/settings.json" in top_all(config).stderr
    assert "note:" not in top_all(config, "--json").stderr


def test_a_config_directory_name_with_control_characters_is_escaped_in_the_notes(
    tmp_path: Path,
) -> None:
    config = make_config(tmp_path / "bad\x1b[31mcfg", user_skills=["alpha"])
    history(config / "projects", chosen={"alpha": 1})
    for args in (["top", "--all"], ["unused"]):
        result = invoke(*args, "--config-dir", str(config))
        assert result.exit_code == 0, result.output
        assert "\x1b" not in result.stderr
        note = next(line for line in result.stderr.splitlines() if "switched off:" in line)
        assert "bad\\x1b[31mcfg" in note  # the note itself, not only the scanning line


def test_all_names_an_unreadable_settings_file_in_a_note(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    (config / "settings.json").write_text("{not json")
    stderr = top_all(config).stderr
    assert "settings.json could not be read: nothing is treated as switched off" in stderr


def test_all_ends_the_table_with_a_line_saying_a_zero_is_not_never(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    lines = top_all(config, "--days", "1").stdout.splitlines()
    assert lines[-1] == (
        "(rows with all zeros: not used under that name in the last 1 day; "
        "not proof a skill is never used)"
    )
    assert "last 28 days" in top_all(config).stdout.splitlines()[-1]


def test_the_zero_line_is_absent_when_no_shown_row_is_all_zero(tmp_path: Path) -> None:
    config = catalog(tmp_path)
    assert "all zeros" not in top_all(config, "--limit", "2").stdout  # alpha and loop only
    assert "all zeros" not in top_all(config, "--json").stdout
    busy = make_config(tmp_path / "busy", user_skills=["alpha"])
    history(busy / "projects", chosen={"alpha": 1})
    assert "all zeros" not in top_all(busy).stdout


def test_a_plain_top_names_the_environment_variable_when_it_is_the_one_that_is_wrong(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "missing"))
    assert "$CLAUDE_CONFIG_DIR points there" in invoke("top").output
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    assert "set CLAUDE_CONFIG_DIR" in invoke("top").output


def test_the_spool_message_escapes_a_state_directory_name(tmp_path: Path) -> None:
    result = invoke("top", "--source", "spool", "--home", str(tmp_path / "bad\x1b]0;PWNED\x07dir"))
    assert result.exit_code == 2
    assert "\x1b" not in result.stderr and "\x07" not in result.stderr
    assert "bad\\x1b]0;PWNED\\x07dir" in result.stderr


@pytest.mark.parametrize("where", ["skills-dir", "plugin-skill"])
def test_a_colon_in_a_project_or_plugin_skill_folder_is_not_listed(
    tmp_path: Path, where: str
) -> None:
    config = make_config(
        tmp_path / "cfg",
        user_skills=["alpha"],
        plugins={"p@m": {"skills": ["ok", "bad:name"], "enabled": True}},
    )
    history(config / "projects", chosen={"alpha": 1})
    project = tmp_path / "project-skills"
    skill_folder(project, "fine")
    skill_folder(project, "team:review")
    extra = ["--skills-dir", str(project)] if where == "skills-dir" else []
    names = [row["skill"] for row in skills(top_all(config, *extra, "--json"))]
    assert "team:review" not in names and "p:bad:name" not in names
    assert "p:ok" in names and ("fine" in names) == (where == "skills-dir")
