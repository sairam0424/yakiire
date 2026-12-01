"""`top --all --only typed-not-chosen`: the skills you type that the model never chooses.

G tests pin what `top --all` and the shared note line print today; they pass before and after the
change. C tests are the new behaviour. Every test points HOME and CLAUDE_CONFIG_DIR at nothing and
runs from a temporary folder, so none can read a real ~/.claude or a project settings file.
"""

import json
import os
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.inventory_helpers import make_config
from tests.telemetry.test_top_all import (
    HEADER,
    ROW_KEYS,
    _normalised,
    _tree,
    catalog,
    flat,
    history,
    invoke,
    skills,
    top_all,
)

ONLY = "typed-not-chosen"


@pytest.fixture(autouse=True)
def _isolated_here(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "no-home"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "no-config"))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    monkeypatch.chdir(tmp_path)


def gap(root: Path) -> Path:
    """alpha completed twice and typed once; beta typed 3 times; loop (built in) typed twice;
    switched (off) typed once; delta attempted once; gamma and live:one never seen."""
    config = make_config(
        root / "cfg",
        user_skills=["alpha", "beta", "gamma", "delta", "switched"],
        overrides=["switched"],
        plugins={"live@m": {"skills": ["one"], "enabled": True}},
    )
    history(
        config / "projects",
        chosen={"alpha": 2},
        typed_counts={"alpha": 1, "beta": 3, "loop": 2, "switched": 1},
        attempted=("delta",),
    )
    return config


def only_args(config: Path, *extra: str) -> list[str]:
    return ["top", "--all", "--config-dir", str(config), *extra]


# --- C0 and G: green before and after -------------------------------------------------------------


def test_the_isolation_fixture_holds(tmp_path: Path) -> None:
    assert os.environ["HOME"].startswith(str(tmp_path))
    assert os.environ["CLAUDE_CONFIG_DIR"].startswith(str(tmp_path))
    assert Path.cwd().resolve() == tmp_path.resolve()


GAP_ALL_JSON_KEYS = [
    "source",
    "window_days",
    "by",
    "unreadable_lines",
    "invalid_name_skills",
    "eval_excluded",
    "transcript_files_read",
    "unreadable_files",
    "unreadable_directories",
    "symlinks_skipped",
    "special_skipped",
    "oldest_session_file",
    "available",
    "switched_off",
    "switched_off_skills",
    "plugins_read",
    "plugins_disabled",
    "disabled_plugin_skills",
    "unreadable",
    "settings_readable",
    "skills_dirs_without_skills",
    "skills_total",
    "truncated",
    "skills",
]
GAP_ALL_STDOUT = [
    "skill                             usage  agent  user  attempts  users from",
    "alpha                                 3      2     1         0      1 yours",
    "beta                                  3      0     3         0      1 yours",
    "loop                                  2      0     2         0      1 -",
    "switched                              1      0     1         0      1 -",
    "delta                                 0      0     0         1      0 yours",
    "gamma                                 0      0     0         0      0 yours",
    "live:one                              0      0     0         0      0 live",
    (
        "(rows with all zeros: not used under that name in the last 28 days; not proof "
        "a skill is never used)"
    ),
]
GAP_ALL_STDERR = [
    "scanning <TMP>/cfg/projects (a long history can take a minute) ...",
    "note: read 1 transcript file(s); nothing was stored or changed",
    (
        "note: the oldest session file was last written <DATE>, after this window "
        "starts (<DATE>): earlier use may not be recorded (Claude Code deletes old "
        "sessions)"
    ),
    (
        "note: 2 of 7 row(s) have all zeros: not used under that name in the last 28 "
        "days, which is not the same as never used"
    ),
    "note: switched off: 1 (read from <TMP>/cfg/settings.json); plugins read: 1 (0 disabled)",
    (
        "note: 2 skill name(s) were used but are not among the available skills "
        "(built-in skills, plugin commands, or switched off): loop, switched"
    ),
]


def test_default_all_json_keys_are_unchanged(tmp_path: Path) -> None:
    config = gap(tmp_path)
    payload = json.loads(invoke(*only_args(config, "--json")).stdout)
    assert list(payload) == GAP_ALL_JSON_KEYS
    assert "only" not in payload and "only_without_origin" not in payload


def test_default_all_text_and_stderr_are_unchanged(tmp_path: Path) -> None:
    config = gap(tmp_path)
    result = invoke(*only_args(config))
    assert _normalised(result.stdout, tmp_path) == GAP_ALL_STDOUT
    assert _normalised(result.stderr, tmp_path) == GAP_ALL_STDERR


def test_the_switched_off_note_line_is_identical_in_top_all_and_unused(tmp_path: Path) -> None:
    config = gap(tmp_path)
    top_note = next(
        line for line in invoke(*only_args(config)).stderr.splitlines() if "switched off:" in line
    )
    unused = invoke("unused", "--config-dir", str(config))
    unused_note = next(line for line in unused.stderr.splitlines() if "switched off:" in line)
    assert top_note == unused_note


# --- C: the new behaviour -------------------------------------------------------------------------

UNKNOWN = "--only must be one of: typed-not-chosen"
NEEDS_ALL = "--only needs --all: it filters the skills that --all finds"
BY_MESSAGE = "--by must be one of: usage, agent, user"
FOOTER = (
    "(typed in the last 28 days, not chosen or attempted by the model; typing takes the choice "
    "from the model, so this alone does not show a weak description, and skills you are meant "
    "to run yourself are listed too; counts of two or three say little: a lead, not a verdict)"
)


def not_listed(count: int) -> str:
    return (
        "(not listed because they are not among the skills found: "
        f"{count} typed name(s) the model did not choose, such as built-in or plugin commands, "
        "switched-off skills, project skills without --skills-dir)"
    )


def kept(config: Path, *extra: str) -> list[dict[str, Any]]:
    return skills(invoke(*only_args(config, "--only", ONLY, "--json", *extra)))


def test_only_text_and_stderr_golden(tmp_path: Path) -> None:
    config = gap(tmp_path)
    result = invoke(*only_args(config, "--only", ONLY))
    assert result.exit_code == 0, result.output
    assert _normalised(result.stdout, tmp_path) == [
        f"{HEADER} from",
        "beta                                  3      0     3         0      1 yours",
        FOOTER,
        not_listed(2),
    ]
    assert _normalised(result.stderr, tmp_path) == [
        "scanning <TMP>/cfg/projects (a long history can take a minute) ...",
        "note: read 1 transcript file(s); nothing was stored or changed",
        "note: the oldest session file was last written <DATE>, after this window starts "
        "(<DATE>): earlier use may not be recorded (Claude Code deletes old sessions)",
        "note: switched off: 1 (read from <TMP>/cfg/settings.json); plugins read: 1 (0 disabled)",
        "note: 2 skill name(s) were used but are not among the available skills (built-in "
        "skills, plugin commands, or switched off): loop, switched",
    ]


def test_only_json_golden(tmp_path: Path) -> None:
    config = gap(tmp_path)
    result = invoke(*only_args(config, "--only", ONLY, "--json"))
    payload = json.loads(result.stdout)
    assert list(payload)[:6] == [
        "source",
        "window_days",
        "by",
        "only",
        "only_without_origin",
        "unreadable_lines",
    ]
    assert payload["only"] == ONLY and payload["only_without_origin"] == 2
    assert [list(item) for item in payload["skills"]] == [[*ROW_KEYS, "origin"]]
    assert payload["skills"][0]["origin"] == "yours"
    assert payload["available"] == 5 and payload["skills_total"] == 1
    assert payload["truncated"] is False and "note:" not in result.stderr


def test_only_matches_the_readme_recipe_predicate_exactly(tmp_path: Path) -> None:
    config = gap(tmp_path)
    everything = skills(top_all(config, "--by", "user", "--json"))
    oracle = [
        row
        for row in everything
        if row["origin"] is not None
        and row["user"] > 0
        and row["agent"] == 0
        and row["attempts"] == 0
    ]
    assert kept(config) == oracle
    without_origin = [
        row
        for row in everything
        if row["origin"] is None and row["user"] > 0 and row["agent"] == 0 and row["attempts"] == 0
    ]
    payload = json.loads(invoke(*only_args(config, "--only", ONLY, "--json")).stdout)
    assert payload["only_without_origin"] == len(without_origin) == 2


def test_a_skill_the_model_chose_or_attempted_is_not_kept(tmp_path: Path) -> None:
    config = gap(tmp_path)
    names = {row["skill"] for row in kept(config)}
    assert names == {"beta"}  # alpha completed, delta attempted, gamma and live:one never typed
    small = make_config(tmp_path / "small", user_skills=["tw", "solo"])
    history(small / "projects", typed_counts={"tw": 2, "solo": 1}, attempted=("tw",))
    assert {row["skill"] for row in kept(small)} == {"solo"}  # typed and attempted: dropped


def test_names_without_an_origin_are_counted_not_listed_and_still_named(tmp_path: Path) -> None:
    config = gap(tmp_path)
    plain = invoke(*only_args(config))
    filtered = invoke(*only_args(config, "--only", ONLY))
    note = "skill name(s) were used but are not among the available skills"
    plain_line = next(line for line in plain.stderr.splitlines() if note in line)
    only_line = next(line for line in filtered.stderr.splitlines() if note in line)
    assert plain_line == only_line and "loop, switched" in only_line
    assert not {"loop", "switched"} & {row["skill"] for row in kept(config)}


def test_a_project_skill_is_kept_only_with_skills_dir_and_a_bare_plugin_name_never(
    tmp_path: Path,
) -> None:
    from tests.telemetry.inventory_helpers import skill_folder

    config = make_config(
        tmp_path / "cfg",
        user_skills=["alpha"],
        plugins={"live@m": {"skills": ["one"], "enabled": True}},
    )
    project = tmp_path / "project-skills"
    skill_folder(project, "proj")
    history(config / "projects", typed_counts={"proj": 2, "one": 3})
    with_dir = kept(config, "--skills-dir", str(project))
    assert [(row["skill"], row["origin"]) for row in with_dir] == [("proj", "project")]
    without = json.loads(invoke(*only_args(config, "--only", ONLY, "--json")).stdout)
    assert without["skills"] == [] and without["only_without_origin"] == 2  # proj and bare `one`


def test_limit_cuts_after_the_filter(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["c1", "c2", "c3", "ta", "tb", "tc"])
    history(
        config / "projects",
        chosen={"c1": 5, "c2": 4, "c3": 3},
        typed_counts={"ta": 3, "tb": 2, "tc": 1},
    )
    cut = invoke(*only_args(config, "--only", ONLY, "--limit", "2", "--json"))
    payload = json.loads(cut.stdout)
    assert [row["skill"] for row in payload["skills"]] == ["ta", "tb"]
    assert payload["skills_total"] == 3 and payload["truncated"] is True
    text = invoke(*only_args(config, "--only", ONLY, "--limit", "2"))
    assert "(showing 2 of 3: --limit N shows more)" in text.stderr
    roomy = json.loads(invoke(*only_args(config, "--only", ONLY, "--limit", "9", "--json")).stdout)
    assert roomy["truncated"] is False and len(roomy["skills"]) == 3


def test_by_values_are_accepted_and_give_the_same_order(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["beta", "gamma", "zed"])
    history(config / "projects", typed_counts={"beta": 3, "gamma": 2, "zed": 2})
    orders = []
    for key in ("usage", "user", "agent"):
        payload = json.loads(
            invoke(*only_args(config, "--only", ONLY, "--by", key, "--json")).stdout
        )
        assert payload["by"] == key
        orders.append([row["skill"] for row in payload["skills"]])
    assert orders[0] == orders[1] == orders[2] == ["beta", "gamma", "zed"]


def test_no_match_prints_the_lines_and_exits_zero(tmp_path: Path) -> None:
    config = catalog(tmp_path)  # alpha completed, loop typed, beta attempted
    result = invoke(*only_args(config, "--only", ONLY))
    assert result.exit_code == 0
    assert result.stdout.splitlines() == [
        f"{HEADER} from",
        "(no skill found on disk matches --only typed-not-chosen in the last 28 days)",
        not_listed(1),
    ]
    payload = json.loads(invoke(*only_args(config, "--only", ONLY, "--json")).stdout)
    assert payload["skills"] == [] and payload["skills_total"] == 0
    assert payload["truncated"] is False and payload["only_without_origin"] == 1
    empty = make_config(tmp_path / "empty", user_skills=["alpha"])
    (empty / "projects").mkdir()
    lines = invoke(*only_args(empty, "--only", ONLY)).stdout.splitlines()
    assert lines == [
        f"{HEADER} from",
        "(no skill invocations in the window)",
        "(no skill found on disk matches --only typed-not-chosen in the last 28 days)",
    ]


@pytest.mark.parametrize("value", ["typed-only", "never-chosen", "Typed-Not-Chosen", "", "agent"])
def test_unknown_values_are_refused_before_anything_is_read(tmp_path: Path, value: str) -> None:
    result = invoke("top", "--all", "--config-dir", str(tmp_path / "missing"), "--only", value)
    assert result.exit_code == 2 and result.stdout == ""
    shown = flat(result.output)
    assert "Invalid value" in shown and UNKNOWN in shown
    assert "scanning" not in shown and "No Claude config directory" not in shown


def test_only_without_all_is_refused_before_anything_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.telemetry import inventory, usage_read

    def boom(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("nothing may be read")

    monkeypatch.setattr(inventory, "read_inventory", boom)
    monkeypatch.setattr(usage_read, "load_usage", boom)
    result = invoke("top", "--only", ONLY, "--projects-dir", str(tmp_path / "missing"))
    assert result.exit_code == 2
    shown = flat(result.output)
    assert "Invalid value" in shown and NEEDS_ALL in shown


def test_the_by_message_wins_over_the_only_message(tmp_path: Path) -> None:
    result = invoke(
        "top", "--by", "cost", "--only", "bogus", "--all", "--config-dir", str(tmp_path)
    )
    assert result.exit_code == 2 and BY_MESSAGE in flat(result.output)
    assert UNKNOWN not in flat(result.output)


def test_a_hostile_only_value_is_not_echoed(tmp_path: Path) -> None:
    result = invoke("top", "--all", "--config-dir", str(tmp_path), "--only", "bad\x1b[31mred")
    assert result.exit_code == 2
    assert "Invalid value" in flat(result.output) and UNKNOWN in flat(result.output)
    assert "bad\x1b[31mred" not in result.output and "bad" not in flat(result.output)


def test_only_works_with_the_spool_source(tmp_path: Path) -> None:
    from tests.telemetry.test_top_all import _spool, _spool_row

    config = make_config(tmp_path / "cfg", user_skills=["alpha", "beta"])
    home = tmp_path / "state"
    invoke("init", "--home", str(home))
    _spool(home, [_spool_row("alpha"), _spool_row("beta")])
    args = ["top", "--all", "--source", "spool", "--home", str(home), "--config-dir", str(config)]
    result = invoke(*args, "--only", ONLY, "--json")
    assert [row["skill"] for row in skills(result)] == ["alpha", "beta"]


def test_only_writes_nothing_and_never_touches_home(tmp_path: Path) -> None:
    config = gap(tmp_path)
    before = _tree(tmp_path)
    assert invoke(*only_args(config, "--only", ONLY)).exit_code == 0
    assert invoke(*only_args(config, "--only", ONLY, "--json")).exit_code == 0
    assert _tree(tmp_path) == before
    assert not (tmp_path / "no-home").exists()


def test_the_window_in_the_lines_follows_days(tmp_path: Path) -> None:
    config = gap(tmp_path)
    shown = invoke(*only_args(config, "--only", ONLY, "--days", "1")).stdout
    assert "(typed in the last 1 day," in shown
    empty = make_config(tmp_path / "empty", user_skills=["alpha"])
    (empty / "projects").mkdir()
    none = invoke(*only_args(empty, "--only", ONLY, "--days", "1")).stdout
    assert "in the last 1 day)" in none


def test_the_help_lists_only_and_keeps_the_old_words(tmp_path: Path) -> None:
    shown = flat(invoke("top", "--help").output)
    for word in ("--only", "typed-not-chosen", "Applied before --limit"):
        assert word in shown, word
    assert "experimental" not in shown
    assert "--only" not in flat(invoke("unused", "--help").output)


def test_unused_all_plus_only_is_exactly_the_not_chosen_set(tmp_path: Path) -> None:
    config = gap(tmp_path)
    unused = json.loads(invoke("unused", "--config-dir", str(config), "--all", "--json").stdout)
    union = {item["skill"] for item in unused["unused"]} | {row["skill"] for row in kept(config)}
    expected = {
        row["skill"]
        for row in skills(top_all(config, "--json"))
        if row["origin"] is not None and row["agent"] == 0 and row["attempts"] == 0
    }
    assert union == expected == {"beta", "gamma", "live:one"}


def test_a_plugin_skill_typed_with_its_prefix_and_called_bare_is_still_listed(
    tmp_path: Path,
) -> None:
    config = make_config(
        tmp_path / "cfg", plugins={"team-tools@m": {"skills": ["review"], "enabled": True}}
    )
    history(config / "projects", typed_counts={"team-tools:review": 3}, chosen={"review": 4})
    assert [row["skill"] for row in kept(config)] == ["team-tools:review"]


def test_a_user_invocable_only_override_is_still_listed(tmp_path: Path) -> None:
    config = make_config(
        tmp_path / "cfg", user_skills=["alpha"], overrides={"alpha": "user-invocable-only"}
    )
    history(config / "projects", typed_counts={"alpha": 2})
    payload = json.loads(invoke(*only_args(config, "--only", ONLY, "--json")).stdout)
    assert [row["skill"] for row in payload["skills"]] == ["alpha"]
    assert payload["switched_off"] == 0
