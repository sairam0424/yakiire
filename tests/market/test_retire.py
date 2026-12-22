"""retire: the plugin folder goes, `retired.yaml` gains a tombstone, nothing else moves.

What is pinned here, on throwaway bare repositories that hold the market-min tree:

- Retiring data-analyst removes every path of its folder and changes no other path: each kept
  path has the mode, kind, object id and size it had. `retired.yaml` is the only path that is
  replaced. The commit has the base as its only parent, the tree it reports, the message
  `retire: remove <plugin>` and the date it was given; no ref of the repository changes.
- The tombstone is read back by M2: name, the day of `now` in UTC (never the wall clock), the
  reason and `replaced_by`. The stored text is `render_retired` of the entries, the old entries
  stay in their order in front of the new one, and a first retirement works on the empty list
  and on a tree without the file.
- `replaced_by` reaches `renames` of the marketplace file of M2, and MK-023 of M2 accepts the
  deletion together with the entry and flags the same deletion with the old file.
- A name that is already retired is refused (a name is never reused), also when the second
  retirement stacks on the first; a reason that is empty, over 280 characters or not printable, a
  hostile `replaced_by` or record and a naive `now` are refused before any git call.
- `render_retired` quotes what a reason can hold and reads back as written.
"""

import dataclasses
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Final, cast

import pytest

from tests.market import oracles
from tests.market.support import fixtures, gitrepo, m3env, records
from tests.market.support.fakechecks import make_context
from yakiire.market import snapshot
from yakiire.market.area import RETIRED_FILE, RetiredEntry, parse_retired
from yakiire.market.checks.retire import RetireCheck
from yakiire.market.config_load import load_config
from yakiire.market.config_model import MarketConfig
from yakiire.market.errors import ConfigError, GitError, exit_code_of
from yakiire.market.git_port import GitRunner, Identity, TreeEntry
from yakiire.market.gitexec import GitExec
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.gittree import GitTreeEditor, MoveError, TreeEditor
from yakiire.market.index import build_index, render_marketplace_json
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.report import ChangedPlugin
from yakiire.market.retire import RetireCommit, render_retired, retire_plugin

# conftest.py is a judge file the guards refuse, so the guards are bound here, not collected.
no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = pytest.mark.usefixtures("no_network", "clean_git_env")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
WHEN: Final = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
IDENTITY: Final = Identity("Market Mover", "mover@example.invalid")
NAME: Final = "data-analyst"
OTHER: Final = "pr-tools"
DOMAIN_PLUGIN: Final = "plugins/domain/data/data-analyst"
OTHER_PLUGIN: Final = "plugins/always-on/pr-tools"
RUN_SH: Final = "skills/run-query/scripts/run.sh"
REASON: Final = "Superseded by the shared tools."
SCHEMA_LINE: Final = "schema: yakiire.market.retired/1\n"
MAX_REASON: Final = 280
NO_GIT: Final = cast(GitRunner, object())  # any call on it is an AttributeError
NO_EDITOR: Final = cast(TreeEditor, object())


def _config() -> MarketConfig:
    return load_config(oracles.FIXTURE_ROOT)


CFG: Final = _config()


def domain_record(**overrides: Any) -> PluginRecord:
    base = records.make_record(
        name=NAME, dir_name=NAME, tier=Tier.DOMAIN, area="data", path=DOMAIN_PLUGIN
    )
    return dataclasses.replace(base, **overrides)


def always_on_record() -> PluginRecord:
    return records.make_record(
        name=OTHER, dir_name=OTHER, tier=Tier.ALWAYS_ON, area=None, path=OTHER_PLUGIN
    )


def entries_text(*rows: tuple[str, str, str | None]) -> str:
    """A retired.yaml written by hand: name, reason and replacement of each row, one day."""
    if not rows:
        return SCHEMA_LINE + "retired: []\n"
    lines = [SCHEMA_LINE + "retired:\n"]
    for name, reason, replacement in rows:
        lines.append(f"  - name: {name}\n    retired_at: 2026-01-02\n    reason: {reason}\n")
        if replacement is not None:
            lines.append(f"    replaced_by: {replacement}\n")
    return "".join(lines)


# --- a throwaway repository with the market-min tree --------------------------------------------


@dataclass(frozen=True)
class World:
    repo: gitrepo.Repo
    base: str
    git: SubprocessGit
    editor: GitTreeEditor


def fixture_files() -> dict[str, bytes]:
    root = oracles.FIXTURE_ROOT
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def build_world(
    tmp_path: Path, *, drop: tuple[str, ...] = (), replace: dict[str, bytes] | None = None
) -> World:
    files = {path: data for path, data in fixture_files().items() if path not in drop}
    files.update(replace or {})
    repo = gitrepo.make_repo(tmp_path)
    executable = (f"{DOMAIN_PLUGIN}/{RUN_SH}", f"{OTHER_PLUGIN}/README.md")
    base = gitrepo.commit_files(repo, files, "market-min", WHEN, executable=executable)
    git = SubprocessGit(repo.git_dir, env=repo.env)
    return World(repo, base, git, GitTreeEditor(GitExec(repo.git_dir, env=repo.env)))


def retire(
    world: World,
    record: PluginRecord | None = None,
    *,
    base: str | None = None,
    reason: str = REASON,
    replaced_by: str | None = None,
    cfg: MarketConfig = CFG,
    now: datetime = NOW,
) -> RetireCommit:
    return retire_plugin(
        git=world.git,
        editor=world.editor,
        base_commit=base if base is not None else world.base,
        record=record if record is not None else domain_record(),
        reason=reason,
        replaced_by=replaced_by,
        cfg=cfg,
        now=now,
        identity=IDENTITY,
    )


def tree_of(world: World, ref: str) -> dict[str, TreeEntry]:
    return {entry.path: entry for entry in world.git.ls_tree(ref)}


def commit_text(world: World, commit: str) -> str:
    return gitrepo.git_ok(world.repo, ["cat-file", "-p", "--", commit]).decode("utf-8")


def ref_files(world: World) -> dict[str, bytes]:
    refs = world.repo.git_dir / "refs"
    return {
        path.relative_to(refs).as_posix(): path.read_bytes()
        for path in refs.rglob("*")
        if path.is_file()
    }


def retired_at(world: World, ref: str) -> tuple[RetiredEntry, ...]:
    data = world.git.show(ref, RETIRED_FILE, max_bytes=CFG.limits.max_config_bytes)
    return parse_retired(data.decode("utf-8"))


# --- the folder goes and nothing else moves -----------------------------------------------------


@pytest.mark.git
def test_a_retirement_deletes_the_folder_and_leaves_every_other_path_alone(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    refs = ref_files(world)
    moved = retire(world)
    before, after = tree_of(world, world.base), tree_of(world, moved.commit)
    folder = {path for path in before if path.startswith(DOMAIN_PLUGIN + "/")}
    assert folder  # the fixture has files in it, so the deletion below says something
    assert set(after) == set(before) - folder
    assert not any(path.startswith(DOMAIN_PLUGIN) for path in after)
    for path, entry in after.items():
        if path != RETIRED_FILE:
            assert entry == before[path], path
    assert "plugins/domain/data/AREA.yaml" in after
    assert after[f"{OTHER_PLUGIN}/README.md"].mode == "100755"
    assert ref_files(world) == refs


@pytest.mark.git
def test_the_commit_has_the_base_as_its_only_parent_its_message_and_the_given_date(
    tmp_path: Path,
) -> None:
    world = build_world(tmp_path)
    moved = retire(world)
    lines = commit_text(world, moved.commit).splitlines()
    assert [line for line in lines if line.startswith("parent ")] == [f"parent {world.base}"]
    assert f"tree {moved.tree}" in lines
    assert lines[-1] == "retire: remove data-analyst" == moved.message
    stamp = f"{int(NOW.timestamp())} +0000"
    assert all(stamp in line for line in lines if line.startswith(("author ", "committer ")))
    assert (moved.plugin, moved.base_commit) == (NAME, world.base)
    assert moved.branch == "yakiire/retire-data-analyst"
    assert world.git.rev_parse(moved.commit) == moved.commit


# --- the tombstone ------------------------------------------------------------------------------


@pytest.mark.git
def test_the_tombstone_holds_name_day_reason_and_replacement(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    moved = retire(world, replaced_by=OTHER)
    expected = RetiredEntry(NAME, date(2026, 12, 20), REASON, OTHER)
    assert retired_at(world, moved.commit) == (expected,)
    data = world.git.show(moved.commit, RETIRED_FILE, max_bytes=CFG.limits.max_config_bytes)
    assert data.decode("utf-8") == render_retired((expected,))
    assert b"replaced_by" in data


@pytest.mark.git
def test_without_a_replacement_the_entry_has_no_replaced_by_key(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    moved = retire(world)
    assert retired_at(world, moved.commit) == (
        RetiredEntry(NAME, date(2026, 12, 20), REASON, None),
    )
    data = world.git.show(moved.commit, RETIRED_FILE, max_bytes=CFG.limits.max_config_bytes)
    assert b"replaced_by" not in data


@pytest.mark.git
def test_the_day_is_the_utc_date_of_now_not_the_wall_clock_or_the_local_date(
    tmp_path: Path,
) -> None:
    world = build_world(tmp_path)
    late_in_new_york = datetime(2026, 12, 20, 23, 30, tzinfo=timezone(timedelta(hours=-5)))
    moved = retire(world, now=late_in_new_york)
    assert retired_at(world, moved.commit)[0].retired_at == date(2026, 12, 21)
    early = retire(world, now=datetime(2001, 2, 3, 4, 5, tzinfo=UTC))
    assert retired_at(world, early.commit)[0].retired_at == date(2001, 2, 3)


@pytest.mark.git
def test_old_entries_stay_in_front_in_their_stored_order(tmp_path: Path) -> None:
    old = entries_text(
        ("zeta-tool", '"Gone."', None), ("alpha-tool", '"Also gone."', '"zeta-tool"')
    )
    world = build_world(tmp_path, replace={RETIRED_FILE: old.encode("utf-8")})
    moved = retire(world)
    entries = retired_at(world, moved.commit)
    assert [entry.name for entry in entries] == ["zeta-tool", "alpha-tool", NAME]
    assert entries[1].replaced_by == "zeta-tool"
    assert entries[:2] == parse_retired(old)


@pytest.mark.git
def test_two_retirements_stack_and_keep_both_entries(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    first = retire(world, replaced_by=OTHER)
    second = retire(world, always_on_record(), base=first.commit, reason="Folded into core.")
    entries = retired_at(world, second.commit)
    assert [entry.name for entry in entries] == [NAME, OTHER]
    assert entries[0].replaced_by == OTHER
    assert second.base_commit == first.commit
    after = tree_of(world, second.commit)
    assert not any(path.startswith("plugins/always-on/pr-tools") for path in after)
    assert not any(path.startswith(DOMAIN_PLUGIN) for path in after)


@pytest.mark.git
def test_a_tree_without_retired_yaml_gets_one(tmp_path: Path) -> None:
    world = build_world(tmp_path, drop=(RETIRED_FILE,))
    assert RETIRED_FILE not in tree_of(world, world.base)
    moved = retire(world)
    assert [entry.name for entry in retired_at(world, moved.commit)] == [NAME]


@pytest.mark.git
def test_a_reason_of_exactly_the_longest_length_is_kept(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    reason = "r" * MAX_REASON
    moved = retire(world, reason=reason)
    assert retired_at(world, moved.commit)[0].reason == reason


# --- what M2 does with the result ---------------------------------------------------------------


@pytest.mark.git
def test_replaced_by_feeds_the_renames_of_the_rebuilt_marketplace_file(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    index = build_index((), CFG, source_commit="a" * 40, generated_at="2026-12-20T00:00:00Z")
    renamed = render_marketplace_json(
        index, CFG, retired_at(world, retire(world, replaced_by=OTHER).commit)
    )
    assert renamed["renames"] == {NAME: OTHER}
    plain = render_marketplace_json(index, CFG, retired_at(world, retire(world).commit))
    assert "renames" not in plain


@pytest.mark.git
def test_mk_023_accepts_the_deletion_with_its_entry_and_flags_it_without(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    moved = retire(world)
    limit = CFG.limits.max_config_bytes
    deleted = ChangedPlugin(
        name=NAME,
        path=DOMAIN_PLUGIN,
        tier=Tier.DOMAIN,
        area="data",
        change="deleted",
        version_before="1.0.0",
        version_after=None,
    )
    before = snapshot.read_retired_at(world.git, world.base, max_bytes=limit)
    after = snapshot.read_retired_at(world.git, moved.commit, max_bytes=limit)
    accepted = make_context(base=world.base, retired=after, base_retired=before, changes=(deleted,))
    assert RetireCheck().run(accepted) == ()
    refused = make_context(base=world.base, retired=before, base_retired=before, changes=(deleted,))
    assert [item.plugin for item in RetireCheck().run(refused)] == [NAME]


# --- refusals that need the tree ----------------------------------------------------------------


@pytest.mark.git
def test_a_name_that_is_already_retired_is_refused_even_with_its_folder_present(
    tmp_path: Path,
) -> None:
    old = entries_text((NAME, '"Retired once."', None))
    world = build_world(tmp_path, replace={RETIRED_FILE: old.encode("utf-8")})
    with pytest.raises(MoveError, match=r"already in retired\.yaml") as caught:
        retire(world)
    assert exit_code_of(caught.value) == 2
    assert NAME not in str(caught.value)


@pytest.mark.git
def test_retiring_the_same_name_again_on_top_of_the_first_is_refused(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    first = retire(world)
    with pytest.raises(MoveError, match=r"already in retired\.yaml"):
        retire(world, base=first.commit)


@pytest.mark.git
def test_a_plugin_folder_with_no_file_at_the_base_is_refused(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    ghost = records.make_record(
        name="ghost", dir_name="ghost", tier=Tier.CORE, area=None, path="plugins/core/ghost"
    )
    with pytest.raises(MoveError, match="folder is empty"):
        retire(world, ghost)


@pytest.mark.git
def test_a_retired_yaml_the_reader_refuses_is_a_config_error_and_nothing_is_committed(
    tmp_path: Path,
) -> None:
    world = build_world(tmp_path, replace={RETIRED_FILE: b"schema: wrong/1\nretired: []\n"})
    refs = ref_files(world)
    with pytest.raises(ConfigError):
        retire(world)
    assert ref_files(world) == refs


@pytest.mark.git
def test_a_retired_yaml_over_the_size_limit_is_a_git_error(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    small = dataclasses.replace(CFG, limits=dataclasses.replace(CFG.limits, max_config_bytes=16))
    with pytest.raises(GitError):
        retire(world, cfg=small)


class LinkedRetiredGit:
    """A tree whose retired.yaml is a symbolic link; only the two calls retire makes first."""

    def rev_parse(self, ref: str) -> str:
        return "a" * 40

    def ls_tree(self, ref: str, *, subpath: str | None = None) -> tuple[TreeEntry, ...]:
        return (
            TreeEntry("120000", "blob", "b" * 40, 3, RETIRED_FILE),
            TreeEntry("100644", "blob", "c" * 40, 3, f"{DOMAIN_PLUGIN}/README.md"),
        )


def test_a_retired_yaml_that_is_a_link_is_refused() -> None:
    with pytest.raises(MoveError, match="not a regular file"):
        retire_plugin(
            git=cast(GitRunner, LinkedRetiredGit()),
            editor=NO_EDITOR,
            base_commit="a" * 40,
            record=domain_record(),
            reason=REASON,
            replaced_by=None,
            cfg=CFG,
            now=NOW,
            identity=IDENTITY,
        )


# --- refusals before any git call ---------------------------------------------------------------


def refuse(
    *, record: PluginRecord | None = None, reason: str = REASON, replaced_by: str | None = None
) -> pytest.ExceptionInfo[MoveError]:
    """Retire with a git port that fails on any call: the refusal must come first."""
    with pytest.raises(MoveError) as caught:
        retire_plugin(
            git=NO_GIT,
            editor=NO_EDITOR,
            base_commit="a" * 40,
            record=record if record is not None else domain_record(),
            reason=reason,
            replaced_by=replaced_by,
            cfg=CFG,
            now=NOW,
            identity=IDENTITY,
        )
    return caught


@pytest.mark.parametrize(
    "reason",
    ["", "   ", "x" * (MAX_REASON + 1), "two\nlines", "tab\there", "bell\x07", "line\u2028break"],
)
def test_a_reason_that_is_empty_too_long_or_not_printable_is_refused_before_git(
    reason: str,
) -> None:
    caught = refuse(reason=reason)
    assert exit_code_of(caught.value) == 2


@pytest.mark.parametrize(
    "replacement",
    ["", "Not-Kebab", "snake_case", "-lead", "trail-", "two--hyphens", "a b", NAME, "x" * 80],
)
def test_a_replacement_that_is_not_a_kebab_name_or_is_the_plugin_is_refused_before_git(
    replacement: str,
) -> None:
    refuse(replaced_by=replacement)


@pytest.mark.parametrize(
    "overrides",
    [
        {"name": None},
        {"name": "other-name"},
        {"name": "Data_Analyst", "dir_name": "Data_Analyst"},
        {"area": None},
        {"area": "Not Kebab"},
        {"path": "plugins/core/data-analyst"},
        {"tier": Tier.CORE},
    ],
)
def test_a_record_that_does_not_match_its_folder_is_refused_before_git(
    overrides: dict[str, object],
) -> None:
    refuse(record=domain_record(**overrides))


def test_a_naive_now_is_refused_before_git() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        retire_plugin(
            git=NO_GIT,
            editor=NO_EDITOR,
            base_commit="a" * 40,
            record=domain_record(),
            reason=REASON,
            replaced_by=None,
            cfg=CFG,
            now=datetime(2026, 12, 20),
            identity=IDENTITY,
        )


# --- render_retired -----------------------------------------------------------------------------


def test_an_empty_list_is_written_as_an_empty_list() -> None:
    assert render_retired(()) == SCHEMA_LINE + "retired: []\n"
    assert parse_retired(render_retired(())) == ()


def test_the_written_form_is_pinned() -> None:
    entries = (
        RetiredEntry("old-thing", date(2026, 12, 20), 'Superseded by "new-thing".', "new-thing"),
        RetiredEntry("older-thing", date(2026, 1, 2), "Dropped.", None),
    )
    assert render_retired(entries) == (
        SCHEMA_LINE
        + "retired:\n"
        + '  - name: "old-thing"\n'
        + "    retired_at: 2026-12-20\n"
        + '    reason: "Superseded by \\"new-thing\\"."\n'
        + '    replaced_by: "new-thing"\n'
        + '  - name: "older-thing"\n'
        + "    retired_at: 2026-01-02\n"
        + '    reason: "Dropped."\n'
    )


@pytest.mark.parametrize(
    "reason",
    [
        'a "quoted" word',
        "back\\slash and \\n",
        "colon: and # hash",
        "- dash first",
        "true",
        "null",
        "123",
        "~",
        " padded ",
        "tab\there",
        "line\nbreak",
        "separator\u2028inside",
        "next\x85line",
        "naive uber caf\u00e9",
        "emoji \U0001f600",
        "r" * MAX_REASON,
    ],
)
def test_what_a_reason_can_hold_reads_back_as_written(reason: str) -> None:
    entries = (
        RetiredEntry("first-thing", date(2026, 1, 2), "Plain.", None),
        RetiredEntry("second-thing", date(2026, 12, 20), reason, "first-thing"),
    )
    assert parse_retired(render_retired(entries)) == entries


def test_render_retired_keeps_the_order_it_is_given() -> None:
    names = ("zeta-tool", "alpha-tool", "mid-tool")
    entries = tuple(RetiredEntry(name, date(2026, 12, 20), "Gone.", None) for name in names)
    assert tuple(entry.name for entry in parse_retired(render_retired(entries))) == names
