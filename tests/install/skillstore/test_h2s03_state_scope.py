"""R-12(c): installed-skills.json groups claims by scope and skill name, and says so.

Before this fix `installed_skills_document` grouped claims by the skill key alone, so the rows of
the project scope and of the user scope (different `scope_root`) merged into one claim list: the
newest `updated_at` won and `agents` mixed both scopes without a word. The telemetry hook reads
only `.get("skills")`, so that winner map keeps its shape; the scope-keyed view is an additive
top-level `scoped` map (`<scope_key>:<skill_key>` -> agents, sha256, version) that appears only for
a skill key claimed from more than one scope, and one note names each scope whose hash differs. A
single-scope document stays byte-identical to what it was. Each test names the mutant it kills.
"""

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from tests.install.skillstore.persist_helpers import A64, B64, E64, F64, SCOPE, STAMP, row
from tests.install.support import fixtures
from yakiire.install.roots import scope_key
from yakiire.install.seam import InstalledRow
from yakiire.install.state_file import encode_document, installed_skills_document

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

USER = Path("/golden/scope-user")
PROJECT = Path("/golden/scope-project")
THIRD = Path("/golden/scope-third")
OLDER = "2026-11-09T00:00:00.000Z"
NEWER = "2026-11-11T00:00:00.000Z"
VERSION = "1.2.0"


def in_scope(scope: str, root: Path, **changes: Any) -> InstalledRow:
    """The default bare-skill row of `codex` placed in the scope rooted at `root`."""
    target = root / ".agents" / "skills" / "slugify"
    return row(scope=scope, scope_root=root, target_path=target, **changes)


def user(**changes: Any) -> InstalledRow:
    return in_scope("user", USER, **changes)


def project(**changes: Any) -> InstalledRow:
    return in_scope("project", PROJECT, **changes)


def entry(agents: list[str], sha: str = A64) -> dict[str, object]:
    return {"agents": agents, "sha256": sha, "version": VERSION}


def scoped_key(root: Path, key: str = "slugify") -> str:
    return f"{scope_key(root)}:{key}"


def scope_note(differing: Path, winner: Path, key: str = "slugify") -> str:
    return (
        f"{key}: scopes disagree on the hash; {scope_key(differing)}"
        f" differs from {scope_key(winner)}"
    )


def test_h2s03_state_scope_same_hash_in_two_scopes_lists_both_without_a_note() -> None:
    # kills: grouping without the scope (no `scoped` map at all)
    rows = [user(id="U1", agent="codex"), project(id="P1", agent="claude-code", mode="symlink")]
    document, notes = installed_skills_document(rows)
    assert document == {
        "schema": 1,
        "skills": {"slugify": entry(["claude-code", "codex"])},
        "scoped": {
            scoped_key(USER): entry(["codex"]),
            scoped_key(PROJECT): entry(["claude-code"]),
        },
    }
    assert notes == ()


def test_h2s03_state_scope_different_hashes_give_each_scope_its_own_entry_and_one_note() -> None:
    # kills: grouping without the scope; dropping the scope note; letting the other scope's agents
    # into the winner's `agents`
    rows = [
        user(id="U1", agent="codex", source_sha256=B64, updated_at=OLDER),
        project(id="P1", agent="claude-code", source_sha256=A64, updated_at=NEWER),
    ]
    document, notes = installed_skills_document(rows)
    assert document == {
        "schema": 1,
        "skills": {"slugify": entry(["claude-code"], A64)},
        "scoped": {
            scoped_key(USER): entry(["codex"], B64),
            scoped_key(PROJECT): entry(["claude-code"], A64),
        },
    }
    assert notes == (scope_note(USER, PROJECT),)


def test_h2s03_state_scope_one_agent_in_both_scopes_keeps_its_own_hash_in_each() -> None:
    # kills: grouping without the scope (one codex claim would hide the older scope's hash)
    rows = [
        user(id="U1", agent="codex", source_sha256=B64, updated_at=OLDER),
        project(id="P1", agent="codex", source_sha256=A64, updated_at=NEWER),
    ]
    document, notes = installed_skills_document(rows)
    assert document == {
        "schema": 1,
        "skills": {"slugify": entry(["codex"], A64)},
        "scoped": {
            scoped_key(USER): entry(["codex"], B64),
            scoped_key(PROJECT): entry(["codex"], A64),
        },
    }
    assert notes == (scope_note(USER, PROJECT),)


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("project_is_newer", [True, False])
def test_h2s03_state_scope_winner_is_the_newest_updated_at_in_any_row_order(
    project_is_newer: bool, reverse: bool
) -> None:
    # kills: taking the OLDEST claim as the winner
    user_row = user(id="U1", source_sha256=B64, updated_at=OLDER if project_is_newer else NEWER)
    project_row = project(
        id="P1", source_sha256=A64, updated_at=NEWER if project_is_newer else OLDER
    )
    rows = [user_row, project_row][:: -1 if reverse else 1]
    document, _ = installed_skills_document(rows)
    expected = A64 if project_is_newer else B64
    assert document["skills"] == {"slugify": entry(["codex"], expected)}


@pytest.mark.parametrize(
    ("user_id", "project_id", "winner"), [("ID1", "ID2", A64), ("ID9", "ID2", B64)]
)
def test_h2s03_state_scope_equal_updated_at_is_won_by_the_larger_row_id(
    user_id: str, project_id: str, winner: str
) -> None:
    # kills: a winner rule that ignores the id tie-break
    rows = [
        user(id=user_id, source_sha256=B64, updated_at=STAMP),
        project(id=project_id, source_sha256=A64, updated_at=STAMP),
    ]
    document, _ = installed_skills_document(rows)
    assert document["skills"] == {"slugify": entry(["codex"], winner)}


def test_h2s03_state_scope_one_scope_is_the_old_document_with_no_scoped_key() -> None:
    # kills: always emitting `scoped`, even for one scope
    rows = [
        row(id="ID1", agent="codex"),
        row(id="ID2", agent="claude-code", mode="symlink", target_path=SCOPE / ".claude" / "x"),
    ]
    document, notes = installed_skills_document(rows)
    assert document == {"schema": 1, "skills": {"slugify": entry(["claude-code", "codex"])}}
    assert notes == ()


def test_h2s03_state_scope_one_scope_keeps_its_agent_disagreement_note_word_for_word() -> None:
    # kills: changing the single-scope note text
    rows = [
        row(id="ID1", agent="codex", source_sha256=A64, updated_at=OLDER),
        row(id="ID2", agent="claude-code", source_sha256=B64, updated_at=NEWER),
    ]
    document, notes = installed_skills_document(rows)
    assert document == {"schema": 1, "skills": {"slugify": entry(["claude-code"], B64)}}
    assert notes == (
        "slugify: agents disagree on the hash; codex differ from claude-code"
        " (newest updated_at wins)",
    )


def test_h2s03_state_scope_removed_rows_add_nothing_and_never_win() -> None:
    # kills: counting a removed row in another scope (it would add `scoped` or win by recency)
    rows = [
        user(id="U1", agent="codex", source_sha256=A64, updated_at=OLDER),
        project(
            id="P1", agent="claude-code", source_sha256=B64, status="removed", updated_at=NEWER
        ),
    ]
    document, notes = installed_skills_document(rows)
    assert document == {"schema": 1, "skills": {"slugify": entry(["codex"], A64)}}
    assert notes == ()


def test_h2s03_state_scope_native_plugin_rows_follow_the_same_rule() -> None:
    # kills: grouping without the scope for the native-provider branch
    def provider(item: InstalledRow) -> Mapping[str, str]:
        return {"pr-review": A64 if item.scope_root == USER else B64}

    def native(scope: str, root: Path, **changes: Any) -> InstalledRow:
        target = root / ".claude" / "plugins" / "cache" / "acme" / "core-pr" / VERSION
        return row(
            scope=scope,
            scope_root=root,
            target_path=target,
            agent="claude-code",
            kind="plugin",
            plugin="core-pr",
            skill=None,
            mode="native",
            source_sha256=E64,
            installed_sha256=F64,
            **changes,
        )

    rows = [
        native("user", USER, id="N1", updated_at=OLDER),
        native("project", PROJECT, id="N2", updated_at=NEWER),
    ]
    document, notes = installed_skills_document(rows, provider)
    key = "core-pr:pr-review"
    assert document == {
        "schema": 1,
        "skills": {key: entry(["claude-code"], B64)},
        "scoped": {
            scoped_key(USER, key): entry(["claude-code"], A64),
            scoped_key(PROJECT, key): entry(["claude-code"], B64),
        },
    }
    assert notes == (scope_note(USER, PROJECT, key),)


def test_h2s03_state_scope_only_the_scopes_that_differ_get_a_note() -> None:
    # kills: a note for every scope, or one note for the whole key
    rows = [
        user(id="U1", source_sha256=B64, updated_at=OLDER),
        project(id="P1", source_sha256=A64, updated_at=NEWER),
        in_scope("user", THIRD, id="T1", source_sha256=A64, updated_at=STAMP),
    ]
    document, notes = installed_skills_document(rows)
    assert document["scoped"] == {
        scoped_key(USER): entry(["codex"], B64),
        scoped_key(PROJECT): entry(["codex"], A64),
        scoped_key(THIRD): entry(["codex"], A64),
    }
    assert notes == (scope_note(USER, PROJECT),)


def test_h2s03_state_scope_agents_disagreeing_inside_one_scope_are_named_with_it() -> None:
    # kills: judging the agents of different scopes against each other
    rows = [
        user(id="U1", agent="codex", source_sha256=B64, updated_at=OLDER),
        user(id="U2", agent="opencode", source_sha256=A64, updated_at=STAMP),
        project(id="P1", agent="claude-code", source_sha256=A64, updated_at=NEWER),
    ]
    document, notes = installed_skills_document(rows)
    assert document["skills"] == {"slugify": entry(["claude-code", "opencode"], A64)}
    assert document["scoped"] == {
        scoped_key(USER): entry(["opencode"], A64),
        scoped_key(PROJECT): entry(["claude-code"], A64),
    }
    assert notes == (
        f"slugify: agents disagree on the hash in scope {scope_key(USER)}; codex differ from"
        " opencode (newest updated_at wins)",
    )


def test_h2s03_state_scope_two_runs_and_any_row_order_give_the_same_bytes() -> None:
    # kills: an order-dependent grouping (dict insertion order leaking into the document)
    rows = [
        user(id="U1", agent="codex", source_sha256=B64, updated_at=OLDER),
        project(id="P1", agent="claude-code", source_sha256=A64, updated_at=NEWER),
        in_scope("user", THIRD, id="T1", agent="opencode", source_sha256=E64, updated_at=STAMP),
    ]
    first, first_notes = installed_skills_document(rows)
    again, again_notes = installed_skills_document(rows)
    flipped, flipped_notes = installed_skills_document(rows[::-1])
    assert encode_document(first) == encode_document(again) == encode_document(flipped)
    assert len(first_notes) == 2
    assert first_notes == again_notes == flipped_notes
