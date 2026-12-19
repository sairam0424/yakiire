"""installed-skills.json and the doctor read-models (S03 step 9): contract, atomic write, modes."""

import itertools
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

import pytest

from tests.install.skillstore.persist_helpers import (
    A64,
    B64,
    BASIC_ROWS,
    D64,
    E64,
    NATIVE_SKILLS,
    NOW_MS,
    SCOPE,
    STAMP,
    native_skills,
    row,
)
from tests.install.skillstore.write_helpers import deadline
from tests.install.support import fixtures
from yakiire.core import safeio
from yakiire.install import state_file
from yakiire.install.errors import InstallError
from yakiire.install.state_file import (
    StateFiles,
    SyncStatusInput,
    encode_document,
    install_state_document,
    installed_skills_document,
    sync_status_document,
)
from yakiire.telemetry import hook

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

GOLDEN = Path(__file__).resolve().parents[1] / "golden"
SHA_RE = re.compile(r"[0-9a-f]{64}")


def doc(rows: Any = BASIC_ROWS, provider: Any = native_skills) -> Any:
    return installed_skills_document(rows, provider)


def test_state_installed_skills_matches_the_golden_bytes() -> None:
    document, notes = doc()
    assert encode_document(document) == (GOLDEN / "installed-skills_basic.json").read_bytes()
    assert notes == ()


def test_state_installed_skills_contract_field_by_field() -> None:
    document, _ = doc()
    assert set(document) == {"schema", "skills"} and document["schema"] == 1
    assert set(document["skills"]) == {
        "slugify",
        "lint-md",
        "acme-tools:review",
        "core-pr:pr-review",
    }
    for key, entry in document["skills"].items():
        assert set(entry) == {"version", "sha256", "agents"}, key
        assert SHA_RE.fullmatch(entry["sha256"]) and isinstance(entry["version"], str)
        assert entry["agents"] == sorted(set(entry["agents"])) and entry["agents"]


def test_state_install_state_matches_the_golden_bytes() -> None:
    assert (
        encode_document(install_state_document(BASIC_ROWS, ()))
        == (GOLDEN / "install-state_basic.json").read_bytes()
    )


def test_state_install_state_rows_carry_exactly_the_doctor_fields() -> None:
    rows: Any = install_state_document(BASIC_ROWS, ())["rows"]
    assert len(rows) == 5
    assert {frozenset(r) for r in rows} == {
        frozenset(
            [
                "agent",
                "scope_key",
                "scope_root",
                "target_path",
                "kind",
                "mode",
                "skill_key",
                "installed_sha256",
                "source_sha256",
                "updated_at",
            ]
        )
    }


@pytest.mark.parametrize(
    ("changes", "key"),
    [
        ({}, "slugify"),
        ({"kind": "plugin", "plugin": "acme-tools", "skill": "review"}, "acme-tools:review"),
        ({"kind": "plugin", "plugin": "p", "skill": "s"}, "p:s"),
        ({"skill": "a-b_c"}, "a-b_c"),
    ],
)
def test_state_skill_key_is_plugin_colon_skill_or_the_bare_name(changes: Any, key: Any) -> None:
    document, _ = doc([row(**changes)])
    assert list(document["skills"]) == [key]


def test_state_sha256_is_the_source_hash_never_the_installed_one() -> None:
    document, _ = doc([row(source_sha256=A64, installed_sha256=D64)])
    assert document["skills"]["slugify"]["sha256"] == A64


def test_state_removed_rows_are_dropped_and_a_link_row_counts_for_its_agent() -> None:
    document, _ = doc([row(status="removed"), row(agent="claude-code", mode="symlink")])
    assert document["skills"] == {
        "slugify": {"agents": ["claude-code"], "sha256": A64, "version": "1.2.0"}
    }


def test_state_native_plugin_without_a_provider_adds_no_skill_entry() -> None:
    skills: Any = installed_skills_document(BASIC_ROWS, None)[0]["skills"]
    assert "core-pr:pr-review" not in skills and len(skills) == 3


def test_state_native_entry_uses_the_release_hash_from_the_provider() -> None:
    document, _ = doc()
    assert document["skills"]["core-pr:pr-review"] == {
        "agents": ["claude-code"],
        "sha256": NATIVE_SKILLS["pr-review"],
        "version": "1.4.0",
    }


def disagreeing() -> Any:
    older = row(
        id="ID1",
        agent="codex",
        source_sha256=A64,
        version="1.0.0",
        updated_at="2026-11-01T00:00:00.000Z",
    )
    newer = row(
        id="ID2",
        agent="claude-code",
        source_sha256=B64,
        version="1.1.0",
        updated_at="2026-11-02T00:00:00.000Z",
    )
    return older, newer


def test_state_when_agents_disagree_the_newest_updated_at_wins_and_a_note_is_kept() -> None:
    document, notes = doc(disagreeing())
    assert document["skills"]["slugify"] == {
        "agents": ["claude-code"],
        "sha256": B64,
        "version": "1.1.0",
    }
    assert len(notes) == 1 and "slugify" in notes[0] and "codex" in notes[0]


@pytest.mark.parametrize("order", list(itertools.permutations(range(3))))
def test_state_result_does_not_depend_on_the_order_of_the_rows(order: Any) -> None:
    older, newer = disagreeing()
    agree = row(
        id="ID3",
        agent="opencode",
        source_sha256=B64,
        version="1.1.0",
        updated_at="2026-11-02T00:00:00.000Z",
    )
    items = [older, newer, agree]
    document, notes = doc([items[i] for i in order])
    assert document["skills"]["slugify"]["agents"] == ["claude-code", "opencode"]
    assert len(notes) == 1


def test_state_equal_updated_at_is_broken_by_the_larger_row_id() -> None:
    a = row(id="ID1", agent="codex", source_sha256=A64, updated_at=STAMP)
    b = row(id="ID9", agent="claude-code", source_sha256=B64, updated_at=STAMP)
    assert doc([a, b])[0]["skills"]["slugify"]["sha256"] == B64


def test_state_updated_at_is_compared_as_time_not_as_text() -> None:
    seconds = row(id="ID1", agent="codex", source_sha256=A64, updated_at="2026-11-10T00:00:00Z")
    millis = row(
        id="ID2", agent="claude-code", source_sha256=B64, updated_at="2026-11-10T00:00:00.500Z"
    )
    assert doc([seconds, millis])[0]["skills"]["slugify"]["sha256"] == B64
    assert doc([millis, seconds])[0]["skills"]["slugify"]["sha256"] == B64


def test_state_documents_hold_no_paths_and_no_user_reference() -> None:
    text = encode_document(doc()[0]).decode()
    assert "/golden" not in text and "user_ref" not in text and "ur-" not in text


def test_state_install_state_keeps_the_notes() -> None:
    assert install_state_document([], ("one note",))["notes"] == ["one note"]


def test_state_sync_status_has_one_entry_per_marketplace_sorted() -> None:
    document: Any = sync_status_document(
        [
            SyncStatusInput("zeta", None, None, None, None),
            SyncStatusInput("acme", STAMP, "ok", "b" * 40, 360),
        ]
    )
    assert document == {
        "marketplaces": {
            "acme": {
                "current_sha": "b" * 40,
                "interval": 360,
                "last_ok_at": STAMP,
                "last_status": "ok",
            },
            "zeta": {
                "current_sha": None,
                "interval": None,
                "last_ok_at": None,
                "last_status": None,
            },
        },
        "schema": 1,
    }
    assert list(document["marketplaces"]) == ["acme", "zeta"]


def test_state_encoding_is_canonical_with_a_trailing_newline() -> None:
    assert encode_document({"b": 1, "a": "ü"}) == '{"a":"ü","b":1}\n'.encode()


# --- files on disk ------------------------------------------------------------------------------


def write_basic(files: Any) -> Any:
    return files.write(
        BASIC_ROWS, [SyncStatusInput("acme", STAMP, "ok", "b" * 40, 360)], native_skills
    )


def test_state_files_are_written_0600_in_a_0700_state_directory(tmp_path: Path) -> None:
    files = StateFiles(tmp_path / "yh")
    write_basic(files)
    assert stat.S_IMODE(files.state_dir.stat().st_mode) == 0o700
    for path in (files.installed_skills_path, files.install_state_path, files.sync_status_path):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.read_bytes().endswith(b"\n")
    assert files.state_dir == tmp_path / "yh" / "state"
    assert files.installed_skills_path.name == "installed-skills.json"
    assert (files.install_state_path.name, files.sync_status_path.name) == (
        "install-state.json",
        "sync-status.json",
    )


def test_state_files_tighten_an_existing_loose_state_directory(tmp_path: Path) -> None:
    home = tmp_path / "yh"
    (home / "state").mkdir(parents=True, mode=0o755)
    os.chmod(home / "state", 0o755)
    write_basic(StateFiles(home))
    assert stat.S_IMODE((home / "state").stat().st_mode) == 0o700


def test_state_files_refuse_a_symlinked_state_directory_and_write_nothing_through_it(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    home = tmp_path / "yh"
    home.mkdir()
    (home / "state").symlink_to(outside)
    with pytest.raises(InstallError) as caught:
        write_basic(StateFiles(home))
    assert caught.value.code == "E_PATH_ESCAPE" and list(outside.iterdir()) == []


def test_state_files_refuse_a_symlink_where_a_state_file_goes(tmp_path: Path) -> None:
    files = StateFiles(tmp_path / "yh")
    files.state_dir.mkdir(parents=True, mode=0o700)
    decoy = tmp_path / "decoy.json"
    decoy.write_text("keep")
    files.installed_skills_path.symlink_to(decoy)
    with pytest.raises(InstallError) as caught:
        write_basic(files)
    assert caught.value.code == "E_PATH_ESCAPE" and decoy.read_text() == "keep"


def test_state_files_refuse_a_pipe_where_a_state_file_goes_without_hanging(tmp_path: Path) -> None:
    files = StateFiles(tmp_path / "yh")
    files.state_dir.mkdir(parents=True, mode=0o700)
    os.mkfifo(files.install_state_path)
    with deadline(10), pytest.raises(InstallError) as caught:
        write_basic(files)
    assert caught.value.code == "E_PATH_ESCAPE"


def test_state_files_go_through_write_private_file_for_all_three_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []
    real = safeio.write_private_file

    def spy(path: Any, data: bytes) -> None:
        seen.append(Path(path).name)
        real(path, data)

    monkeypatch.setattr(state_file, "write_private_file", spy)
    write_basic(StateFiles(tmp_path / "yh"))
    assert sorted(seen) == ["install-state.json", "installed-skills.json", "sync-status.json"]


def test_state_files_a_failed_replace_keeps_the_old_bytes_and_leaves_no_temporary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = StateFiles(tmp_path / "yh")
    write_basic(files)
    before = files.installed_skills_path.read_bytes()

    def boom(src: Any, dst: Any) -> Any:
        raise OSError("replace failed")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", boom)
        with pytest.raises(OSError, match="replace failed"):
            files.write([], [], None)
    assert files.installed_skills_path.read_bytes() == before
    assert not [p for p in files.state_dir.iterdir() if p.name.endswith(".tmp")]


def test_state_files_write_is_idempotent(tmp_path: Path) -> None:
    files = StateFiles(tmp_path / "yh")
    write_basic(files)
    first = {p.name: p.read_bytes() for p in files.state_dir.iterdir()}
    write_basic(files)
    assert {p.name: p.read_bytes() for p in files.state_dir.iterdir()} == first


def test_state_files_report_the_notes_of_a_disagreement(tmp_path: Path) -> None:
    result = StateFiles(tmp_path / "yh").write(disagreeing(), [], None)
    assert len(result.notes) == 1


def test_state_files_a_missing_home_is_created_private(tmp_path: Path) -> None:
    home = tmp_path / "fresh" / "yh"
    StateFiles(home).write([], [], None)
    assert stat.S_IMODE(home.stat().st_mode) == 0o700


# --- the real telemetry hook reads what this module writes --------------------------------------


def run_hook(home: Any, skill: Any) -> list[dict[str, Any]]:
    telemetry = home / "telemetry"
    (telemetry / "spool").mkdir(parents=True, mode=0o700, exist_ok=True)
    identity = {
        "schema": 1,
        "user_ref": "ur-" + "0" * 32,
        "team": None,
        "endpoint": "http://127.0.0.1:4318",
        "enabled": True,
    }
    path = telemetry / "identity.json"
    path.write_text(json.dumps(identity))
    path.chmod(0o600)
    payload = {
        "hook_event_name": "PostToolUse",
        "tool_name": "Skill",
        "tool_input": {"skill": skill},
        "tool_response": {"success": True},
        "session_id": "sess-1",
    }
    assert hook.run(json.dumps(payload).encode(), str(home), environ={}, now_ms=NOW_MS) == 0
    lines = [
        json.loads(line)
        for spool in (telemetry / "spool").rglob("*")
        if spool.is_file()
        for line in spool.read_text().splitlines()
        if line
    ]
    return lines


@pytest.mark.parametrize(
    ("skill", "version", "sha"),
    [
        ("slugify", "1.2.0", A64),
        ("acme-tools:review", "2.0.0", B64),
        ("core-pr:pr-review", "1.4.0", NATIVE_SKILLS["pr-review"]),
    ],
)
def test_state_golden_round_trips_through_the_real_hook(
    tmp_path: Path, skill: Any, version: Any, sha: Any
) -> None:
    home = tmp_path / "yh"
    (home / "state").mkdir(parents=True, mode=0o700)
    target = home / "state" / "installed-skills.json"
    target.write_bytes((GOLDEN / "installed-skills_basic.json").read_bytes())
    target.chmod(0o600)
    (envelope,) = run_hook(home, skill)
    assert envelope["skill"] == skill
    assert (envelope["skill_version"], envelope["skill_sha256"]) == (version, sha)


def test_state_file_written_by_the_module_is_read_by_the_real_hook(tmp_path: Path) -> None:
    home = tmp_path / "yh"
    StateFiles(home).write(BASIC_ROWS, [], native_skills)
    (envelope,) = run_hook(home, "slugify")
    assert envelope["skill_sha256"] == A64 and envelope["skill_sha256"] != E64
    assert SCOPE.name not in json.dumps(envelope)


# --- fix round: the owner rule of yakiire's own directories (LENS-4) ---------------------------


class EuidSequence:
    """`os.geteuid`: the real id for `genuine` calls, a stranger's id after that."""

    def __init__(self, genuine: int) -> None:
        self.real = os.geteuid()
        self.genuine = genuine
        self.calls = 0

    def __call__(self) -> int:
        self.calls += 1
        return self.real if self.calls <= self.genuine else self.real + 1


@pytest.mark.parametrize("genuine", [0, 1])
def test_state_files_refuse_a_home_or_state_directory_owned_by_someone_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, genuine: int
) -> None:
    files = StateFiles(tmp_path / "yh")
    sequence = EuidSequence(genuine)
    with monkeypatch.context() as patch, pytest.raises(InstallError) as caught:
        patch.setattr(os, "geteuid", sequence)
        write_basic(files)
    assert caught.value.code == "E_PATH_ESCAPE" and sequence.calls == genuine + 1
    assert not files.installed_skills_path.exists()
    assert not files.install_state_path.exists() and not files.sync_status_path.exists()


def test_state_directory_check_refuses_an_existing_directory_of_another_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    existing = tmp_path / "d"
    existing.mkdir(mode=0o700)
    state_file.ensure_private_directory(existing)  # the same directory is fine for its owner
    with monkeypatch.context() as patch, pytest.raises(InstallError) as caught:
        patch.setattr(os, "geteuid", EuidSequence(0))
        state_file.ensure_private_directory(existing)
    assert caught.value.code == "E_PATH_ESCAPE"
