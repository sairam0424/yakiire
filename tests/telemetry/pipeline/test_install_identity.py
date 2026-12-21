"""S05 pipeline M2, unit U16a: `read_install_identity`, the third reader of identity.json (D16).

Every expected value is typed next to its case from the rule of the unit: an identity comes back
only for an enabled file (`enabled` is the JSON value true) that holds a non-empty string user
reference, and every other case, whatever is wrong with the file, is None with nothing raised and
nothing printed. Files are written under `tmp_path` (the unit's own base temporary folder), nothing
is mocked and no guard module is imported.
"""

from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path

import pytest

from yakiire.telemetry.rollup import MAX_IDENTITY_BYTES, InstallIdentity, read_install_identity

IDENTITY = "identity.json"
USER_REF = "u-7f3a9c2e41b8"
MARKER = "SECRET-MARKER-5521"  # text that must never come back out of a refusal


def write_identity(folder: Path, body: object) -> Path:
    """Write `body` as JSON (or raw bytes) into `<folder>/identity.json` and return the path."""
    path = folder / IDENTITY
    if isinstance(body, bytes):
        path.write_bytes(body)
    else:
        path.write_text(json.dumps(body), encoding="utf-8")
    return path


def assign(target: object, name: str, value: object) -> None:
    """An attribute assignment the type checker cannot see, to reach the frozen-instance error."""
    setattr(target, name, value)


def padded(document: dict[str, object], size: int) -> bytes:
    """`document` as JSON followed by spaces so that the file is exactly `size` bytes long."""
    raw = json.dumps(document).encode("utf-8")
    assert len(raw) <= size
    return raw + b" " * (size - len(raw))


# --- an identity comes back --------------------------------------------------------------------


def test_an_enabled_identity_with_a_team_is_returned(tmp_path: Path) -> None:
    write_identity(tmp_path, {"enabled": True, "user_ref": USER_REF, "team": "platform"})
    assert read_install_identity(tmp_path) == InstallIdentity(user_ref=USER_REF, team="platform")


def test_a_utf8_byte_order_mark_is_accepted_as_the_hook_accepts_it(tmp_path: Path) -> None:
    body = b'\xef\xbb\xbf{"enabled": true, "user_ref": "u-1"}'
    write_identity(tmp_path, body)
    assert read_install_identity(tmp_path) == InstallIdentity(user_ref="u-1", team=None)


def test_an_enabled_identity_without_a_team_has_no_team(tmp_path: Path) -> None:
    write_identity(tmp_path, {"enabled": True, "user_ref": USER_REF})
    assert read_install_identity(tmp_path) == InstallIdentity(user_ref=USER_REF, team=None)


@pytest.mark.parametrize("team", [None, "", 7, 1.5, True, ["platform"], {"name": "platform"}])
def test_a_team_that_is_not_a_non_empty_string_is_dropped_but_the_identity_stays(
    tmp_path: Path, team: object
) -> None:
    write_identity(tmp_path, {"enabled": True, "user_ref": USER_REF, "team": team})
    assert read_install_identity(tmp_path) == InstallIdentity(user_ref=USER_REF, team=None)


def test_unknown_keys_are_ignored(tmp_path: Path) -> None:
    write_identity(tmp_path, {"enabled": True, "user_ref": USER_REF, "created": "2026-11-01"})
    assert read_install_identity(tmp_path) == InstallIdentity(user_ref=USER_REF, team=None)


def test_a_file_of_exactly_the_cap_is_still_read(tmp_path: Path) -> None:
    body = padded({"enabled": True, "user_ref": USER_REF}, MAX_IDENTITY_BYTES)
    path = write_identity(tmp_path, body)
    assert path.stat().st_size == 64 * 1024
    assert read_install_identity(tmp_path) == InstallIdentity(user_ref=USER_REF, team=None)


# --- the enabled flag --------------------------------------------------------------------------


def test_enabled_false_is_none(tmp_path: Path) -> None:
    write_identity(tmp_path, {"enabled": False, "user_ref": USER_REF})
    assert read_install_identity(tmp_path) is None


def test_a_missing_enabled_is_none(tmp_path: Path) -> None:
    write_identity(tmp_path, {"user_ref": USER_REF})
    assert read_install_identity(tmp_path) is None


@pytest.mark.parametrize(
    "enabled", ["true", "True", "yes", "1", 1, 1.0, None, [], [True], {}, {"on": True}]
)
def test_enabled_that_is_not_the_json_value_true_is_none(tmp_path: Path, enabled: object) -> None:
    write_identity(tmp_path, {"enabled": enabled, "user_ref": USER_REF})
    assert read_install_identity(tmp_path) is None


# --- the user reference ------------------------------------------------------------------------


def test_an_empty_user_ref_is_none(tmp_path: Path) -> None:
    write_identity(tmp_path, {"enabled": True, "user_ref": ""})
    assert read_install_identity(tmp_path) is None


def test_a_missing_user_ref_is_none(tmp_path: Path) -> None:
    write_identity(tmp_path, {"enabled": True})
    assert read_install_identity(tmp_path) is None


@pytest.mark.parametrize("user_ref", [None, 0, 12345, 1.5, True, False, ["u"], {"id": "u"}])
def test_a_user_ref_that_is_not_a_string_is_none(tmp_path: Path, user_ref: object) -> None:
    write_identity(tmp_path, {"enabled": True, "user_ref": user_ref})
    assert read_install_identity(tmp_path) is None


# --- the file itself ---------------------------------------------------------------------------


def test_a_missing_file_is_none(tmp_path: Path) -> None:
    assert read_install_identity(tmp_path) is None


def test_a_missing_folder_is_none(tmp_path: Path) -> None:
    assert read_install_identity(tmp_path / "no-such-folder") is None


def test_a_folder_given_where_the_telemetry_folder_should_be_a_file_is_none(
    tmp_path: Path,
) -> None:
    (tmp_path / "telemetry").write_text("not a folder", encoding="utf-8")
    assert read_install_identity(tmp_path / "telemetry") is None


def test_a_name_too_long_for_the_system_is_none(tmp_path: Path) -> None:
    assert read_install_identity(tmp_path / ("x" * 400)) is None


def test_a_path_with_an_embedded_null_is_none(tmp_path: Path) -> None:
    assert read_install_identity(tmp_path / "a\x00b") is None


def test_a_symbolic_link_is_never_followed(tmp_path: Path) -> None:
    target_folder = tmp_path / "elsewhere"
    target_folder.mkdir()
    write_identity(target_folder, {"enabled": True, "user_ref": USER_REF})
    linked = tmp_path / "telemetry"
    linked.mkdir()
    (linked / IDENTITY).symlink_to(target_folder / IDENTITY)
    # control: the very same file read directly is an identity, so the None below is the link
    assert read_install_identity(target_folder) == InstallIdentity(user_ref=USER_REF, team=None)
    assert read_install_identity(linked) is None


def test_a_dangling_symbolic_link_is_none(tmp_path: Path) -> None:
    (tmp_path / IDENTITY).symlink_to(tmp_path / "gone.json")
    assert read_install_identity(tmp_path) is None


def test_a_folder_named_identity_json_is_none(tmp_path: Path) -> None:
    (tmp_path / IDENTITY).mkdir()
    assert read_install_identity(tmp_path) is None


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes on this platform")
def test_a_named_pipe_is_none_and_does_not_block(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / IDENTITY)
    assert read_install_identity(tmp_path) is None


def test_a_file_one_byte_over_the_cap_is_none(tmp_path: Path) -> None:
    # valid, enabled JSON padded past the cap: only the size explains the refusal
    body = padded({"enabled": True, "user_ref": USER_REF}, MAX_IDENTITY_BYTES + 1)
    path = write_identity(tmp_path, body)
    assert path.stat().st_size == 64 * 1024 + 1
    assert read_install_identity(tmp_path) is None


def test_a_much_larger_file_is_none(tmp_path: Path) -> None:
    write_identity(tmp_path, padded({"enabled": True, "user_ref": USER_REF}, 1024 * 1024))
    assert read_install_identity(tmp_path) is None


# --- the content -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"{",
        b'{"enabled": true, "user_ref": ',
        b"not json at all",
        b'{"enabled": true, "user_ref": "u"} trailing',
        b"\xff\xfe\x00\x00",
    ],
)
def test_bad_json_is_none(tmp_path: Path, raw: bytes) -> None:
    write_identity(tmp_path, raw)
    assert read_install_identity(tmp_path) is None


@pytest.mark.parametrize("document", [[], [{"enabled": True, "user_ref": "u"}], "text", 7, None])
def test_json_that_is_not_an_object_is_none(tmp_path: Path, document: object) -> None:
    write_identity(tmp_path, document)
    assert read_install_identity(tmp_path) is None


def test_json_nested_far_too_deep_is_none(tmp_path: Path) -> None:
    depth = 30_000
    write_identity(tmp_path, b"[" * depth + b"]" * depth)
    assert read_install_identity(tmp_path) is None


# --- the value and what a refusal says ---------------------------------------------------------


def test_the_repr_hides_the_user_ref_and_shows_the_team() -> None:
    identity = InstallIdentity(user_ref=MARKER, team="platform")
    assert MARKER not in repr(identity)
    assert MARKER not in str(identity)
    assert "platform" in repr(identity)


def test_the_value_is_frozen_and_compares_by_content() -> None:
    identity = InstallIdentity(user_ref=USER_REF, team=None)
    with pytest.raises(dataclasses.FrozenInstanceError):
        assign(identity, "team", "platform")
    assert identity == InstallIdentity(user_ref=USER_REF)
    assert identity != InstallIdentity(user_ref="other")


@pytest.mark.parametrize(
    "document",
    [
        {"enabled": False, "user_ref": MARKER},
        {"enabled": "true", "user_ref": MARKER},
        {"enabled": True, "user_ref": ""},
        {"enabled": True, "user_ref": 1, "team": MARKER},
        [MARKER],
    ],
)
def test_a_refusal_prints_nothing_and_raises_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], document: object
) -> None:
    write_identity(tmp_path, document)
    assert read_install_identity(tmp_path) is None
    seen = capsys.readouterr()
    assert (seen.out, seen.err) == ("", "")


def test_a_refused_file_with_content_leaves_no_text_anywhere(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_identity(tmp_path, f'{{"enabled": true, "user_ref": "{MARKER}", broken'.encode())
    assert read_install_identity(tmp_path) is None
    seen = capsys.readouterr()
    assert MARKER not in seen.out + seen.err
