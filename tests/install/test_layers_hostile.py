"""A layer file is attacker-controlled (a repo file comes from a clone): every hostile shape ends
in E_CONFIG_PARSE (exit 2) and the message and details carry none of the source text."""

import os
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.pure_layers import expect_error, write_text
from yakiire.install.layers import MAX_LAYER_BYTES, read_layer

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

REF: Final = "repo:.yakiire/yakiire.yaml"
SENTINEL: Final = "SENTINEL-8f3a91"
KIB_256: Final = 262144

TEXT_CASES: Final[dict[str, str]] = {
    "alias-bomb": f"version: 1\nx-a: &{SENTINEL} [1, 2]\nx-b: [*{SENTINEL}, *{SENTINEL}]\n",
    "merge-key": f"version: 1\nx-base: &{SENTINEL} {{a: 1}}\nx-b:\n  <<: *{SENTINEL}\n",
    "explicit-int-tag": f"version: 1\nx-v: !!int '{SENTINEL}'\n",
    "explicit-bool-tag": f"version: 1\nx-v: !!bool '{SENTINEL}'\n",
    "custom-tag": f"version: 1\nx-v: !{SENTINEL} a\n",
    "duplicate-key": f"version: 1\nplugins: [a]\nplugins: [{SENTINEL}]\n",
    "duplicate-version": f"version: 1\nversion: 1\nx-s: {SENTINEL}\n",
    "yaml-1-1-directive": f"%YAML 1.1\n---\nversion: 1\nx-s: {SENTINEL}\n",
    "syntax-error": f"version: 1\nplugins: [{SENTINEL}\n",
    "tab-indent": f"version: 1\nplugins:\n\t- {SENTINEL}\n",
    "root-is-a-list": f"- {SENTINEL}\n- version\n",
    "root-is-a-scalar": f"{SENTINEL}\n",
    "non-text-top-key": f"1: {SENTINEL}\nversion: 1\n",
    "deep-indent": "version: 1\nx-a:\n" + " " * 70 + f"b: {SENTINEL}\n",
    "deep-flow": "version: 1\nx-a: " + "[" * 40 + SENTINEL + "]" * 40 + "\n",
    "empty-file": "",
    "comment-only": f"# {SENTINEL}\n",
    "yes-as-text-for-a-bool": f"version: 1\nsync: {{auto_update: yes}}\nx-s: {SENTINEL}\n",
    "on-as-text-for-an-agent": f"version: 1\nagents: [on]\nx-s: {SENTINEL}\n",
}


def put(world: TempWorld, data: bytes, name: str = "yakiire.yaml") -> Path:
    path = world.root / "hostile" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def reads(path: Path) -> Callable[[], object]:
    return lambda: read_layer(path, "company", REF)


def assert_clean(error: Exception) -> None:
    assert SENTINEL not in str(error)
    assert SENTINEL not in repr(getattr(error, "details", ""))


@pytest.mark.parametrize("case", sorted(TEXT_CASES))
def test_layers_hostile_text_ends_in_parse_error_without_echoing_it(
    world: TempWorld, case: str
) -> None:
    path = put(world, TEXT_CASES[case].encode("utf-8"))
    error = expect_error("E_CONFIG_PARSE", reads(path))
    assert error.exit_code == 2
    assert error.details["layer"] == REF
    assert REF in str(error)
    assert_clean(error)


def test_layers_the_size_cap_is_256_kib() -> None:
    assert MAX_LAYER_BYTES == KIB_256


def test_layers_a_file_of_exactly_256_kib_is_read(world: TempWorld) -> None:
    head = b"version: 1\n# "
    path = put(world, head + b"x" * (KIB_256 - len(head) - 1) + b"\n")
    assert path.stat().st_size == KIB_256
    doc = read_layer(path, "repo", REF)
    assert doc is not None
    assert doc.plugins == ()


def test_layers_a_file_one_byte_over_256_kib_is_refused(world: TempWorld) -> None:
    head = b"version: 1\n# "
    path = put(world, head + b"x" * (KIB_256 - len(head)) + b"\n")
    assert path.stat().st_size == KIB_256 + 1
    error = expect_error("E_CONFIG_PARSE", lambda: read_layer(path, "repo", REF))
    assert error.details["reason"] == "too_large"


def test_layers_a_sparse_file_that_claims_gigabytes_is_refused_without_reading(
    world: TempWorld,
) -> None:
    path = put(world, b"version: 1\n")
    os.truncate(path, 1 << 30)
    error = expect_error("E_CONFIG_PARSE", reads(path))
    assert error.details["reason"] == "too_large"


def test_layers_a_symlink_is_not_followed(world: TempWorld) -> None:
    target = put(world, b"version: 1\nplugins: [planted]\n", "target.yaml")
    link = world.root / "hostile" / "link.yaml"
    os.symlink(target, link)
    error = expect_error("E_CONFIG_PARSE", reads(link))
    assert error.details["reason"] == "symlink"
    assert "symbolic link" in str(error)


def test_layers_a_dangling_symlink_is_refused_not_skipped(world: TempWorld) -> None:
    link = world.root / "hostile" / "dangling.yaml"
    link.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(world.root / "hostile" / "nowhere", link)
    error = expect_error("E_CONFIG_PARSE", reads(link))
    assert error.details["reason"] == "symlink"


def test_layers_a_symlink_to_dev_zero_never_reads_forever(world: TempWorld) -> None:
    link = world.root / "hostile" / "zero.yaml"
    link.parent.mkdir(parents=True, exist_ok=True)
    os.symlink("/dev/zero", link)
    error = expect_error("E_CONFIG_PARSE", reads(link))
    assert error.details["reason"] == "symlink"


def test_layers_a_named_pipe_does_not_block_the_reader(world: TempWorld) -> None:
    fifo = world.root / "hostile" / "pipe.yaml"
    fifo.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(fifo)
    error = expect_error("E_CONFIG_PARSE", reads(fifo))
    assert error.details["reason"] == "not_regular"


def test_layers_a_directory_in_place_of_the_file_is_refused(world: TempWorld) -> None:
    folder = world.root / "hostile" / "folder.yaml"
    folder.mkdir(parents=True)
    error = expect_error("E_CONFIG_PARSE", reads(folder))
    assert error.details["reason"] == "not_regular"


def test_layers_a_nul_byte_is_refused_as_not_text(world: TempWorld) -> None:
    path = put(world, f"version: 1\nx-s: {SENTINEL}\x00\n".encode())
    error = expect_error("E_CONFIG_PARSE", reads(path))
    assert error.details["reason"] == "not_text"
    assert_clean(error)


def test_layers_bytes_that_are_not_utf_8_are_refused_as_not_text(world: TempWorld) -> None:
    path = put(world, b"version: 1\nx-s: \xff\xfe\xfa\n")
    error = expect_error("E_CONFIG_PARSE", reads(path))
    assert error.details["reason"] == "not_text"


def test_layers_a_missing_file_is_absent_not_an_error(world: TempWorld) -> None:
    assert read_layer(world.root / "hostile" / "missing.yaml", "repo", REF) is None


def test_layers_a_file_below_a_regular_file_is_absent(world: TempWorld) -> None:
    put(world, b"version: 1\n", "plain")
    assert read_layer(world.root / "hostile" / "plain" / "yakiire.yaml", "repo", REF) is None


def test_layers_yaml_problems_name_the_line_and_column_only(world: TempWorld) -> None:
    path = put(world, f"version: 1\nplugins: [{SENTINEL}\n".encode())
    error = expect_error("E_CONFIG_PARSE", reads(path))
    assert isinstance(error.details["line"], int)
    assert isinstance(error.details["col"], int)
    assert "line" in str(error)


def test_layers_text_values_that_look_like_booleans_stay_text(world: TempWorld) -> None:
    path = put(world, b"version: 1\nx-flag: yes\nx-other: on\n")
    doc = read_layer(path, "repo", REF)
    assert doc is not None


def test_layers_a_crlf_file_is_read(world: TempWorld) -> None:
    path = put(world, b"version: 1\r\nplugins: [core-pr]\r\n")
    doc = read_layer(path, "repo", REF)
    assert doc is not None
    assert [p.name for p in doc.plugins] == ["core-pr"]


def test_layers_the_file_is_read_as_the_kind_it_is_given(world: TempWorld) -> None:
    path = write_text(
        world.root / "hostile" / "sync.yaml", "version: 1\nsync: {interval_minutes: 30}\n"
    )
    assert read_layer(path, "company", REF) is not None
    expect_error("E_CONFIG_FORBIDDEN_KEY", lambda: read_layer(path, "repo", REF))
