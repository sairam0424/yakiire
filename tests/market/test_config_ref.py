"""load_config: the configuration from disk or from the BASE ref (U09b, S02 4.2, D-S02-8).

Oracles are literal: two small configurations that differ in one thing the assertions can name
(the marketplace name and `gates.core.eval.min_runs`), the 1 MiB limit of `limits.max_config_bytes`
and the exit code 2 of `ConfigError`. The market-min fixture is read through the same call and
compared with what `parse_config` makes of the same text (the strict reader has its own file).

Mutation check: each of these turns the named tests red. Reading the disk even when a ref is
given (`test_a_ref_reads_the_base_and_ignores_a_weakened_file_on_disk`), dropping `O_NOFOLLOW`
(`test_a_link_in_place_of_the_file_is_refused` and the dangling twin), raising the cap from 1 MiB
to 2 MiB (`test_a_file_one_byte_over_the_limit_is_refused_and_one_at_the_limit_is_read`, whose
message is the reader's own, and the `max_bytes` assertions of the ref tests), and swallowing a
failed show into the defaults (`test_a_failed_show_is_a_config_error_that_names_no_ref`).
"""

import os
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakegit import FakeGit
from yakiire.core.errors import ConfigError
from yakiire.market.config import parse_config
from yakiire.market.config_load import load_config
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.errors import exit_code_of
from yakiire.market.git_port import (
    ArchiveCaps,
    ArchiveResult,
    DiffEntry,
    Identity,
    TreeEntry,
    TreeFile,
)

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

FILE_NAME: Final = "yakiire.market.yaml"
SCHEMA_LINE: Final = "schema: yakiire.market.config/1\n"
ONE_MIB: Final = 1024 * 1024
BASE_NAME: Final = "base-market"
DISK_NAME: Final = "disk-market"
WEAKENED_RUNS: Final = 1
EXIT_CODE_OF_A_CONFIG_ERROR: Final = 2
MIN_FIXTURE: Final = Path(__file__).parent / "fixtures" / "market-min"
BASE_CONFIG: Final = SCHEMA_LINE + f"marketplace:\n  name: {BASE_NAME}\n"
WEAKENED_CONFIG: Final = (
    SCHEMA_LINE
    + f"marketplace:\n  name: {DISK_NAME}\n"
    + f"gates:\n  core:\n    eval:\n      min_runs: {WEAKENED_RUNS}\n"
)
FAKE_BASE: Final = "base"


def write_config(root: Path, data: bytes) -> Path:
    path = root / FILE_NAME
    path.write_bytes(data)
    return path


def padded_config(size: int) -> bytes:
    """A valid configuration of exactly `size` bytes: the schema line, then comment lines."""
    head = SCHEMA_LINE.encode("ascii")
    padding = size - len(head)
    full, rest = divmod(padding, 1000)
    body = (b"#" + b"x" * 998 + b"\n") * full + b"\n" * rest
    return head + body


class RecordingGit:
    """A `GitRunner` that forwards `show` to a `FakeGit` and remembers each call.

    Every other operation is out of the way: `load_config` has to use `show` and nothing else.
    """

    def __init__(self, inner: FakeGit) -> None:
        self._inner = inner
        self.shows: list[tuple[str, str, int]] = []

    def show(self, ref: str, path: str, *, max_bytes: int) -> bytes:
        self.shows.append((ref, path, max_bytes))
        return self._inner.show(ref, path, max_bytes=max_bytes)

    def rev_parse(self, ref: str) -> str:
        raise AssertionError("load_config must only call show")

    def ls_tree(self, ref: str, *, subpath: str | None = None) -> tuple[TreeEntry, ...]:
        raise AssertionError("load_config must only call show")

    def diff_name_status(self, base: str, head: str) -> tuple[DiffEntry, ...]:
        raise AssertionError("load_config must only call show")

    def archive_to(self, ref: str, subpath: str, dest: Path, caps: ArchiveCaps) -> ArchiveResult:
        raise AssertionError("load_config must only call show")

    def tag_commit(self, name: str) -> str | None:
        raise AssertionError("load_config must only call show")

    def create_tag(self, name: str, commit: str) -> None:
        raise AssertionError("load_config must only call show")

    def hash_object(self, data: bytes) -> str:
        raise AssertionError("load_config must only call show")

    def write_tree(self, files: Mapping[str, TreeFile], *, base_tree: str | None = None) -> str:
        raise AssertionError("load_config must only call show")

    def commit_tree(
        self,
        tree: str,
        parents: Sequence[str],
        message: str,
        *,
        identity: Identity,
        when: datetime,
    ) -> str:
        raise AssertionError("load_config must only call show")


def recording_git(files: dict[str, bytes], *, ref: str = FAKE_BASE) -> RecordingGit:
    return RecordingGit(FakeGit.with_commits({ref: files}))


def refusal_text(call: Callable[[], object]) -> str:
    """The text of the ConfigError a call raises; fails when it raises something else."""
    with pytest.raises(ConfigError) as caught:
        call()
    return str(caught.value)


# -- the disk read ---------------------------------------------------------------------------


def test_disk_read_of_the_market_min_config_equals_the_strict_reader_on_its_text() -> None:
    text = (MIN_FIXTURE / FILE_NAME).read_text(encoding="utf-8")

    loaded = load_config(MIN_FIXTURE)

    assert isinstance(loaded, MarketConfig)
    assert loaded == parse_config(text)
    assert loaded.marketplace.name == "acme-skills"


def test_disk_read_takes_the_defaults_for_a_key_the_file_leaves_out(tmp_path: Path) -> None:
    write_config(tmp_path, BASE_CONFIG.encode("utf-8"))

    loaded = load_config(tmp_path)

    assert loaded.marketplace.name == BASE_NAME
    assert loaded.gates == DEFAULT_CONFIG.gates
    assert loaded.limits == DEFAULT_CONFIG.limits


def test_a_missing_file_is_a_config_error_that_says_so(tmp_path: Path) -> None:
    message = refusal_text(lambda: load_config(tmp_path))

    assert message == f"no {FILE_NAME}"


def test_a_missing_root_folder_is_a_config_error(tmp_path: Path) -> None:
    message = refusal_text(lambda: load_config(tmp_path / "nowhere"))

    assert message == f"no {FILE_NAME}"


def test_a_folder_in_place_of_the_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / FILE_NAME).mkdir()

    message = refusal_text(lambda: load_config(tmp_path))

    assert message == f"{FILE_NAME}: is not a regular file"


def test_a_link_in_place_of_the_file_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "elsewhere.yaml"
    real.write_bytes(BASE_CONFIG.encode("utf-8"))
    root = tmp_path / "market"
    root.mkdir()
    (root / FILE_NAME).symlink_to(real)

    message = refusal_text(lambda: load_config(root))

    assert message == f"{FILE_NAME}: cannot be opened as a plain file"


def test_a_dangling_link_is_refused_as_a_link_and_not_as_missing(tmp_path: Path) -> None:
    (tmp_path / FILE_NAME).symlink_to(tmp_path / "gone.yaml")

    message = refusal_text(lambda: load_config(tmp_path))

    assert message == f"{FILE_NAME}: cannot be opened as a plain file"


def test_a_link_in_the_root_path_itself_is_followed(tmp_path: Path) -> None:
    real_root = tmp_path / "real"
    real_root.mkdir()
    write_config(real_root, BASE_CONFIG.encode("utf-8"))
    linked_root = tmp_path / "linked"
    linked_root.symlink_to(real_root, target_is_directory=True)

    assert load_config(linked_root).marketplace.name == BASE_NAME


def test_a_named_pipe_is_refused_without_waiting_for_a_writer(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / FILE_NAME)

    message = refusal_text(lambda: load_config(tmp_path))

    assert message == f"{FILE_NAME}: is not a regular file"


def test_a_file_one_byte_over_the_limit_is_refused_and_one_at_the_limit_is_read(
    tmp_path: Path,
) -> None:
    write_config(tmp_path, padded_config(ONE_MIB))
    assert load_config(tmp_path).schema == DEFAULT_CONFIG.schema

    write_config(tmp_path, padded_config(ONE_MIB + 1))
    message = refusal_text(lambda: load_config(tmp_path))

    assert message == f"{FILE_NAME}: is longer than {ONE_MIB} bytes"


def test_text_that_is_not_utf8_is_refused_without_echoing_a_byte(tmp_path: Path) -> None:
    write_config(tmp_path, SCHEMA_LINE.encode("utf-8") + b"# \xff\xfe\n")

    message = refusal_text(lambda: load_config(tmp_path))

    assert message == f"{FILE_NAME}: is not valid UTF-8"


def test_text_the_strict_reader_refuses_stays_a_config_error_of_the_same_file(
    tmp_path: Path,
) -> None:
    write_config(tmp_path, b"marketplace: {name: acme-skills}\n")

    message = refusal_text(lambda: load_config(tmp_path))

    assert message == f"{FILE_NAME}: schema is missing"


# -- the read at a base ref --------------------------------------------------------------------


def test_a_ref_reads_the_base_and_ignores_a_weakened_file_on_disk(tmp_path: Path) -> None:
    write_config(tmp_path, WEAKENED_CONFIG.encode("utf-8"))
    git = recording_git({FILE_NAME: BASE_CONFIG.encode("utf-8")})

    from_disk = load_config(tmp_path)
    from_base = load_config(tmp_path, ref=FAKE_BASE, git=git)

    assert from_disk.marketplace.name == DISK_NAME
    assert from_disk.gates.core.eval.min_runs == WEAKENED_RUNS
    assert from_base.marketplace.name == BASE_NAME
    assert from_base.gates.core.eval.min_runs == DEFAULT_CONFIG.gates.core.eval.min_runs
    assert from_base.gates.core.eval.min_runs != WEAKENED_RUNS


def test_a_ref_read_does_not_need_a_file_on_disk(tmp_path: Path) -> None:
    git = recording_git({FILE_NAME: BASE_CONFIG.encode("utf-8")})

    assert not (tmp_path / FILE_NAME).exists()
    assert load_config(tmp_path, ref=FAKE_BASE, git=git).marketplace.name == BASE_NAME


def test_the_ref_read_asks_for_the_one_file_with_the_one_mebibyte_limit(tmp_path: Path) -> None:
    git = recording_git({FILE_NAME: BASE_CONFIG.encode("utf-8")})

    load_config(tmp_path, ref=FAKE_BASE, git=git)

    assert git.shows == [(FAKE_BASE, FILE_NAME, ONE_MIB)]


def test_without_a_ref_git_is_never_called(tmp_path: Path) -> None:
    write_config(tmp_path, BASE_CONFIG.encode("utf-8"))
    git = recording_git({FILE_NAME: WEAKENED_CONFIG.encode("utf-8")})

    loaded = load_config(tmp_path, git=git)

    assert loaded.marketplace.name == BASE_NAME
    assert git.shows == []


def test_a_ref_without_a_git_runner_is_a_config_error(tmp_path: Path) -> None:
    write_config(tmp_path, BASE_CONFIG.encode("utf-8"))

    message = refusal_text(lambda: load_config(tmp_path, ref=FAKE_BASE))

    assert message == f"{FILE_NAME}: a base ref needs a git runner"


def test_a_failed_show_is_a_config_error_that_names_no_ref(tmp_path: Path) -> None:
    secret_ref = "branch-with-a-private-name"
    git = recording_git({"README.md": b"no config here\n"}, ref=secret_ref)
    write_config(tmp_path, BASE_CONFIG.encode("utf-8"))

    message = refusal_text(lambda: load_config(tmp_path, ref=secret_ref, git=git))

    assert message == f"{FILE_NAME}: cannot be read at the base ref (git show failed (exit 128))"
    assert secret_ref not in message


def test_an_unknown_ref_is_a_config_error_and_does_not_fall_back_to_disk(tmp_path: Path) -> None:
    write_config(tmp_path, BASE_CONFIG.encode("utf-8"))
    git = recording_git({FILE_NAME: BASE_CONFIG.encode("utf-8")})

    message = refusal_text(lambda: load_config(tmp_path, ref="no-such-ref", git=git))

    assert message.startswith(f"{FILE_NAME}: cannot be read at the base ref")
    assert "no-such-ref" not in message


def test_a_refused_ref_is_a_config_error_and_the_text_holds_no_ref(tmp_path: Path) -> None:
    git = recording_git({FILE_NAME: BASE_CONFIG.encode("utf-8")})

    message = refusal_text(lambda: load_config(tmp_path, ref="--upload-pack=x", git=git))

    assert message == f"{FILE_NAME}: cannot be read at the base ref (ref refused)"
    assert "upload-pack" not in message


def test_a_file_over_the_limit_at_the_ref_is_a_config_error(tmp_path: Path) -> None:
    git = recording_git({FILE_NAME: padded_config(ONE_MIB + 1)})

    message = refusal_text(lambda: load_config(tmp_path, ref=FAKE_BASE, git=git))

    assert message.startswith(f"{FILE_NAME}: cannot be read at the base ref")
    assert git.shows == [(FAKE_BASE, FILE_NAME, ONE_MIB)]


def test_a_file_at_the_limit_at_the_ref_is_read(tmp_path: Path) -> None:
    git = recording_git({FILE_NAME: padded_config(ONE_MIB)})

    assert load_config(tmp_path, ref=FAKE_BASE, git=git).schema == DEFAULT_CONFIG.schema


def test_a_runner_that_hands_back_more_than_it_was_allowed_is_refused(tmp_path: Path) -> None:
    class Overfull(RecordingGit):
        def show(self, ref: str, path: str, *, max_bytes: int) -> bytes:
            return padded_config(max_bytes + 1)

    git = Overfull(FakeGit.with_commits({FAKE_BASE: {FILE_NAME: b""}}))

    message = refusal_text(lambda: load_config(tmp_path, ref=FAKE_BASE, git=git))

    assert message == f"{FILE_NAME}: is longer than {ONE_MIB} bytes"


def test_a_ref_text_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    git = recording_git({FILE_NAME: SCHEMA_LINE.encode("utf-8") + b"# \xff\n"})

    message = refusal_text(lambda: load_config(tmp_path, ref=FAKE_BASE, git=git))

    assert message == f"{FILE_NAME}: is not valid UTF-8"


def test_a_ref_text_the_strict_reader_refuses_is_a_config_error(tmp_path: Path) -> None:
    git = recording_git({FILE_NAME: b"schema: wrong/9\n"})

    message = refusal_text(lambda: load_config(tmp_path, ref=FAKE_BASE, git=git))

    assert message.startswith(f"{FILE_NAME}: schema")


# -- what every refusal has in common ----------------------------------------------------------


def test_every_refusal_exits_2_and_names_neither_the_caller_folder_nor_the_home_folder(
    tmp_path: Path,
) -> None:
    link_root = tmp_path / "link-root"
    link_root.mkdir()
    (link_root / FILE_NAME).symlink_to(tmp_path / "gone.yaml")
    folder_root = tmp_path / "folder-root"
    folder_root.mkdir()
    (folder_root / FILE_NAME).mkdir()
    big_root = tmp_path / "big-root"
    big_root.mkdir()
    write_config(big_root, padded_config(ONE_MIB + 1))
    git = recording_git({"README.md": b"x\n"})
    calls: list[Callable[[], object]] = [
        lambda: load_config(tmp_path / "missing-root"),
        lambda: load_config(link_root),
        lambda: load_config(folder_root),
        lambda: load_config(big_root),
        lambda: load_config(tmp_path, ref=FAKE_BASE),
        lambda: load_config(tmp_path, ref=FAKE_BASE, git=git),
    ]
    home = str(Path.home())

    for call in calls:
        with pytest.raises(ConfigError) as caught:
            call()
        text = str(caught.value)
        assert exit_code_of(caught.value) == EXIT_CODE_OF_A_CONFIG_ERROR
        assert str(tmp_path) not in text
        assert home not in text
        assert text.startswith((f"no {FILE_NAME}", f"{FILE_NAME}:"))
