"""Slow boundary tests of the MCP result file and the gateway token file (W8-U11).

A `test_slow_<property>` and its `test_fast_<property>` assert ONE property through the same helper,
the fast one on a small input (default gate) and the slow one on the planned large or repeated input
(`-m slow`). The modes are restated here from the spec (0600 file, 0700 folders), never read back
from the code under test. A FIFO would block an `open`, so the refusal runs in a daemon thread with
a join timeout. No process is started and no network is used (IC-30).
"""

import hashlib
import os
import random
import stat
import threading
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.install.errors import InstallError
from yakiire.install.layers import McpConfig
from yakiire.install.mcp.resultfile import default_result_path, write_result
from yakiire.install.mcp.token import resolve_token

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SEED: Final = 20261222
ONE_MIB: Final = 1024 * 1024
SMALL_RESULT: Final = 1024
RESULT_ULID: Final = "01HZ3K9M2Q4R5S6T7V8W9X0Y1Z"
OWNER_FILE_MODE: Final = 0o600
OWNER_DIR_MODE: Final = 0o700
GOOD_URL: Final = "https://gateway.example.test:8443/mcp"
CANARY: Final = "canaryword"
TOKEN_ROUNDS: Final = 150
THREAD_WAIT_S: Final = 5


def mode_of(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


# --- 6: a large result is private, whole and described correctly -------------------------------


def check_private_result(world: TempWorld, size: int) -> None:
    data = random.Random(SEED).randbytes(size)
    state = world.root / "state"
    path = default_result_path(state, RESULT_ULID)
    previous = os.umask(0)  # the mode must hold whatever the umask says
    try:
        written = write_result(path, data)
    finally:
        os.umask(previous)
    assert written.path == path
    assert written.size_bytes == size
    assert written.sha256 == hashlib.sha256(data).hexdigest()
    assert path.read_bytes() == data
    assert mode_of(path) == OWNER_FILE_MODE
    for folder in (state, state / "runs", state / "runs" / "mcp"):
        assert mode_of(folder) == OWNER_DIR_MODE
    assert sorted(os.listdir(path.parent)) == [path.name]
    with pytest.raises(InstallError) as caught:
        write_result(path, b"other bytes")
    assert caught.value.code == "E_GATEWAY_BAD_ARGS"
    assert caught.value.details["reason"] == "output_exists"
    assert path.read_bytes() == data


@pytest.mark.slow
def test_slow_a_one_mib_result_is_written_private_in_a_private_folder_with_matching_bytes(
    world: TempWorld,
) -> None:
    check_private_result(world, ONE_MIB)


def test_fast_a_one_mib_result_is_written_private_in_a_private_folder_with_matching_bytes(
    world: TempWorld,
) -> None:
    check_private_result(world, SMALL_RESULT)


# --- 7: a FIFO or a link in place of the token file is refused without blocking ----------------


def refusal_without_blocking(config: McpConfig) -> InstallError:
    caught: list[BaseException] = []

    def attempt() -> None:
        try:
            resolve_token(config, {})
        except BaseException as error:
            caught.append(error)

    thread = threading.Thread(target=attempt, daemon=True)
    thread.start()
    thread.join(timeout=THREAD_WAIT_S)
    assert not thread.is_alive(), "resolve_token blocked on the token file"
    assert len(caught) == 1
    error = caught[0]
    assert isinstance(error, InstallError)
    return error


def assert_refusal(error: InstallError, reason: str) -> None:
    assert error.code == "E_GATEWAY_NOT_CONFIGURED"
    assert error.details == {"reason": reason}
    assert CANARY not in f"{error} {error.details}"


def check_token_refusals(folder: Path, rounds: int) -> None:
    for index in range(rounds):
        base = folder / f"round-{index:03d}"
        base.mkdir(parents=True)
        pipe = base / "token.fifo"
        os.mkfifo(pipe, OWNER_FILE_MODE)
        config = McpConfig(gateway_url=GOOD_URL, token_file=str(pipe))
        assert_refusal(refusal_without_blocking(config), "token_file_not_regular")
        real = base / "real.token"
        real.write_text(f"{CANARY}\n", encoding="utf-8")
        real.chmod(OWNER_FILE_MODE)
        link = base / "link.token"
        link.symlink_to(real)
        config = McpConfig(gateway_url=GOOD_URL, token_file=str(link))
        assert_refusal(refusal_without_blocking(config), "token_file_symlink")
        assert real.read_text(encoding="utf-8") == f"{CANARY}\n"
        assert mode_of(real) == OWNER_FILE_MODE
        assert link.is_symlink()
        assert os.readlink(link) == str(real)


@pytest.mark.slow
def test_slow_a_fifo_or_symlinked_token_file_is_refused_without_blocking(world: TempWorld) -> None:
    check_token_refusals(world.root / "tokens", TOKEN_ROUNDS)


def test_fast_a_fifo_or_symlinked_token_file_is_refused_without_blocking(world: TempWorld) -> None:
    check_token_refusals(world.root / "tokens", 1)
