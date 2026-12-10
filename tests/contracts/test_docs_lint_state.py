"""Three sentences about `lint check`, put to the command: the database file, `--home`, `--fail-on`.

Each is a sentence of the README (and, for the first two, of SECURITY.md) that a mutant could make
false while the rest of the suite stayed green, so each is a real run and a phrase that has to be
in its place:

- the database file that `--record` creates takes the mode the umask gives, and is not private by
  itself (the state folder is, and has mode 0700);
- the state folder is `--home`, else `$YAKIIRE_HOME`, else `~/.yakiire`, in that order;
- `--fail-on error` fails on any error finding at any tier, `--fail-on warn` on any warn or error
  finding, and the default `--fail-on blocking` on the gate, which is what differs from them at a
  tier above the default.
"""

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import Sandbox, skill_text
from tests.contracts.test_docs_scoped import LINT, README, SECURITY, Scoped, check, in_section
from yakiire.core.skillfmt.constants import TIERS

DB_NAME: Final = "yakiire.db"
UMASK_MODES: Final = {0o022: 0o644, 0o077: 0o600}
STATE_FOLDER_MODE: Final = 0o700
CLEAN: Final = 0
GATE_FAILED: Final = 1
NO_DESCRIPTION: Final = "---\nname: bad\n---\n# Bad\n"


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    created = Sandbox.create(tmp_path, monkeypatch)
    created.write({"demo/SKILL.md": skill_text("demo"), "bad/SKILL.md": NO_DESCRIPTION})
    return created


@contextmanager
def _umask(value: int) -> Iterator[None]:
    previous = os.umask(value)
    try:
        yield
    finally:
        os.umask(previous)


# --- the mode of the database file --------------------------------------------------------------


def test_the_database_file_takes_the_mode_the_umask_gives_and_the_folder_stays_private(
    box: Sandbox,
) -> None:
    modes: dict[int, int] = {}
    for mask in UMASK_MODES:
        state = box.home / f"state-{mask:04o}"
        with _umask(mask):
            ran = box.run("lint", "check", "demo", "--record", "--home", str(state))
        assert ran.exit_code == CLEAN, ran.stderr
        modes[mask] = stat.S_IMODE((state / DB_NAME).stat().st_mode)
        assert stat.S_IMODE(state.stat().st_mode) == STATE_FOLDER_MODE
    assert modes == UMASK_MODES
    assert len(set(modes.values())) == len(UMASK_MODES)


UMASK_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        README,
        LINT,
        "and the database file takes the mode your umask gives",
        "the mode of the database file",
    ),
    in_section(
        SECURITY,
        "What yakiire does with your data",
        "the database file takes the mode your umask gives",
        "the mode of the database file",
    ),
)


@pytest.mark.parametrize("claim", UMASK_CLAIMS, ids=lambda claim: claim.document)
def test_each_document_says_the_database_file_follows_the_umask(claim: Scoped) -> None:
    assert check((claim,)) == []


# --- where the state folder is ------------------------------------------------------------------


def _databases(box: Sandbox) -> list[str]:
    return sorted(path.parent.name for path in box.home.rglob(DB_NAME))


def test_the_state_folder_is_home_then_the_environment_then_the_default_folder(
    box: Sandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    from_option, from_environment = box.home / "from-option", box.home / "from-environment"
    monkeypatch.setenv("YAKIIRE_HOME", str(from_environment))
    assert (
        box.run("lint", "check", "demo", "--record", "--home", str(from_option)).exit_code == CLEAN
    )
    assert _databases(box) == ["from-option"]
    assert box.run("lint", "check", "demo", "--record").exit_code == CLEAN
    assert _databases(box) == ["from-environment", "from-option"]
    monkeypatch.delenv("YAKIIRE_HOME")
    assert box.run("lint", "check", "demo", "--record").exit_code == CLEAN
    assert _databases(box) == [".yakiire", "from-environment", "from-option"]


HOME_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        README,
        LINT,
        "(`--home`, else `$YAKIIRE_HOME`, else `~/.yakiire`;",
        "the order in which the state folder is looked for",
    ),
    in_section(
        SECURITY,
        "What yakiire does with your data",
        "(`--home`, `$YAKIIRE_HOME` or `~/.yakiire`;",
        "the order in which the state folder is looked for",
    ),
)


@pytest.mark.parametrize("claim", HOME_CLAIMS, ids=lambda claim: claim.document)
def test_each_document_names_the_state_folder_in_the_order_it_is_looked_for(claim: Scoped) -> None:
    assert check((claim,)) == []


# --- what --fail-on fails on --------------------------------------------------------------------


@pytest.mark.parametrize("tier", TIERS)
def test_fail_on_error_fails_on_an_error_finding_at_every_tier_and_not_on_a_warn(
    box: Sandbox, tier: str
) -> None:
    assert box.run("lint", "check", "bad", "--tier", tier, "--fail-on", "error").exit_code == (
        GATE_FAILED
    )
    assert box.run("lint", "check", "demo", "--tier", tier, "--fail-on", "error").exit_code == (
        CLEAN
    )


def test_fail_on_warn_fails_on_a_warn_that_does_not_block_and_the_default_does_not(
    box: Sandbox,
) -> None:
    assert box.run("lint", "check", "demo").exit_code == CLEAN
    assert box.run("lint", "check", "demo", "--fail-on", "warn").exit_code == GATE_FAILED


def test_above_the_default_tier_the_gate_fails_on_a_warn_that_fail_on_error_lets_through(
    box: Sandbox,
) -> None:
    assert box.run("lint", "check", "demo", "--tier", "core").exit_code == GATE_FAILED
    assert (
        box.run("lint", "check", "demo", "--tier", "core", "--fail-on", "error").exit_code == CLEAN
    )


FAIL_ON_CLAIM: Final = in_section(
    README,
    LINT,
    "`--fail-on error` fails on any error finding at any tier, `--fail-on warn` on any warn or "
    "error finding",
    "what --fail-on error and --fail-on warn fail on",
)


def test_the_readme_says_what_fail_on_error_and_warn_fail_on() -> None:
    assert check((FAIL_ON_CLAIM,)) == []
