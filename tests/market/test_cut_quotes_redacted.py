"""A market command redacts a value before a message cuts it short.

A check or a file reader quotes at most 40 characters of a value, and what is left of a token after
such a cut is no longer recognised by any rule. So the whole value is redacted first. No eight
characters of a token may show, and a name that looks like one is not written by `market retire`.
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner

from tests.market.support import fixtures, injections, prworld
from tests.market.test_ci_output_redaction import CI_VARIABLES, CONFIG, TOKEN, _manifest, _run_ci
from tests.market.test_cli_moves import AUTHOR, EMAIL, _checkout, _run
from yakiire.market.area import parse_area
from yakiire.market.config import parse_config
from yakiire.market.errors import ConfigError, SignalsFileError
from yakiire.market.signals import parse_gate_evidence
from yakiire.marketcli import ports
from yakiire.marketcli.app import market_app

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]

# 20 characters and a space: a cut to 40 falls inside the token
CUT: Final = f"{'x' * 20} {TOKEN}"
# a token that is also a valid plugin name, longer than the 40 characters that are quoted
NAME_TOKEN: Final = "sk-" + "proj-" + "".join(("q7zk2l-m9xc4v", "-b8nn1r-t6yw3h", "-j5pd0f-g2ks7q"))
# the same after a filler: the cut to 40 leaves too few characters for any rule to know them
CUT_NAME: Final = f"{'x' * 14}-{NAME_TOKEN}"
# one control character before the token, or inside it
BESIDE: Final = f"a\x01{TOKEN}"
INSIDE: Final = f"{TOKEN[:10]}\x01{TOKEN[10:]}"
AREA: Final = "plugins/domain/data/AREA.yaml"
PASS_SIGNALS: Final = injections.MIN_ROOT / "signals" / "data-analyst-pass.json"


def _with_key(path: str, key: str) -> dict[str, bytes]:
    text = (injections.CLEAN_ROOT / path).read_text(encoding="utf-8")
    return {path: f"{text}\n{json.dumps(key)}: 1\n".encode()}


CASES: Final[dict[str, tuple[str, dict[str, bytes]]]] = {
    "name": (TOKEN, _manifest(name=CUT)),
    "version": (TOKEN, _manifest(version=CUT)),
    "top-level-key": (TOKEN, _manifest(**{CUT: 1})),
    "experimental-key": (TOKEN, _manifest(experimental={CUT: 1})),
    "evals-path": (TOKEN, _manifest(experimental={"evals": CUT})),
    "dependency": (TOKEN, _manifest(dependencies=[CUT])),
    "dependency-range": (TOKEN, _manifest(dependencies=[{"name": "pr-tools", "version": CUT}])),
    "dependency-cycle": (TOKEN, _manifest(name=CUT, dependencies=[CUT])),
    "dependency-cycle-of-names": (
        NAME_TOKEN,
        _manifest(name=CUT_NAME, dependencies=[CUT_NAME]),
    ),
    "config-key": (TOKEN, _with_key(CONFIG, CUT)),
    "config-key-beside-a-control": (TOKEN, _with_key(CONFIG, BESIDE)),
    "config-key-around-a-control": (TOKEN, _with_key(CONFIG, INSIDE)),
    "area-key": (TOKEN, _with_key(AREA, CUT)),
}


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)


def _parts(secret: str, text: str) -> list[str]:
    """The eight-character parts of `secret` in `text`; Markdown backslashes are dropped."""
    plain = text.replace("\\", "")
    parts = (secret[start : start + 8] for start in range(len(secret) - 7))
    return [part for part in parts if part in plain]


@pytest.mark.parametrize(("secret", "ops"), CASES.values(), ids=CASES)
def test_ci_quotes_no_part_of_a_token_it_cuts(
    secret: str, ops: dict[str, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    texts = _run_ci(tmp_path, monkeypatch, ops, "--claude-validate", "never")

    assert {
        where: _parts(secret, text) for where, text in texts.items() if _parts(secret, text)
    } == {}
    assert "redacted" in "".join(texts.values())


@pytest.mark.parametrize("key", [CUT, BESIDE, INSIDE], ids=["cut", "beside", "inside"])
@pytest.mark.parametrize("twice", [False, True], ids=["unknown", "twice"])
def test_a_key_of_a_signals_file_is_quoted_redacted(key: str, twice: bool, tmp_path: Path) -> None:
    member = f"{json.dumps(key)}: 1"
    signals = tmp_path / "signals.json"
    signals.write_text("{" + ", ".join([member] * (2 if twice else 1)) + "}", encoding="utf-8")
    words = ["gates", "data-analyst", "--to", "core", "--signals-file", str(signals)]

    result = CliRunner().invoke(market_app, [*words, "--root", str(injections.MIN_ROOT)])

    assert result.exit_code == 2, result.output
    assert ("twice" if twice else "unknown key") in result.stderr
    assert _parts(TOKEN, result.output) == []


def test_a_replacement_that_looks_like_a_token_is_refused_and_not_repeated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ports, "_now", lambda: injections.FIXED_NOW)
    monkeypatch.setenv("GIT_AUTHOR_NAME", AUTHOR)
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", EMAIL)
    checkout = _checkout(tmp_path, monkeypatch)
    words = ["retire", "data-analyst", "--reason", "replaced", "--replaced-by", NAME_TOKEN]

    result = _run(checkout, *words)

    assert result.exit_code == 2, result.output
    assert "replaced_by" in result.stderr
    assert _parts(NAME_TOKEN, result.output) == []


@pytest.mark.parametrize(("secret", "ops"), CASES.values(), ids=CASES)
def test_a_run_of_the_engine_alone_quotes_no_cut_token(
    secret: str, ops: dict[str, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = injections.clean_world(tmp_path, ops)
    monkeypatch.setenv("HOME", world.repo.env["HOME"])

    try:
        said = [f"{item.message} {item.fix}" for item in injections.run_world(world).checks]
    except ConfigError as error:  # a configuration file that cannot be read stops the run
        said = [str(error)]

    # a message may hold a value whole, for the command to withhold, but never a part of one
    assert [_parts(secret, text.replace(secret, "")) for text in said] == [[]] * len(said)
    assert "redacted" in "".join(said)


def _area_text(key: str) -> str:
    return _with_key(AREA, key)[AREA].decode("utf-8")


def _config_text(key: str) -> str:
    return _with_key(CONFIG, key)[CONFIG].decode("utf-8")


def _signals_text(key: str) -> str:
    return json.dumps({key: 1})


READERS: Final[dict[str, Callable[[str], object]]] = {
    "area": lambda key: parse_area(_area_text(key), directory_name="data"),
    "config": lambda key: parse_config(_config_text(key)),
    "signals": lambda key: parse_gate_evidence(_signals_text(key)),
}


@pytest.mark.parametrize("key", [CUT, BESIDE, INSIDE], ids=["cut", "beside", "inside"])
@pytest.mark.parametrize("read", READERS.values(), ids=READERS)
def test_a_reader_called_alone_quotes_an_unknown_key_redacted(
    read: Callable[[str], object], key: str
) -> None:
    with pytest.raises((ConfigError, SignalsFileError)) as caught:
        read(key)

    assert "unknown key" in str(caught.value) or "not a known key" in str(caught.value)
    assert _parts(TOKEN, str(caught.value)) == []
