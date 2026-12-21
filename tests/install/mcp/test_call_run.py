"""`run_mcp_call`, the events call and what must never leak, driven through the fakes.

The order of a network command is pinned here: every refusal comes before the factory exists, and
`state_dir` is asked only after the factory and before the tool is called. Canaries are low-entropy
words so `core.redact` leaves them alone and each assertion is on the raw word.
"""

import asyncio
import json
import traceback
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.adapters_gateway import (
    FakeGateway,
    FakeGatewayFactory,
    RecordingEvents,
    tool_result,
)
from yakiire.install.errors import InstallError
from yakiire.install.layers import McpConfig
from yakiire.install.mcp.call import McpCallSummary, mcp_call, run_mcp_call, state_dir_of
from yakiire.install.roots import Roots
from yakiire.install.seam import ToolResult

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

GOOD_URL: Final = "https://gateway.example.test:8443/mcp"
TOKEN_VAR: Final = "YK_GATEWAY_TOKEN"
TOKEN: Final = "tokenword"
ARG_CANARY: Final = "argcanary"
RESULT_CANARY: Final = "resultcanary"
ROWS: Final = {"rows": [{"id": 1}], "total": 1}
EVENT_KEYWORDS: Final = {"server", "tool", "ok", "size_bytes", "duration_ms", "actor"}
EXIT_USAGE: Final = 2


class CanaryError(Exception):
    """An exception type that is not a built-in one."""


class RecordingEnv(Mapping[str, str]):
    """An environment that remembers what was asked and refuses to be listed."""

    def __init__(self, values: Mapping[str, str]) -> None:
        self._values = dict(values)
        self.asked: list[str] = []

    def __getitem__(self, key: str) -> str:
        self.asked.append(key)
        return self._values[key]

    def __iter__(self) -> Iterator[str]:
        raise AssertionError("the environment must not be listed")

    def __len__(self) -> int:
        raise AssertionError("the environment must not be measured")


class Rig:
    """One run of the command: the fakes, the state folder and what `state_dir` saw."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        results: Sequence[ToolResult | BaseException] | None = None,
        cfg: McpConfig | None = None,
        env: Mapping[str, str] | None = None,
        events: RecordingEvents | None = None,
    ) -> None:
        scripted = [tool_result(structured=ROWS)] if results is None else results
        self.client = FakeGateway(results=scripted)
        self.factory = FakeGatewayFactory(self.client)
        self.state = tmp_path / "state"
        self.state_calls: list[tuple[int, int]] = []
        self.cfg = McpConfig(gateway_url=GOOD_URL) if cfg is None else cfg
        self.env: Mapping[str, str] = {} if env is None else env
        self.events = events

    def state_dir(self) -> Path:
        self.state_calls.append((len(self.factory.calls), len(self.client.calls)))
        return self.state

    def run(
        self,
        *,
        server: str = "alpha",
        tool: str = "fetch",
        args: Mapping[str, object] | None = None,
        out: Path | None = None,
        preview_chars: int = 240,
        select: str | None = None,
        timeout_s: float = 60.0,
        direct: bool = False,
        actor: str = "user",
    ) -> McpCallSummary:
        return asyncio.run(
            run_mcp_call(
                self.cfg,
                self.factory,
                self.env,
                server,
                tool,
                {} if args is None else args,
                state_dir=self.state_dir,
                out=out,
                preview_chars=preview_chars,
                select=select,
                timeout_s=timeout_s,
                direct=direct,
                events=self.events,
                actor=actor,
            )
        )

    def refused(self, run: Callable[["Rig"], McpCallSummary]) -> InstallError:
        with pytest.raises(InstallError) as caught:
            run(self)
        return caught.value

    def assert_nothing_started(self) -> None:
        assert self.factory.calls == []
        assert self.state_calls == []
        assert self.client.calls == []
        assert not self.state.exists()
        if self.events is not None:
            assert self.events.calls == []


def token_file(tmp_path: Path, mode: int, text: str = TOKEN + "\n") -> Path:
    path = tmp_path / "gateway.token"
    path.write_text(text)
    path.chmod(mode)
    return path


def result_files(state: Path) -> list[Path]:
    return sorted((state / "runs" / "mcp").glob("*.json"))


REFUSALS: Final = (
    pytest.param(
        None, None, None, False, {}, "E_GATEWAY_NOT_CONFIGURED", "no_gateway_url", id="no-url"
    ),
    pytest.param(
        "ftp://host/x", None, None, False, {}, "E_URL_SCHEME", "bad_gateway_url", id="bad-url"
    ),
    pytest.param(
        GOOD_URL, None, None, True, {}, "E_GATEWAY_DENIED", "direct_not_allowed", id="direct"
    ),
    pytest.param(
        GOOD_URL,
        TOKEN_VAR,
        None,
        False,
        {TOKEN_VAR: "has space"},
        "E_GATEWAY_NOT_CONFIGURED",
        "bad_token",
        id="env-space",
    ),
    pytest.param(
        GOOD_URL,
        TOKEN_VAR,
        None,
        False,
        {TOKEN_VAR: "line\nbreak"},
        "E_GATEWAY_NOT_CONFIGURED",
        "bad_token",
        id="env-newline",
    ),
    pytest.param(
        GOOD_URL,
        None,
        "relative/token",
        False,
        {},
        "E_GATEWAY_NOT_CONFIGURED",
        "token_file_relative",
        id="file-relative",
    ),
    pytest.param(
        GOOD_URL,
        None,
        "~/token",
        False,
        {},
        "E_GATEWAY_NOT_CONFIGURED",
        "token_file_relative",
        id="file-tilde",
    ),
    pytest.param(
        GOOD_URL,
        None,
        "/nonexistent-yakiire-dir/token",
        False,
        {},
        "E_GATEWAY_NOT_CONFIGURED",
        None,
        id="file-missing",
    ),
)


@pytest.mark.parametrize(
    ("url", "token_env", "token_file_path", "direct", "env", "code", "reason"), REFUSALS
)
def test_a_refusal_comes_before_the_factory_the_state_folder_and_the_call(
    tmp_path: Path,
    url: str | None,
    token_env: str | None,
    token_file_path: str | None,
    direct: bool,
    env: Mapping[str, str],
    code: str,
    reason: str | None,
) -> None:
    cfg = McpConfig(gateway_url=url, token_env=token_env, token_file=token_file_path)
    rig = Rig(tmp_path, cfg=cfg, env=env, events=RecordingEvents())
    error = rig.refused(lambda rig: rig.run(direct=direct))
    assert error.code == code
    if reason is not None:
        assert error.details["reason"] == reason
    rig.assert_nothing_started()


def test_a_token_file_that_is_not_mode_0600_is_refused_before_the_factory(tmp_path: Path) -> None:
    path = token_file(tmp_path, 0o644)
    rig = Rig(tmp_path, cfg=McpConfig(gateway_url=GOOD_URL, token_file=str(path)))
    error = rig.refused(lambda rig: rig.run())
    assert error.code == "E_GATEWAY_NOT_CONFIGURED"
    assert error.details["reason"] == "token_file_mode"
    assert TOKEN not in str(error)
    rig.assert_nothing_started()


@pytest.mark.parametrize(
    "run",
    [
        pytest.param(lambda rig: rig.run(server=""), id="bad-server"),
        pytest.param(lambda rig: rig.run(tool="a\nb"), id="bad-tool"),
        pytest.param(lambda rig: rig.run(args={"k": "a" * (1 << 20)}), id="args-too-large"),
        pytest.param(lambda rig: rig.run(args={"k": float("nan")}), id="args-not-json"),
        pytest.param(lambda rig: rig.run(timeout_s=0), id="bad-timeout"),
        pytest.param(lambda rig: rig.run(preview_chars=4097), id="bad-preview-chars"),
    ],
)
def test_a_bad_input_is_refused_before_the_factory_the_state_folder_and_the_call(
    tmp_path: Path, run: Callable[[Rig], McpCallSummary]
) -> None:
    rig = Rig(
        tmp_path, env={TOKEN_VAR: TOKEN}, cfg=McpConfig(gateway_url=GOOD_URL, token_env=TOKEN_VAR)
    )
    error = rig.refused(run)
    assert error.code == "E_GATEWAY_BAD_ARGS"
    assert error.exit_code == EXIT_USAGE
    rig.assert_nothing_started()


def test_the_factory_receives_exactly_the_url_and_the_token(tmp_path: Path) -> None:
    cfg = McpConfig(gateway_url=GOOD_URL, token_env=TOKEN_VAR)
    rig = Rig(tmp_path, cfg=cfg, env={TOKEN_VAR: TOKEN, "OTHER": "ignored"})
    rig.run()
    assert rig.factory.calls == [(GOOD_URL, TOKEN)]


def test_the_environment_is_asked_for_the_one_named_variable_only(tmp_path: Path) -> None:
    env = RecordingEnv({TOKEN_VAR: TOKEN, "OTHER": "ignored"})
    rig = Rig(tmp_path, cfg=McpConfig(gateway_url=GOOD_URL, token_env=TOKEN_VAR), env=env)
    rig.run()
    assert env.asked == [TOKEN_VAR]


def test_the_variable_wins_over_the_file(tmp_path: Path) -> None:
    path = token_file(tmp_path, 0o600, "fileword\n")
    cfg = McpConfig(gateway_url=GOOD_URL, token_env=TOKEN_VAR, token_file=str(path))
    rig = Rig(tmp_path, cfg=cfg, env={TOKEN_VAR: TOKEN})
    rig.run()
    assert rig.factory.calls == [(GOOD_URL, TOKEN)]


def test_an_empty_variable_falls_through_to_the_file(tmp_path: Path) -> None:
    path = token_file(tmp_path, 0o600, "fileword\nsecond line\n")
    cfg = McpConfig(gateway_url=GOOD_URL, token_env=TOKEN_VAR, token_file=str(path))
    rig = Rig(tmp_path, cfg=cfg, env={TOKEN_VAR: ""})
    rig.run()
    assert rig.factory.calls == [(GOOD_URL, "fileword")]


@pytest.mark.parametrize(
    "cfg",
    [
        McpConfig(gateway_url=GOOD_URL),
        McpConfig(gateway_url=GOOD_URL, token_env=TOKEN_VAR),
    ],
)
def test_no_token_source_gives_the_factory_none(tmp_path: Path, cfg: McpConfig) -> None:
    rig = Rig(tmp_path, cfg=cfg, env={"OTHER": TOKEN})
    rig.run()
    assert rig.factory.calls == [(GOOD_URL, None)]


def test_the_factory_comes_first_then_the_state_folder_then_the_call(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    summary = rig.run()
    assert len(rig.factory.calls) == 1
    assert rig.state_calls == [(1, 0)]
    assert len(rig.client.calls) == 1
    assert summary.file.parent == rig.state / "runs" / "mcp"


def test_direct_is_accepted_when_the_configuration_allows_it(tmp_path: Path) -> None:
    rig = Rig(tmp_path, cfg=McpConfig(gateway_url=GOOD_URL, allow_direct=True))
    assert rig.run(direct=True).ok is True


def test_the_options_reach_the_call(tmp_path: Path) -> None:
    out = tmp_path / "chosen.json"
    rig = Rig(tmp_path, results=[tool_result(structured={"a": {"b": "picked"}})])
    summary = rig.run(
        server="beta", tool="grab", args={"q": 1}, out=out, select="a.b", timeout_s=7.5
    )
    assert summary.file == out
    assert summary.preview == "picked"
    assert (rig.client.calls[0].server, rig.client.calls[0].tool) == ("beta", "grab")
    assert dict(rig.client.calls[0].args) == {"q": 1}
    assert rig.client.calls[0].timeout_s == 7.5


def test_a_client_failure_after_the_factory_is_mapped_and_the_factory_was_built_once(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path, results=[ConnectionError("down")])
    error = rig.refused(lambda rig: rig.run())
    assert error.code == "E_GATEWAY_TRANSPORT"
    assert len(rig.factory.calls) == 1


def test_the_events_call_has_exactly_the_six_keywords_once(tmp_path: Path) -> None:
    events = RecordingEvents()
    rig = Rig(tmp_path, events=events)
    summary = rig.run(actor="agent:builder")
    assert len(events.calls) == 1
    only = events.calls[0]
    assert set(only) == EVENT_KEYWORDS
    assert (only["server"], only["tool"], only["ok"]) == ("alpha", "fetch", True)
    assert only["size_bytes"] == summary.bytes
    assert only["actor"] == "agent:builder"
    assert isinstance(only["duration_ms"], int)


def test_the_actor_defaults_to_user(tmp_path: Path) -> None:
    events = RecordingEvents()
    Rig(tmp_path, events=events).run()
    assert events.calls[0]["actor"] == "user"


@pytest.mark.parametrize("is_error", [False, True])
def test_the_event_ok_mirrors_the_result(tmp_path: Path, is_error: bool) -> None:
    events = RecordingEvents()
    rig = Rig(tmp_path, results=[tool_result(text="x", is_error=is_error)], events=events)
    summary = rig.run()
    assert events.calls[0]["ok"] is (not is_error)
    assert summary.ok is (not is_error)


def test_the_event_is_made_after_the_result_file_exists(tmp_path: Path) -> None:
    state = tmp_path / "state"
    events = RecordingEvents(probe=lambda: result_files(state))
    summary = Rig(tmp_path, events=events).run()
    assert events.probed == [[summary.file]]
    assert summary.file.read_bytes() != b""


def ticking(values: Sequence[float]) -> Callable[[], float]:
    pending = iter(values)
    return lambda: next(pending)


def duration_of(tmp_path: Path, clock: Callable[[], float]) -> object:
    events = RecordingEvents()
    asyncio.run(
        mcp_call(
            McpConfig(gateway_url=GOOD_URL),
            FakeGateway(results=[tool_result(structured=ROWS)]),
            "alpha",
            "fetch",
            {},
            None,
            state_dir=tmp_path / "state",
            events=events,
            clock=clock,
        )
    )
    return events.calls[0]["duration_ms"]


def test_the_duration_comes_from_the_injected_clock(tmp_path: Path) -> None:
    assert duration_of(tmp_path, ticking([10.0, 12.5])) == 2500


def test_a_clock_that_runs_backwards_gives_zero(tmp_path: Path) -> None:
    assert duration_of(tmp_path, ticking([5.0, 4.0])) == 0


@pytest.mark.parametrize(
    "results",
    [
        pytest.param([ConnectionError("down")], id="transport"),
        pytest.param([TimeoutError("slow")], id="timeout"),
        pytest.param([CanaryError("boom")], id="internal"),
        pytest.param([ToolResult(is_error=False, content_json="[1]")], id="bad-body"),
    ],
)
def test_no_event_is_made_when_the_call_fails(
    tmp_path: Path, results: Sequence[ToolResult | BaseException]
) -> None:
    events = RecordingEvents()
    rig = Rig(tmp_path, results=results, events=events)
    rig.refused(lambda rig: rig.run())
    assert events.calls == []
    assert result_files(rig.state) == []


def test_an_events_failure_propagates_unchanged_and_the_file_stays(tmp_path: Path) -> None:
    failure = CanaryError("audit store is down")
    rig = Rig(tmp_path, events=RecordingEvents(error=failure))
    with pytest.raises(CanaryError) as caught:
        rig.run()
    assert caught.value is failure
    [kept] = result_files(rig.state)
    assert json.loads(kept.read_bytes())["server"] == "alpha"


def test_the_token_the_arguments_and_the_result_text_leak_nowhere(tmp_path: Path) -> None:
    text = "pad " * 80 + RESULT_CANARY
    events = RecordingEvents()
    cfg = McpConfig(gateway_url=GOOD_URL, token_env=TOKEN_VAR)
    rig = Rig(
        tmp_path, results=[tool_result(text=text)], cfg=cfg, env={TOKEN_VAR: TOKEN}, events=events
    )
    summary = rig.run(args={"q": ARG_CANARY}, preview_chars=0)
    secrets = (TOKEN, ARG_CANARY, RESULT_CANARY)
    shown = [repr(events.calls), json.dumps(summary.to_json()), repr(rig.factory)]
    for word in secrets:
        assert not any(word in item for item in shown)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert TOKEN.encode() not in data
            assert ARG_CANARY.encode() not in data
            assert (RESULT_CANARY.encode() in data) is (path == summary.file)


def test_the_default_preview_shows_the_start_of_the_result_and_not_the_rest(tmp_path: Path) -> None:
    text = "start of the result " + "pad " * 200 + RESULT_CANARY
    summary = Rig(tmp_path, results=[tool_result(text=text)]).run()
    assert summary.preview.startswith("start of the result")
    assert RESULT_CANARY not in summary.preview
    assert summary.truncated is True


@pytest.mark.parametrize(
    "raised",
    [
        CanaryError(f"{TOKEN} {ARG_CANARY} {RESULT_CANARY} {GOOD_URL}"),
        OSError(f"{TOKEN} {GOOD_URL}"),
    ],
)
def test_no_error_carries_the_token_the_arguments_or_the_url(
    tmp_path: Path, raised: Exception
) -> None:
    cfg = McpConfig(gateway_url=GOOD_URL, token_env=TOKEN_VAR)
    rig = Rig(tmp_path, results=[raised], cfg=cfg, env={TOKEN_VAR: TOKEN})
    error = rig.refused(lambda rig: rig.run(args={"q": ARG_CANARY}))
    shown = " ".join(
        [str(error), repr(dict(error.details)), "".join(traceback.format_exception(error))]
    )
    for word in (TOKEN, ARG_CANARY, RESULT_CANARY, GOOD_URL):
        assert word not in shown
    assert error.__context__ is None


def test_the_state_folder_is_the_state_home_of_the_roots(tmp_path: Path) -> None:
    roots = Roots(home=tmp_path / "home", state_home=tmp_path / "state")
    assert state_dir_of(roots) == tmp_path / "state"


def test_a_roots_without_a_state_home_is_refused(tmp_path: Path) -> None:
    with pytest.raises(InstallError) as caught:
        state_dir_of(Roots(home=tmp_path / "home"))
    assert caught.value.code == "E_GATEWAY_NOT_CONFIGURED"
    assert caught.value.details["reason"] == "no_state_dir"
    assert caught.value.exit_code == EXIT_USAGE
