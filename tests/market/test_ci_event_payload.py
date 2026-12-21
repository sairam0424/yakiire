"""The Actions event payload reader and the flag resolution (`yakiire.market.events_in`).

The payloads below are written from the GitHub documentation of the three events and are
UNVERIFIED until a run in a throwaway repository (KU-S02-6). The literals are this file's own copy
of the contract: the three variable names, the refusal of `pull_request_target`, the 1 MiB cap,
the shape of a login, a number and a repository, and the order flags before payload before default.

Mutation check: a reader that iterates the process environment, a payload that wins over a flag,
an accepted `pull_request_target`, a login with a space kept, or a 2 MiB cap turns the tests named
after each of them red.
"""

import dataclasses
import json
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market.support import fixtures
from yakiire.core.errors import ConfigError
from yakiire.market import events_in
from yakiire.market.ci_model import CiEvent
from yakiire.market.events_in import EventInfo, FlagValues, ResolvedEvent
from yakiire.market.safe_io import UnsafeFile

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

SENTINEL: Final = "SENTINEL-PAYLOAD-91c2"
BASE_SHA: Final = "a" * 40
HEAD_SHA: Final = "b" * 40
ZERO_SHA: Final = "0" * 40
MAX_PAYLOAD: Final = 1024 * 1024
THREE_NAMES: Final = frozenset({"GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_REPOSITORY"})
REPO: Final = "octo-org/octo-repo"


def pull_request_payload() -> dict[str, object]:
    """Shape of the `pull_request` event (docs.github.com, events that trigger workflows)."""
    return {
        "action": "synchronize",
        "number": 42,
        "pull_request": {
            "number": 42,
            "base": {"ref": "main", "sha": BASE_SHA},
            "head": {"ref": "feature", "sha": HEAD_SHA},
            "user": {"login": "octocat", "id": 1},
            "title": SENTINEL,
        },
        "repository": {"full_name": REPO},
    }


def merge_group_payload() -> dict[str, object]:
    """Shape of the `merge_group` event: `base_sha` and `head_sha` inside `merge_group`."""
    return {
        "action": "checks_requested",
        "merge_group": {
            "base_sha": BASE_SHA,
            "head_sha": HEAD_SHA,
            "base_ref": "refs/heads/main",
            "head_ref": "refs/heads/gh-readonly-queue/main/pr-42-abc",
        },
    }


def push_payload() -> dict[str, object]:
    """Shape of the `push` event: `before` and `after` at the top level."""
    return {"ref": "refs/heads/main", "before": BASE_SHA, "after": HEAD_SHA, "created": False}


def _event_file(folder: Path, payload: object, name: str = "event.json") -> Path:
    path = folder / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _env(event: str, path: Path | None = None, repo: str | None = REPO) -> dict[str, str]:
    env = {"GITHUB_EVENT_NAME": event}
    if path is not None:
        env["GITHUB_EVENT_PATH"] = str(path)
    if repo is not None:
        env["GITHUB_REPOSITORY"] = repo
    return env


def _read(event: str, payload: object, folder: Path) -> EventInfo:
    return events_in.read_event(_env(event, _event_file(folder, payload)))


def _no_flags() -> FlagValues:
    return FlagValues()


def _assert_clean(error: BaseException, *extra: str) -> None:
    text = f"{error} {error!r} {error.args}"
    for forbidden in (SENTINEL, BASE_SHA, HEAD_SHA, *extra):
        assert forbidden not in text


class SpyEnv(Mapping[str, str]):
    """A mapping that records every key asked for and refuses to be iterated or counted."""

    def __init__(self, values: Mapping[str, str]) -> None:
        self._values = dict(values)
        self.asked: list[str] = []

    def __getitem__(self, key: str) -> str:
        self.asked.append(key)
        return self._values[key]

    def __iter__(self) -> Iterator[str]:
        raise AssertionError("the environment mapping must not be iterated")

    def __len__(self) -> int:
        raise AssertionError("the environment mapping must not be counted")


# ---------------------------------------------------------------- the three events


def test_a_pull_request_payload_gives_both_shas_the_number_the_author_and_the_repo(
    tmp_path: Path,
) -> None:
    info = _read("pull_request", pull_request_payload(), tmp_path)
    assert info == EventInfo(
        event=CiEvent.PULL_REQUEST,
        base=BASE_SHA,
        head=HEAD_SHA,
        pr=42,
        pr_author="octocat",
        repo=REPO,
    )


def test_a_merge_group_payload_gives_both_shas_and_no_pull_request(tmp_path: Path) -> None:
    info = _read("merge_group", merge_group_payload(), tmp_path)
    assert (info.event, info.base, info.head, info.pr) == (
        CiEvent.MERGE_GROUP,
        BASE_SHA,
        HEAD_SHA,
        None,
    )


def test_a_push_payload_gives_before_and_after_and_no_pull_request(tmp_path: Path) -> None:
    info = _read("push", push_payload(), tmp_path)
    assert (info.event, info.base, info.head, info.pr) == (
        CiEvent.PUSH,
        BASE_SHA,
        HEAD_SHA,
        None,
    )


def test_a_push_that_creates_a_branch_has_no_base(tmp_path: Path) -> None:
    payload = {**push_payload(), "before": ZERO_SHA, "created": True}
    info = _read("push", payload, tmp_path)
    assert info.base is None
    assert info.head == HEAD_SHA


def test_a_push_that_deletes_a_branch_has_no_head(tmp_path: Path) -> None:
    info = _read("push", {**push_payload(), "after": ZERO_SHA}, tmp_path)
    assert info.head is None
    assert info.base == BASE_SHA


def test_a_bot_author_is_kept(tmp_path: Path) -> None:
    payload = pull_request_payload()
    pull = payload["pull_request"]
    assert isinstance(pull, dict)
    pull["user"] = {"login": "dependabot[bot]"}
    assert _read("pull_request", payload, tmp_path).pr_author == "dependabot[bot]"


def test_without_an_event_name_nothing_is_read_but_the_repository(tmp_path: Path) -> None:
    path = tmp_path / "must-not-be-read.json"
    info = events_in.read_event({"GITHUB_EVENT_PATH": str(path), "GITHUB_REPOSITORY": REPO})
    assert info == EventInfo(event=None, base=None, head=None, pr=None, pr_author=None, repo=REPO)
    assert events_in.read_event({}) == EventInfo(
        event=None, base=None, head=None, pr=None, pr_author=None, repo=None
    )


# ---------------------------------------------------------------- events that are refused


def test_pull_request_target_is_refused_and_never_judged(tmp_path: Path) -> None:
    path = _event_file(tmp_path, pull_request_payload())
    with pytest.raises(ConfigError, match="pull_request_target") as caught:
        events_in.read_event(_env("pull_request_target", path))
    _assert_clean(caught.value, str(path))


@pytest.mark.parametrize(
    "name", ["workflow_dispatch", "schedule", "local", "Pull_Request", "pull_request ", ""]
)
def test_any_other_event_is_refused(tmp_path: Path, name: str) -> None:
    path = _event_file(tmp_path, pull_request_payload())
    with pytest.raises(ConfigError, match="not supported") as caught:
        events_in.read_event(_env(name, path))
    _assert_clean(caught.value, str(path))


def test_an_event_name_with_control_characters_is_not_echoed(tmp_path: Path) -> None:
    hostile = "push\n::error::" + SENTINEL + "\x1b[31m"
    with pytest.raises(ConfigError) as caught:
        events_in.read_event(_env(hostile, _event_file(tmp_path, push_payload())))
    _assert_clean(caught.value, "::error::", "\x1b", "\n")


def test_a_known_event_without_a_payload_path_is_a_config_error() -> None:
    with pytest.raises(ConfigError, match="GITHUB_EVENT_PATH"):
        events_in.read_event(_env("push"))


# ---------------------------------------------------------------- the payload file


def test_a_symlink_payload_is_refused(tmp_path: Path) -> None:
    real = _event_file(tmp_path, pull_request_payload(), "real.json")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="event payload refused") as caught:
        events_in.read_event(_env("pull_request", link))
    _assert_clean(caught.value, str(link), str(real), "link.json")


def test_a_directory_and_a_missing_payload_are_refused(tmp_path: Path) -> None:
    folder = tmp_path / "folder"
    folder.mkdir()
    for path in (folder, tmp_path / "missing.json"):
        with pytest.raises(ConfigError, match="event payload refused") as caught:
            events_in.read_event(_env("push", path))
        _assert_clean(caught.value, str(path))


def _padded(size: int) -> bytes:
    body = json.dumps(push_payload()).encode("utf-8")
    return body + b" " * (size - len(body))


def test_the_payload_cap_is_one_mebibyte_inclusive(tmp_path: Path) -> None:
    assert events_in.MAX_PAYLOAD_BYTES == MAX_PAYLOAD
    exact = tmp_path / "exact.json"
    exact.write_bytes(_padded(MAX_PAYLOAD))
    over = tmp_path / "over.json"
    over.write_bytes(_padded(MAX_PAYLOAD + 1))
    assert events_in.read_event(_env("push", exact)).head == HEAD_SHA
    with pytest.raises(ConfigError, match="event payload refused") as caught:
        events_in.read_event(_env("push", over))
    _assert_clean(caught.value, str(over))


def test_the_reader_is_asked_for_the_cap_and_a_refusal_of_it_is_a_config_error() -> None:
    asked: list[tuple[Path, int]] = []

    def reader(path: Path, /, *, max_bytes: int) -> bytes:
        asked.append((path, max_bytes))
        return json.dumps(push_payload()).encode("utf-8")

    info = events_in.read_event(_env("push", Path("/x/event.json")), read_bytes=reader)
    assert info.head == HEAD_SHA
    assert asked == [(Path("/x/event.json"), MAX_PAYLOAD)]

    def refusing(path: Path, /, *, max_bytes: int) -> bytes:
        raise UnsafeFile("not-regular", "file is not a regular file")

    with pytest.raises(ConfigError, match="event payload refused"):
        events_in.read_event(_env("push", Path("/x/event.json")), read_bytes=refusing)


BAD_PAYLOADS: Final = [
    pytest.param(
        f'{{"before": "{SENTINEL}", "before": "{SENTINEL}"}}'.encode(), id="duplicate-key"
    ),
    pytest.param(f'{{"before": NaN, "x": "{SENTINEL}"}}'.encode(), id="nan"),
    pytest.param(f'["{SENTINEL}"]'.encode(), id="array"),
    pytest.param(f'"{SENTINEL}"'.encode(), id="string"),
    pytest.param(f'{{"x": "{SENTINEL}"'.encode(), id="truncated"),
    pytest.param(b'{"x": "\xc3("}' + SENTINEL.encode(), id="not-utf8"),
]


@pytest.mark.parametrize("raw", BAD_PAYLOADS)
def test_a_payload_that_is_not_a_strict_object_is_refused_without_its_content(raw: bytes) -> None:
    def reader(path: Path, /, *, max_bytes: int) -> bytes:
        return raw

    with pytest.raises(ConfigError, match="event payload") as caught:
        events_in.read_event(_env("push", Path("/x/event.json")), read_bytes=reader)
    _assert_clean(caught.value, "/x/event.json")


# ---------------------------------------------------------------- invalid fields are dropped


@pytest.mark.parametrize(
    "login",
    ["", "bad login", "a" * 40, "evil\n", "a[bot]x", "x[bot][bot]", "ünï", "a/b", 7, None, ["a"]],
)
def test_an_invalid_login_is_dropped(tmp_path: Path, login: object) -> None:
    payload = pull_request_payload()
    pull = payload["pull_request"]
    assert isinstance(pull, dict)
    pull["user"] = {"login": login}
    assert _read("pull_request", payload, tmp_path).pr_author is None


@pytest.mark.parametrize("login", ["a", "A-b-9", "a" * 39, "x[bot]", "-"])
def test_a_valid_login_is_kept(tmp_path: Path, login: str) -> None:
    payload = pull_request_payload()
    pull = payload["pull_request"]
    assert isinstance(pull, dict)
    pull["user"] = {"login": login}
    assert _read("pull_request", payload, tmp_path).pr_author == login


@pytest.mark.parametrize(
    "sha",
    ["", "../x", "a b", "--upload-pack=x", "a:b", "x\n", "a..b", ".hidden", "x.lock", ZERO_SHA]
    + [None, 7, ["a"], {"sha": "a"}, True],
)
def test_an_invalid_sha_is_dropped_for_every_field(tmp_path: Path, sha: object) -> None:
    pull = pull_request_payload()
    inner = pull["pull_request"]
    assert isinstance(inner, dict)
    inner["base"] = {"sha": sha}
    inner["head"] = {"sha": sha}
    info = _read("pull_request", pull, tmp_path)
    assert (info.base, info.head) == (None, None)
    group = merge_group_payload()
    group["merge_group"] = {"base_sha": sha, "head_sha": sha}
    info = _read("merge_group", group, tmp_path)
    assert (info.base, info.head) == (None, None)
    info = _read("push", {"before": sha, "after": sha}, tmp_path)
    assert (info.base, info.head) == (None, None)


def test_a_bad_value_of_one_field_does_not_drop_the_others(tmp_path: Path) -> None:
    payload = {**push_payload(), "before": "bad ref!"}
    info = _read("push", payload, tmp_path)
    assert (info.base, info.head) == (None, HEAD_SHA)


@pytest.mark.parametrize("number", [0, -1, 2_147_483_648, "5", 1.5, True, None, [1]])
def test_an_invalid_pull_request_number_is_dropped(tmp_path: Path, number: object) -> None:
    payload = pull_request_payload()
    pull = payload["pull_request"]
    assert isinstance(pull, dict)
    pull["number"] = number
    assert _read("pull_request", payload, tmp_path).pr is None


@pytest.mark.parametrize("number", [1, 42, 2_147_483_647])
def test_a_valid_pull_request_number_is_kept(tmp_path: Path, number: int) -> None:
    payload = pull_request_payload()
    pull = payload["pull_request"]
    assert isinstance(pull, dict)
    pull["number"] = number
    assert _read("pull_request", payload, tmp_path).pr == number


@pytest.mark.parametrize(
    "repo",
    ["", "noslash", "a/b/c", "a/b c", "/b", "a/", "../..", "./.", "a/..", "a" * 101 + "/b", "a/é"],
)
def test_an_invalid_repository_is_dropped(tmp_path: Path, repo: str) -> None:
    env = _env("push", _event_file(tmp_path, push_payload()), repo=repo)
    assert events_in.read_event(env).repo is None


@pytest.mark.parametrize("repo", ["o/r", "my.org/my_repo-1", "a" * 100 + "/" + "b" * 100])
def test_a_valid_repository_is_kept(tmp_path: Path, repo: str) -> None:
    env = _env("push", _event_file(tmp_path, push_payload()), repo=repo)
    assert events_in.read_event(env).repo == repo


@pytest.mark.parametrize("junk", [None, "text", 7, [], ["a"], {"base": "x"}])
def test_a_section_of_the_wrong_type_gives_nothing_and_no_error(
    tmp_path: Path, junk: object
) -> None:
    info = _read("pull_request", {"pull_request": junk}, tmp_path)
    assert (info.base, info.head, info.pr, info.pr_author) == (None, None, None, None)
    info = _read("merge_group", {"merge_group": junk}, tmp_path)
    assert (info.base, info.head) == (None, None)


# ---------------------------------------------------------------- only three names are read


def test_only_the_three_named_variables_are_asked_for(tmp_path: Path) -> None:
    values = _env("pull_request", _event_file(tmp_path, pull_request_payload()))
    values["GITHUB_TOKEN"] = SENTINEL
    values["SENTINEL_OTHER_VARIABLE"] = SENTINEL
    spy = SpyEnv(values)
    info = events_in.read_event(spy)
    assert info.head == HEAD_SHA
    assert set(spy.asked) <= THREE_NAMES
    assert set(spy.asked) == THREE_NAMES


def test_the_process_environment_is_never_consulted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(_event_file(tmp_path, push_payload())))
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    assert events_in.read_event({}) == EventInfo(
        event=None, base=None, head=None, pr=None, pr_author=None, repo=None
    )
    other = {"GITHUB_EVENT_NAME": "merge_group"}
    with pytest.raises(ConfigError, match="GITHUB_EVENT_PATH"):
        events_in.read_event(other)


# ---------------------------------------------------------------- resolve


FULL_INFO: Final = EventInfo(
    event=CiEvent.PULL_REQUEST,
    base=BASE_SHA,
    head=HEAD_SHA,
    pr=42,
    pr_author="octocat",
    repo=REPO,
)
EMPTY_INFO: Final = EventInfo(event=None, base=None, head=None, pr=None)


def _info(**changes: Any) -> EventInfo:
    return dataclasses.replace(FULL_INFO, **changes)


def test_resolve_takes_the_payload_when_no_flag_is_given() -> None:
    resolved = events_in.resolve(flags=_no_flags(), info=FULL_INFO)
    assert resolved == ResolvedEvent(
        event=CiEvent.PULL_REQUEST,
        base=BASE_SHA,
        head=HEAD_SHA,
        pr=42,
        pr_author="octocat",
        repo=REPO,
    )


@pytest.mark.parametrize(
    ("flag", "value", "field"),
    [
        ("event", CiEvent.MERGE_GROUP, "event"),
        ("base", "origin/main", "base"),
        ("head", "feature-branch", "head"),
        ("pr", 7, "pr"),
        ("pr_author", "someone-else", "pr_author"),
        ("repo", "other/repo", "repo"),
    ],
)
def test_an_explicit_flag_beats_the_payload(flag: str, value: object, field: str) -> None:
    changes: dict[str, Any] = {flag: value}
    flags = dataclasses.replace(_no_flags(), **changes)
    resolved = events_in.resolve(flags=flags, info=FULL_INFO)
    assert getattr(resolved, field) == value
    untouched = {"event", "base", "head", "pr", "pr_author", "repo"} - {field}
    for name in untouched:
        assert getattr(resolved, name) == getattr(FULL_INFO, name)


def test_a_flag_wins_even_when_the_payload_has_no_value() -> None:
    flags = FlagValues(base="origin/main", head="topic", pr=3)
    resolved = events_in.resolve(flags=flags, info=_info(event=CiEvent.PULL_REQUEST, base=None))
    assert (resolved.base, resolved.head, resolved.pr) == ("origin/main", "topic", 3)


def test_with_nothing_given_the_run_is_local_on_head_without_a_base() -> None:
    resolved = events_in.resolve(flags=_no_flags(), info=EMPTY_INFO)
    assert resolved == ResolvedEvent(
        event=CiEvent.LOCAL, base=None, head="HEAD", pr=None, pr_author=None, repo=None
    )


def test_a_missing_head_defaults_to_head_but_a_given_one_is_kept() -> None:
    assert events_in.resolve(flags=_no_flags(), info=_info(head=None)).head == "HEAD"
    assert events_in.resolve(flags=FlagValues(head="x"), info=_info(head=None)).head == "x"


@pytest.mark.parametrize("event", [CiEvent.PUSH, CiEvent.LOCAL])
def test_a_push_and_a_local_run_have_no_pull_request(event: CiEvent) -> None:
    from_flag = events_in.resolve(flags=FlagValues(event=event, pr=9), info=FULL_INFO)
    from_payload = events_in.resolve(flags=FlagValues(event=event), info=FULL_INFO)
    assert from_flag.pr is None
    assert from_payload.pr is None


@pytest.mark.parametrize("event", [CiEvent.PULL_REQUEST, CiEvent.MERGE_GROUP])
def test_a_pull_request_and_a_merge_group_keep_the_number(event: CiEvent) -> None:
    resolved = events_in.resolve(flags=FlagValues(event=event), info=FULL_INFO)
    assert resolved.pr == 42


def test_a_payload_read_from_disk_resolves_end_to_end(tmp_path: Path) -> None:
    info = _read("push", {**push_payload(), "before": ZERO_SHA}, tmp_path)
    resolved = events_in.resolve(flags=_no_flags(), info=info)
    assert (resolved.event, resolved.base, resolved.head, resolved.pr) == (
        CiEvent.PUSH,
        None,
        HEAD_SHA,
        None,
    )
    flagged = events_in.resolve(flags=FlagValues(base="origin/main"), info=info)
    assert flagged.base == "origin/main"
