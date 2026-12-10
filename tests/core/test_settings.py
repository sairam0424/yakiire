"""settings: the typed schema of `$YAKIIRE_HOME/config.yaml` (OD-X2, OD12, OD18). Pure, no IO.

ORACLES. Every default is a literal value of the specification, not read from the code:
`scanner.approve_without_tty`, `scanner.skillspector.enabled` and `scanner.skillspector.osv_ack`
default to false (S12 line 258, D-S12-11); `discover.peer.enabled` defaults to false (D-S04-14);
`discover.servers` defaults to an empty list (BUILD-SPEC 3.1, D-S04-28), which is `()` here.
The `papercuts:` and `signals:` block of the full-file test is the sample of S11 line 244 (long
lines wrapped, nothing else changed); its expected values were typed from that text as JSON, not
produced by the YAML library. The `ablate:` sample is made up: the specification shows none.

DECISIONS PINNED. OD18 (the file is adopted). OD12: `trace:` and `route:` are refused while OD-X2
is open; an unknown key inside `scanner:` and `discover:` is refused (a plan addition beyond
OD-X2, which names only top-level keys, labelled so in the CHANGELOG); `papercuts:`, `signals:` and
`ablate:` pass through as read-only mappings. D-S04-28: a `discover.servers` entry is an http or
https URL with a host and no user name, fragment, space or control character, "checked when the
config loads".

FAIL CLOSED. A switch is a YAML boolean: `true` and `false`, and the `True`, `TRUE`, `False` and
`FALSE` that the YAML 1.2 core schema also reads as booleans (and no other letter case). YAML 1.2
reads `yes`, `on` and `"false"` as
text, and a truthiness test would take `approve_without_tty: "false"` for an approval without a
terminal and `osv_ack: no` for consent to send dependency names to api.osv.dev (D-S12-11). Every
such value is refused; the message names the dotted key and what was expected, never the value.
"""

import copy
import datetime
import json
import subprocess
import sys
from collections.abc import Mapping, MutableMapping
from dataclasses import FrozenInstanceError, fields
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, cast

import pytest
from hypothesis import given
from hypothesis import settings as hypothesis_settings
from hypothesis import strategies as st

from tests.support.paths import REPO_ROOT, SRC

if TYPE_CHECKING:
    from yakiire.core.settings import Settings, SettingsError

# The four switches of the specification, as paths from the `Settings` object.
FLAGS: Final[tuple[tuple[str, ...], ...]] = (
    ("scanner", "approve_without_tty"),
    ("scanner", "skillspector", "enabled"),
    ("scanner", "skillspector", "osv_ack"),
    ("discover", "peer", "enabled"),
)
SECTIONS: Final = ("discover", "papercuts", "signals", "scanner", "ablate")
PASS_THROUGH: Final = ("papercuts", "signals", "ablate")
SHOWN_KEY_CHARS: Final = 60  # a key is shown up to this long, then "..."
LEAK: Final = "leaky-sentinel"  # a marker that no message may repeat

# The sample of S11 line 244, long lines wrapped. Nothing else is changed.
S11_SAMPLE: Final = """\
papercuts: {mode: local, endpoint: null, token_env: YAKIIRE_PAPERCUT_TOKEN,
  evidence_mode: signature,  # none|signature|excerpt
  caps: {narrative_chars: 500, error_line_chars: 200, lines: 6, record_bytes: 12288,
         per_session: 5, per_user_day: 30},
  grouping: {auto_jaccard: 0.50, suggest_jaccard: 0.25, member_window: 20},
  search: {min_containment: 0.50, min_shared: 2, member_tokens: 128},
  flush: {max_batch: 500, max_bytes: 4194304, backoff_s: [1, 2, 4, 8, 16]},
  rank: {window_days: 90, weights: {minor: 1, major: 3, blocker: 5}, promote_min_sessions: 3},
  verify: {min_days: 7, horizon_days: 30, floor_sessions: 3, floor_fraction: 0.5,
           grace_hours: 24, repro_max_pass: 0.40, close_min_pass: 0.90,
           harmful_without_min: 0.60, min_runs: 5},
  fix: {max_files: 5, max_added_lines: 200}, assist: {model: null, max_turns: 15},
  owners: {}}     # owners: team token -> [member logins], e.g. {"@acme/platform": ["@bob"]};
                  # read only by the 5.6 owner check
signals: {repos: [], bot_logins: [], allow_spdx: [], harvest: {max_prs: 100, page_size: 50},
  case: {max_files: 20, max_file_bytes: 65536}}
"""
PAPERCUTS_WRITTEN: Final[Mapping[str, object]] = json.loads("""{
"mode": "local", "endpoint": null, "token_env": "YAKIIRE_PAPERCUT_TOKEN",
"evidence_mode": "signature",
"caps": {"narrative_chars": 500, "error_line_chars": 200, "lines": 6, "record_bytes": 12288,
         "per_session": 5, "per_user_day": 30},
"grouping": {"auto_jaccard": 0.5, "suggest_jaccard": 0.25, "member_window": 20},
"search": {"min_containment": 0.5, "min_shared": 2, "member_tokens": 128},
"flush": {"max_batch": 500, "max_bytes": 4194304, "backoff_s": [1, 2, 4, 8, 16]},
"rank": {"window_days": 90, "weights": {"minor": 1, "major": 3, "blocker": 5},
         "promote_min_sessions": 3},
"verify": {"min_days": 7, "horizon_days": 30, "floor_sessions": 3, "floor_fraction": 0.5,
           "grace_hours": 24, "repro_max_pass": 0.4, "close_min_pass": 0.9,
           "harmful_without_min": 0.6, "min_runs": 5},
"fix": {"max_files": 5, "max_added_lines": 200}, "assist": {"model": null, "max_turns": 15},
"owners": {}}""")
SIGNALS_WRITTEN: Final[Mapping[str, object]] = json.loads(
    '{"repos": [], "bot_logins": [], "allow_spdx": [], "harvest": {"max_prs": 100, '
    '"page_size": 50}, "case": {"max_files": 20, "max_file_bytes": 65536}}'
)
ABLATE_MADE_UP: Final[Mapping[str, object]] = {"primary_models": ["model-a", "model-b"]}
FULL_FILE: Final = (
    "discover:\n  peer: {enabled: true}\n  servers:\n"
    "    - http://127.0.0.1:8766/mcp\n    - https://skills.example.com/mcp\n"
    f"{S11_SAMPLE}"
    "scanner:\n  approve_without_tty: true\n  skillspector: {enabled: true, osv_ack: true}\n"
    "ablate:\n  primary_models: [model-a, model-b]\n"
)


def _build(raw: Mapping[str, object]) -> "Settings":
    from yakiire.core.settings import settings_from_mapping

    return settings_from_mapping(raw)


def _refused(raw: Mapping[str, object]) -> "SettingsError":
    from yakiire.core.settings import SettingsError, settings_from_mapping

    with pytest.raises(SettingsError) as caught:
        settings_from_mapping(raw)
    return caught.value


def _from_yaml(text: str) -> "Settings":
    """The real pipeline: the strict reader, then the schema (lists arrive as tuples)."""
    from yakiire.core.strictyaml import load_mapping

    loaded = load_mapping(text)
    assert loaded.mapping is not None, loaded.problem
    return _build(loaded.mapping)


def _nested(path: tuple[str, ...], value: object) -> dict[str, object]:
    raw: dict[str, object] = {path[-1]: value}
    for name in reversed(path[:-1]):
        raw = {name: raw}
    return raw


def _read(settings: "Settings", path: tuple[str, ...]) -> object:
    current: object = settings
    for name in path:
        current = getattr(current, name)
    return current


def _dotted(path: tuple[str, ...]) -> str:
    return ".".join(path)


def _thaw(value: object) -> object:
    """Plain dicts and lists, so a read-only copy can be compared with what was written."""
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_thaw(item) for item in value]
    return value


def _rows(table: tuple[tuple[str, object, str], ...]) -> list[Any]:
    return [pytest.param(value, kind, id=label) for label, value, kind in table]


# --- the defaults are the literal values of the specification -----------------------------------


@pytest.mark.parametrize("path", FLAGS, ids=_dotted)
def test_a_switch_is_off_unless_the_file_turns_it_on(path: tuple[str, ...]) -> None:
    """S12 line 258, D-S12-11, D-S04-14: all four switches default to false."""
    from yakiire.core.settings import Settings

    assert _read(Settings(), path) is False
    assert _read(_build({}), path) is False


@pytest.mark.parametrize(
    "raw",
    [
        {"scanner": {}},
        {"discover": {}},
        {"scanner": {"skillspector": {}}},
        {"discover": {"peer": {}}},
    ]
    + [dict.fromkeys(SECTIONS, {})],
    ids=["scanner", "discover", "skillspector", "peer", "all-empty"],
)
def test_an_empty_section_leaves_every_default_in_place(raw: Mapping[str, object]) -> None:
    from yakiire.core.settings import Settings

    assert _build(raw) == Settings()
    assert _from_yaml("") == Settings() == _from_yaml("# only a comment\n")


@pytest.mark.parametrize("servers", [None, [], ()], ids=["absent", "list", "tuple"])
def test_the_server_list_defaults_to_an_empty_tuple(servers: object) -> None:
    """BUILD-SPEC 3.1: `discover.servers` is empty by default (so every `--server` is refused)."""
    raw: dict[str, object] = {} if servers is None else {"discover": {"servers": servers}}
    assert _build(raw).discover.servers == ()
    assert isinstance(_build(raw).discover.servers, tuple)


@pytest.mark.parametrize("name", PASS_THROUGH)
def test_a_pass_through_section_is_an_empty_read_only_mapping_by_default(name: str) -> None:
    from yakiire.core.settings import Settings

    for settings in (Settings(), _build({}), _build({name: {}})):
        assert isinstance(getattr(settings, name), MappingProxyType)
        assert len(getattr(settings, name)) == 0


@pytest.mark.parametrize("path", FLAGS, ids=_dotted)
def test_turning_one_switch_on_leaves_the_other_three_off(path: tuple[str, ...]) -> None:
    settings = _build(_nested(path, True))
    assert [_read(settings, other) for other in FLAGS] == [other == path for other in FLAGS]
    assert _read(_build(_nested(path, False)), path) is False


# --- a full valid file ----------------------------------------------------------------------


def test_a_full_valid_file_comes_back_as_the_typed_values() -> None:
    settings = _from_yaml(FULL_FILE)
    assert [_read(settings, path) for path in FLAGS] == [True, True, True, True]
    urls = ("http://127.0.0.1:8766/mcp", "https://skills.example.com/mcp")
    assert settings.discover.servers == urls
    assert _thaw(settings.papercuts) == PAPERCUTS_WRITTEN
    assert _thaw(settings.signals) == SIGNALS_WRITTEN
    assert _thaw(settings.ablate) == ABLATE_MADE_UP


def test_the_sample_block_of_s11_comes_back_equal_to_what_was_written() -> None:
    """The sample alone: `papercuts:` and `signals:` pass through, the rest is default."""
    from yakiire.core.settings import Settings

    settings = _from_yaml(S11_SAMPLE)
    assert _thaw(settings.papercuts) == PAPERCUTS_WRITTEN
    assert _thaw(settings.signals) == SIGNALS_WRITTEN
    assert (settings.scanner, settings.discover) == (Settings().scanner, Settings().discover)
    assert settings.ablate == {}


def test_the_typed_values_equal_a_settings_built_by_hand() -> None:
    from yakiire.core.settings import (
        DiscoverSettings,
        PeerSettings,
        ScannerSettings,
        Settings,
        SkillSpectorSettings,
    )

    urls = ("http://127.0.0.1:8766/mcp", "https://skills.example.com/mcp")
    expected = Settings(
        discover=DiscoverSettings(peer=PeerSettings(enabled=True), servers=urls),
        papercuts=PAPERCUTS_WRITTEN,
        signals=SIGNALS_WRITTEN,
        scanner=ScannerSettings(True, SkillSpectorSettings(enabled=True, osv_ack=True)),
        ablate=ABLATE_MADE_UP,
    )
    assert _from_yaml(FULL_FILE) == expected
    assert _build({"discover": {"servers": list(urls)}}) == _build({"discover": {"servers": urls}})


def test_the_schema_has_the_five_sections_in_this_order() -> None:
    """The order is the order in which problems are looked for (see the order tests below)."""
    from yakiire.core.settings import Settings

    assert tuple(field.name for field in fields(Settings)) == SECTIONS


# --- refusals: an unknown or not supported key ------------------------------------------------


@pytest.mark.parametrize("name", ["surprise", "scaner", "Scanner", "discovery", "config", "a b"])
def test_an_unknown_top_level_key_is_refused_by_name(name: str) -> None:
    """OD-X2: unknown top-level keys are rejected."""
    error = _refused({name: {}})
    assert error.key == name
    assert str(error) == f"{name}: unknown key; the keys here are {', '.join(SECTIONS)}"


@pytest.mark.parametrize("name", ["trace", "route"])
@pytest.mark.parametrize("value", [{"content": {"enabled": True}}, {}, None, "x", ["a"], 1, True])
def test_trace_and_route_are_refused_while_the_owner_question_is_open(
    name: str, value: object
) -> None:
    """OD12: a refused key can be accepted later without breaking anyone, the reverse cannot."""
    error = _refused({name: value})
    assert (error.key, str(error)) == (name, f"{name}: not supported in this version")


UNKNOWN_NESTED: Final[tuple[tuple[Mapping[str, object], str, str], ...]] = (
    ({"scanner": {"approve_wihtout_tty": True}}, "scanner.approve_wihtout_tty", "scanner"),
    ({"scanner": {"skillspector": {"enabld": True}}}, "scanner.skillspector.enabld", "ss"),
    ({"scanner": {"skillspector": {"osv_ack_": True}}}, "scanner.skillspector.osv_ack_", "ss"),
    ({"scanner": {"approve_without_tty": True, "extra": 1}}, "scanner.extra", "scanner"),
    ({"discover": {"peers": {}}}, "discover.peers", "discover"),
    ({"discover": {"server": []}}, "discover.server", "discover"),
    ({"discover": {"peer": {"enabld": True}}}, "discover.peer.enabld", "peer"),
    ({"scanner": {1: True}}, "scanner.1", "scanner"),
    ({"scanner": {True: 1}}, "scanner.True", "scanner"),
    ({"discover": {None: 1}}, "discover.None", "discover"),
    ({"discover": {datetime.date(2026, 1, 1): 1}}, "discover.2026-01-01", "discover"),
    ({"scanner": {"trace": True}}, "scanner.trace", "scanner"),
    ({"discover": {"route": []}}, "discover.route", "discover"),
)
ALLOWED_HERE: Final = {
    "scanner": "approve_without_tty, skillspector",
    "ss": "enabled, osv_ack",
    "discover": "peer, servers",
    "peer": "enabled",
}


@pytest.mark.parametrize(
    ("raw", "key", "where"), UNKNOWN_NESTED, ids=[r[1] for r in UNKNOWN_NESTED]
)
def test_an_unknown_key_inside_scanner_or_discover_is_refused_by_its_dotted_name(
    raw: Mapping[str, object], key: str, where: str
) -> None:
    """OD12 (a PLAN ADDITION beyond OD-X2): a typo must not silently leave a gate off."""
    error = _refused(raw)
    assert error.key == key
    assert str(error) == f"{key}: unknown key; the keys here are {ALLOWED_HERE[where]}"


# --- refusals: a section that is not a mapping ------------------------------------------------

NOT_A_MAPPING: Final[tuple[tuple[str, object, str], ...]] = (
    ("null", None, "null"),
    ("true", True, "true or false"),
    ("number", 1, "a number"),
    ("text", "scanner", "text"),
    ("list", ["a"], "a list"),
    ("empty-list", [], "a list"),
    ("tuple", ("a",), "a list"),
)
SECTION_PATHS: Final = (
    *((name,) for name in SECTIONS),
    ("scanner", "skillspector"),
    ("discover", "peer"),
)


@pytest.mark.parametrize("path", SECTION_PATHS, ids=_dotted)
@pytest.mark.parametrize(("value", "kind"), _rows(NOT_A_MAPPING))
def test_a_section_that_is_not_a_mapping_is_refused(
    path: tuple[str, ...], value: object, kind: str
) -> None:
    error = _refused(_nested(path, value))
    assert (error.key, str(error)) == (
        _dotted(path),
        f"{_dotted(path)}: expected a mapping, got {kind}",
    )


@pytest.mark.parametrize("name", PASS_THROUGH)
def test_a_pass_through_section_needs_text_keys_and_takes_any_value(name: str) -> None:
    """The mapping is typed with text keys, so a key that is not text (`1:`, `true:`) is refused."""
    for key, shown in ((1, "1"), (True, "True"), (None, "None"), (1.5, "1.5")):
        error = _refused({name: {"fine": 1, key: 2}})
        assert (error.key, str(error)) == (f"{name}.{shown}", f"{name}.{shown}: a key must be text")
    written = {"anything": [1, {"x": None}], "b": "c", "": 0}
    assert _thaw(getattr(_build({name: written}), name)) == written


# --- refusals: a switch that is not exactly true or false --------------------------------------

NOT_A_BOOL: Final[tuple[tuple[str, object, str], ...]] = (
    ("yes", "yes", "text"),
    ("no", "no", "text"),
    ("on", "on", "text"),
    ("off", "off", "text"),
    ("string-false", "false", "text"),
    ("string-true", "true", "text"),
    ("string-False", "False", "text"),
    ("empty-text", "", "text"),
    ("one", 1, "a number"),
    ("zero", 0, "a number"),
    ("float-one", 1.0, "a number"),
    ("null", None, "null"),
    ("empty-list", [], "a list"),
    ("list-true", [True], "a list"),
    ("tuple-true", (True,), "a list"),
    ("set", {True}, "a set"),
    ("frozenset", frozenset({True}), "a set"),
    ("empty-mapping", {}, "a mapping"),
    ("mapping", {"enabled": True}, "a mapping"),
    ("proxy", MappingProxyType({"enabled": True}), "a mapping"),
    ("date", datetime.date(2026, 1, 1), "another kind of value"),
    ("bytes", b"true", "another kind of value"),
)


@pytest.mark.parametrize("path", FLAGS, ids=_dotted)
@pytest.mark.parametrize(("value", "kind"), _rows(NOT_A_BOOL))
def test_a_switch_that_is_not_exactly_true_or_false_is_refused(
    path: tuple[str, ...], value: object, kind: str
) -> None:
    """D-S12-11 and the fail-open risk: no truthiness, no coercion of text or numbers."""
    error = _refused(_nested(path, value))
    assert error.key == _dotted(path)
    assert str(error) == f"{_dotted(path)}: expected true or false, got {kind}"


YAML_LOOKALIKES: Final = (
    "yes",
    "no",
    "on",
    "off",
    "y",
    '"false"',
    "'true'",
    "1",
    "0",
    "~",
    "null",
    "[true]",
    "{a: 1}",
)


@pytest.mark.parametrize("word", YAML_LOOKALIKES)
def test_the_yaml_words_that_look_like_booleans_are_refused(word: str) -> None:
    """YAML 1.2 reads `yes`, `on` and `"false"` as text, and the schema must not read them again."""
    from yakiire.core.settings import SettingsError

    for path in FLAGS:
        indent = "".join(f"{'  ' * depth}{name}:\n" for depth, name in enumerate(path[:-1]))
        with pytest.raises(SettingsError) as caught:
            _from_yaml(f"{indent}{'  ' * (len(path) - 1)}{path[-1]}: {word}\n")
        assert caught.value.key == _dotted(path)


@pytest.mark.parametrize("path", FLAGS, ids=_dotted)
def test_the_yaml_words_true_and_false_are_accepted(path: tuple[str, ...]) -> None:
    for word, value in (("true", True), ("false", False)):
        indent = "".join(f"{'  ' * depth}{name}:\n" for depth, name in enumerate(path[:-1]))
        text = f"{indent}{'  ' * (len(path) - 1)}{path[-1]}: {word}\n"
        assert _read(_from_yaml(text), path) is value


# The YAML 1.2 core schema reads these six words as booleans, and nothing else.
YAML_12_TRUE: Final = ("true", "True", "TRUE")
YAML_12_FALSE: Final = ("false", "False", "FALSE")
MIXED_CASE_WORDS: Final = (
    "tRUE",
    "tRue",
    "trUe",
    "truE",
    "TRue",
    "fALSE",
    "fAlse",
    "falSE",
    "FAlse",
    "FALSe",
)


def _switch_yaml(path: tuple[str, ...], word: str) -> str:
    indent = "".join(f"{'  ' * depth}{name}:\n" for depth, name in enumerate(path[:-1]))
    return f"{indent}{'  ' * (len(path) - 1)}{path[-1]}: {word}\n"


@pytest.mark.parametrize("path", FLAGS, ids=_dotted)
def test_the_three_spellings_of_true_and_the_three_of_false_that_yaml_12_reads_are_accepted(
    path: tuple[str, ...],
) -> None:
    """Pins what the documents say: not only `true` and `false`, also `True`, `TRUE`, `False` and
    `FALSE`, which the YAML 1.2 core schema reads as booleans (a finding of the verifier)."""
    for word in YAML_12_TRUE:
        assert _read(_from_yaml(_switch_yaml(path, word)), path) is True
    for word in YAML_12_FALSE:
        assert _read(_from_yaml(_switch_yaml(path, word)), path) is False


@pytest.mark.parametrize("path", FLAGS, ids=_dotted)
@pytest.mark.parametrize("word", MIXED_CASE_WORDS)
def test_a_word_of_true_or_false_in_any_other_letter_case_is_refused(
    path: tuple[str, ...], word: str
) -> None:
    from yakiire.core.settings import SettingsError

    with pytest.raises(SettingsError) as caught:
        _from_yaml(_switch_yaml(path, word))
    assert str(caught.value) == f"{_dotted(path)}: expected true or false, got text"


# What the documents say about a switch. Each sentence is checked word for word, it has to name
# all six accepted spellings above, and the old claim ("exactly `true` or `false`") has to be gone.
SWITCH_CLAIMS: Final = (
    (
        "README.md",
        "A switch must be a YAML 1.2 boolean: `true` or `false`, and also `True`, `TRUE`, "
        "`False` and `FALSE`, which YAML 1.2 reads the same way. Any other spelling is refused "
        'and not guessed at: `yes`, `on`, `"false"` and `tRUE` are errors.',
    ),
    (
        "CHANGELOG.md",
        "a switch that is a YAML 1.2 boolean (`true` or `false`, also `True`, `TRUE`, `False` "
        "and `FALSE`; `yes`, `on` and every other spelling are refused)",
    ),
)
OVERCLAIMS: Final = ("A switch must be exactly `true` or `false`", "is exactly `true` or `false`")


@pytest.mark.parametrize(("document", "claim"), SWITCH_CLAIMS)
def test_the_documents_name_every_spelling_of_a_switch_that_is_read(
    document: str, claim: str
) -> None:
    text = " ".join((REPO_ROOT / document).read_text(encoding="utf-8").split())
    assert claim in text
    for word in (*YAML_12_TRUE, *YAML_12_FALSE):
        assert f"`{word}`" in claim
    for overclaim in OVERCLAIMS:
        assert overclaim not in text


SWITCH_VALUES: Final[st.SearchStrategy[object]] = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False)
    | st.text(max_size=8)
    | st.sampled_from(["true", "false", "yes", "no", "on", "off", "True", "False", "1", "0"]),
    lambda children: (
        st.lists(children, max_size=3) | st.dictionaries(st.text(max_size=4), children, max_size=3)
    ),
    max_leaves=8,
)


@hypothesis_settings(max_examples=300, deadline=None)
@given(value=SWITCH_VALUES)
def test_a_switch_is_accepted_if_and_only_if_it_is_a_boolean(value: object) -> None:
    from yakiire.core.settings import SettingsError

    for path in FLAGS:
        raw = _nested(path, value)
        if isinstance(value, bool):
            assert _read(_build(raw), path) is value
            continue
        with pytest.raises(SettingsError) as caught:
            _build(raw)
        assert caught.value.key == _dotted(path)


# --- discover.servers (D-S04-28: checked when the config loads) --------------------------------

VALID_SERVERS: Final = (
    "http://127.0.0.1:8766/mcp",
    "http://localhost:8766/mcp",
    "https://skills.example.com/mcp",
    "https://skills.example.com",
    "https://skills.example.com:8443/mcp",
    "https://skills.example.com:65535/mcp",
    "https://skills.example.com/mcp?x=1",
    "http://[::1]:8766/mcp",
)
SERVER_RULE: Final = (
    "an http:// or https:// URL with a host, "
    "without user name, fragment, space or control character"
)
INVALID_SERVERS: Final[tuple[tuple[str, str], ...]] = (
    ("empty", ""),
    ("no-scheme", "skills.example.com/mcp"),
    ("ftp", "ftp://skills.example.com/mcp"),
    ("file", "file:///etc/hosts"),
    ("uppercase-scheme", "HTTPS://skills.example.com/mcp"),
    ("one-slash", "https:/skills.example.com"),
    ("no-host", "https:///mcp"),
    ("port-only", "https://:8443/mcp"),
    ("user-name", "https://alice@skills.example.com/mcp"),
    ("user-and-secret", "https://alice" + ":" + "pw" + "@skills.example.com/mcp"),
    ("empty-user-name", "https://@skills.example.com/mcp"),
    ("backslash-before-at", "https://skills.example.com\\@evil.example/mcp"),
    ("fragment", "https://skills.example.com/mcp#frag"),
    ("empty-fragment", "https://skills.example.com/mcp#"),
    ("space-inside", "https://skills .example.com/mcp"),
    ("space-before", " https://skills.example.com/mcp"),
    ("space-after", "https://skills.example.com/mcp "),
    ("tab", "https://skills.example.com/mcp\t"),
    ("newline", "https://skills.example.com/mcp\n"),
    ("nul", "https://skills.example.com/mcp\x00"),
    ("escape", "https://skills.example.com/\x1b[2J"),
    ("delete", "https://skills.example.com/\x7f"),
    ("c1-control", "https://skills.example.com/\x85"),
    ("no-break-space", "https://skills.example.com/\u00a0"),
    ("bidi-override", "https://skills.example.com/\u202e"),
    ("port-not-a-number", "https://skills.example.com:abc/mcp"),
    ("port-too-big", "https://skills.example.com:99999/mcp"),
    ("port-zero", "https://skills.example.com:0/mcp"),
    ("unclosed-ipv6", "https://[::1/mcp"),
)


@pytest.mark.parametrize("url", VALID_SERVERS)
def test_a_server_url_with_a_scheme_and_a_host_is_accepted_as_it_is(url: str) -> None:
    assert _build({"discover": {"servers": [url]}}).discover.servers == (url,)


def test_the_servers_keep_their_order_and_their_duplicates() -> None:
    urls = ["https://b.example/mcp", "https://a.example/mcp", "https://b.example/mcp"]
    assert _build({"discover": {"servers": urls}}).discover.servers == tuple(urls)


@pytest.mark.parametrize(("label", "url"), INVALID_SERVERS, ids=[r[0] for r in INVALID_SERVERS])
def test_a_server_entry_that_breaks_a_rule_is_refused_without_being_shown(
    label: str, url: str
) -> None:
    error = _refused({"discover": {"servers": ["https://ok.example/mcp", url]}})
    assert error.key == "discover.servers[1]"
    assert str(error) == f"discover.servers[1]: expected {SERVER_RULE}"


class _PrintsAsAUrl:
    """Not text, but it prints as a URL that would be accepted."""

    def __str__(self) -> str:
        return "https://ok.example/mcp"


@pytest.mark.parametrize(
    "value", [1, None, True, ["https://ok.example/mcp"], {"u": "x"}, _PrintsAsAUrl()]
)
def test_a_server_entry_that_is_not_text_is_refused_at_its_index(value: object) -> None:
    error = _refused({"discover": {"servers": ["https://ok.example/mcp", value, "nope"]}})
    assert (error.key, str(error)) == (
        "discover.servers[1]",
        f"discover.servers[1]: expected {SERVER_RULE}",
    )


BARE_VALUES: Final[tuple[tuple[str, object, str], ...]] = (
    ("text", "https://ok.example/mcp", "text"),
    ("number", 1, "a number"),
    ("null", None, "null"),
    ("true", True, "true or false"),
    ("mapping", {"a": "https://ok.example/mcp"}, "a mapping"),
)


@pytest.mark.parametrize(("value", "kind"), _rows(BARE_VALUES))
def test_the_server_list_must_be_a_list_not_a_bare_value(value: object, kind: str) -> None:
    """A single URL as text is refused, not turned into a list of one (fail closed)."""
    error = _refused({"discover": {"servers": value}})
    assert error.key == "discover.servers"
    assert str(error) == f"discover.servers: expected a list of text, got {kind}"


# --- what a message says: a fixed order, no value, nothing a terminal could act on -------------


def test_problems_are_looked_for_in_a_fixed_order() -> None:
    """Unknown top-level key first (first in the file), then the sections in schema order, then
    inside a section an unknown key before a bad value, `scanner.approve_without_tty` before
    `scanner.skillspector`, and `discover.peer` before `discover.servers`."""
    bad = {"approve_without_tty": "x"}
    assert _refused({"scanner": bad, "discover": {"peer": 5}, "bogus": 1}).key == "bogus"
    assert _refused({"zeta": 1, "alpha": 2}).key == "zeta"
    assert _refused({"alpha": 2, "zeta": 1}).key == "alpha"
    assert _refused({"scanner": bad, "discover": {"peer": 5}}).key == "discover.peer"
    assert _refused({"ablate": 1, "papercuts": 1}).key == "papercuts"
    assert _refused({"scanner": 1, "signals": 1}).key == "signals"
    assert _refused({"scanner": {**bad, "typo": 1}}).key == "scanner.typo"
    deeper = {"skillspector": {"enabled": "x", "typo": 1}}
    assert _refused({"scanner": deeper}).key == "scanner.skillspector.typo"
    both = {"skillspector": {"enabled": "x"}, **bad}
    assert _refused({"scanner": both}).key == "scanner.approve_without_tty"
    two = {"servers": "x", "peer": {"enabled": "x"}}
    assert _refused({"discover": two}).key == "discover.peer.enabled"


def test_a_message_never_repeats_the_value_it_refused() -> None:
    for raw in (
        {"scanner": {"approve_without_tty": LEAK}},
        {"scanner": {"skillspector": {"osv_ack": LEAK}}},
        {"discover": {"peer": LEAK}},
        {"discover": {"servers": LEAK}},
        {"discover": {"servers": [f"https://{LEAK}.example/ mcp"]}},
        {"scanner": LEAK},
        {"papercuts": LEAK},
        {"trace": LEAK},
    ):
        assert LEAK not in str(_refused(raw))


def test_a_key_is_shown_with_every_control_character_escaped() -> None:
    error = _refused({"scanner": {"\x1b[2Jboom\n\u202e": 1}})
    assert error.key == "scanner.\\x1b[2Jboom\\n\\u202e"
    assert not {"\x1b", "\n", "\u202e"} & set(str(error))


def test_a_long_key_is_cut_before_it_is_escaped_and_shown_with_three_dots() -> None:
    cut = "k" * SHOWN_KEY_CHARS + "..."
    top = _refused({"k" * 10_000: 1})
    assert top.key == cut
    assert len(str(top)) < 200
    assert _refused({"scanner": {"k" * 10_000: 1}}).key == f"scanner.{cut}"
    assert _refused({"k" * SHOWN_KEY_CHARS: 1}).key == "k" * SHOWN_KEY_CHARS
    assert _refused({"\n" * 10_000: 1}).key == "\\n" * SHOWN_KEY_CHARS + "..."


def test_the_same_problem_gives_the_same_message_every_time() -> None:
    raw = {"scanner": {"approve_without_tty": "yes", "skillspector": {"typo": 1}}, "zeta": 1}
    assert len({str(_refused(raw)) for _ in range(5)}) == 1


def test_an_error_is_a_config_error_with_exit_code_2_and_survives_a_copy() -> None:
    from yakiire.core.errors import ConfigError
    from yakiire.core.settings import SettingsError

    error = _refused({"scanner": {"approve_without_tty": "yes"}})
    assert isinstance(error, ConfigError)
    assert error.exit_code == 2
    assert (error.key, error.reason) == (
        "scanner.approve_without_tty",
        "expected true or false, got text",
    )
    assert error.args == (error.key, error.reason)
    again = copy.deepcopy(error)
    assert isinstance(again, SettingsError)
    assert (again.key, again.reason, str(again)) == (error.key, error.reason, str(error))


# --- immutability ---------------------------------------------------------------------------


def test_every_settings_type_is_a_frozen_slotted_dataclass() -> None:
    from yakiire.core.settings import (
        DiscoverSettings,
        PeerSettings,
        ScannerSettings,
        Settings,
        SkillSpectorSettings,
    )

    full = _from_yaml(FULL_FILE)
    items: list[tuple[Any, Any]] = [
        (Settings, full),
        (DiscoverSettings, full.discover),
        (PeerSettings, full.discover.peer),
        (ScannerSettings, full.scanner),
        (SkillSpectorSettings, full.scanner.skillspector),
    ]
    for cls, item in items:
        assert type(item) is cls
        assert not hasattr(item, "__dict__"), cls
        for field in fields(cls):
            with pytest.raises(FrozenInstanceError):
                setattr(item, field.name, getattr(item, field.name))
        with pytest.raises((AttributeError, TypeError)):  # which of the two depends on the Python
            cast(Any, item).brand_new = 1
        with pytest.raises(FrozenInstanceError):
            delattr(item, fields(cls)[0].name)


def test_item_assignment_on_a_section_raises() -> None:
    settings = _from_yaml(FULL_FILE)
    for section in (settings.papercuts, settings.signals, settings.ablate):
        with pytest.raises(TypeError):
            cast(MutableMapping[str, object], section)["mode"] = "remote"
        with pytest.raises(TypeError):
            del cast(MutableMapping[str, object], section)["mode"]
    caps = settings.papercuts["caps"]
    assert isinstance(caps, MappingProxyType)
    with pytest.raises(TypeError):
        cast(MutableMapping[str, object], caps)["lines"] = 99
    flush = cast(Mapping[str, object], settings.papercuts["flush"])
    assert flush["backoff_s"] == (1, 2, 4, 8, 16)  # a list is a tuple here
    for typed in (settings.scanner, settings.discover, settings.discover.peer):
        with pytest.raises(TypeError):
            cast(Any, typed)["approve_without_tty"] = True


def test_a_settings_made_by_hand_freezes_its_mappings_too() -> None:
    from yakiire.core.settings import Settings

    inner: dict[str, object] = {"k": [1, 2]}
    settings = Settings(papercuts={"a": inner})
    inner["k"] = "changed"
    assert isinstance(settings.papercuts, MappingProxyType)
    assert _thaw(settings.papercuts) == {"a": {"k": [1, 2]}}
    with pytest.raises(TypeError):
        cast(MutableMapping[str, object], settings.papercuts)["b"] = 1


def test_the_result_does_not_share_anything_with_the_input_and_the_input_is_not_changed() -> None:
    caps: dict[str, object] = {"lines": 6}
    owners = ["a"]
    servers = ["http://a.example/mcp"]
    raw: dict[str, object] = {
        "papercuts": {"caps": caps, "owners": owners},
        "discover": {"servers": servers},
    }
    before = copy.deepcopy(raw)
    settings = _build(raw)
    assert raw == before
    caps["lines"] = 99
    owners.append("b")
    servers.append("http://b.example/mcp")
    assert _thaw(settings.papercuts) == {"caps": {"lines": 6}, "owners": ["a"]}
    assert settings.discover.servers == ("http://a.example/mcp",)


def test_freeze_mapping_copies_and_freezes_all_the_way_down() -> None:
    """`strictyaml.freeze_mapping` is what a `Settings` and a `MappingLoad` freeze with."""
    from yakiire.core.strictyaml import freeze_mapping

    leaf: dict[str, object] = {"deep": {2, 3}}
    original: dict[str, object] = {"a": {"k": [1, leaf]}, "t": (1, [2])}
    frozen = freeze_mapping(original)
    assert isinstance(frozen, MappingProxyType)
    a = cast(Mapping[str, object], frozen["a"])
    assert a["k"] == (1, MappingProxyType({"deep": frozenset({2, 3})}))
    assert frozen["t"] == (1, (2,))
    leaf["deep"] = "changed"
    assert a["k"] == (1, MappingProxyType({"deep": frozenset({2, 3})}))
    assert original == {"a": {"k": [1, {"deep": "changed"}]}, "t": (1, [2])}
    with pytest.raises(TypeError):
        cast(MutableMapping[str, object], a)["x"] = 1


# --- importing it costs nothing, and it does nothing to the world --------------------------------


def _probe(code: str, *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *flags, "-c", code], capture_output=True, text=True, cwd=SRC, check=False
    )


def test_the_module_imports_with_only_the_standard_library() -> None:
    result = _probe("import yakiire.core.settings", "-S")
    assert result.returncode == 0, result.stderr


def test_building_settings_loads_no_yaml_library_and_none_of_the_other_lanes() -> None:
    """OD12: `security` may later import `settings`, so it must not pull the skill format in."""
    code = (
        "import sys\n"
        "from yakiire.core.settings import settings_from_mapping\n"
        "settings_from_mapping({'scanner': {'approve_without_tty': True}})\n"
        "banned = ('yakiire.core.skillfmt', 'yakiire.core.lint', 'yakiire.security',\n"
        "          'yakiire.telemetry', 'yakiire.cli', 'typer', 'ruamel', 'markdown_it')\n"
        "print(sorted(m for m in sys.modules if m.startswith(banned)))\n"
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[]"


def test_building_settings_touches_no_file_no_socket_and_no_process() -> None:
    """The audit hook is shown to work: an `open` made afterwards is recorded."""
    code = (
        "import sys\n"
        "from yakiire.core.settings import settings_from_mapping\n"
        "events = []\n"
        "sys.addaudithook(lambda event, args: events.append(event))\n"
        "settings_from_mapping({'discover': {'servers': ['https://a.example:8443/mcp']},\n"
        "                       'scanner': {'skillspector': {'enabled': True}}, 'papercuts': {}})\n"
        "world = ('open', 'os.', 'socket.', 'subprocess.', 'shutil.', 'sqlite3.', 'urllib.')\n"
        "during = [e for e in events if e.startswith(world)]\n"
        "open(sys.executable, 'rb').close()\n"
        "print(during, 'open' in events)\n"
    )
    result = _probe(code)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[] True"
