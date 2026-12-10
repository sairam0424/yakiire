"""settings_file: `load_settings(home)` reads `<home>/config.yaml`, and only that file.

ORACLES. The size limit is the literal value of the specification: "256 KiB" (BUILD-SPEC 3.1, the
row of `$YAKIIRE_HOME/config.yaml`, and OD-X2), read as OD13 reads it: at most 262,144 bytes,
inclusive, counted in bytes. The defaults are those of the specification (S12 line 258, D-S12-11,
D-S04-14, BUILD-SPEC 3.1), as in test_settings.py: the four switches are false and
`discover.servers` is empty. "A project file cannot set them" is D-S12-11: the one file that is read
is `<home>/config.yaml`, never a file of the working folder, of the scanned skill folder, of
`<repo>/.yakiire/` or of a parent folder. "Each ends within 10 s" is the text of IC-14 for a named
pipe, a link to `/dev/zero` and a sparse file, applied to the configuration file. The line and
column in the one whole-message test were counted by hand from the text of the file.

DECISIONS PINNED. OD18 (the file is adopted). OD13 (default): the file is read through
`safeio.read_untrusted_text`, so a link, a pipe or a folder with that name is refused, and so is
a file over the limit; a missing file is not an error; a bad file is a `ConfigError`, exit code 2.
The loader is given the folder and never looks it up: where the folder is (`--home`,
`$YAKIIRE_HOME`, `~/.yakiire`) is the business of the caller, and a relative folder is refused
because it would mean the working folder.
"""

import json
import os
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.support.adversarial import alias_bomb, deep_flow_yaml
from tests.support.paths import SRC
from yakiire.core.errors import ConfigError
from yakiire.core.safeio import Reason, UnsafeFile
from yakiire.core.settings import (
    DiscoverSettings,
    PeerSettings,
    ScannerSettings,
    Settings,
    SettingsError,
    SkillSpectorSettings,
)

FILENAME: Final = "config.yaml"
LIMIT_BYTES: Final = 262_144  # 256 KiB, inclusive (OD13)
TEN_SECONDS: Final = 10.0
COMMENT_LINE_BYTES: Final = 64
SPARSE_BYTES: Final = 1 << 30
EXIT_USAGE: Final = 2
APPROVAL_ON: Final = "scanner:\n  approve_without_tty: true\n"
LEAK: Final = "leaky-sentinel"  # a marker that no message may repeat
WRITE_BITS: Final = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

# The four switches of the specification, as paths from the `Settings` object.
FLAGS: Final[tuple[tuple[str, ...], ...]] = (
    ("scanner", "approve_without_tty"),
    ("scanner", "skillspector", "enabled"),
    ("scanner", "skillspector", "osv_ack"),
    ("discover", "peer", "enabled"),
)
FULL_FILE: Final = """\
discover:
  peer: {enabled: true}
  servers: [https://a.example:8443/mcp, http://b.example/mcp]
papercuts: {mode: local, caps: {lines: 6}}
signals: {repos: []}
scanner:
  approve_without_tty: true
  skillspector: {enabled: true, osv_ack: true}
ablate: {primary_models: [model-a]}
"""


@dataclass(frozen=True, slots=True)
class Outcome:
    """What a child process that called `load_settings` reported."""

    error: str | None
    exit_code: int | None


def _load(home: Path) -> Settings:
    from yakiire.core.settings_file import load_settings

    return load_settings(home)


def _refusal(home: Path) -> ConfigError:
    with pytest.raises(ConfigError) as caught:
        _load(home)
    return caught.value


def _home(root: Path, content: bytes | str | None = None) -> Path:
    """A state folder under `root`, holding a `config.yaml` of that content unless it is None."""
    home = root / "home"
    home.mkdir()
    if content is not None:
        data = content.encode("utf-8") if isinstance(content, str) else content
        (home / FILENAME).write_bytes(data)
    return home


def _read(settings: Settings, path: tuple[str, ...]) -> object:
    current: object = settings
    for name in path:
        current = getattr(current, name)
    return current


def _dotted(path: tuple[str, ...]) -> str:
    return ".".join(path)


def _switch_on(path: tuple[str, ...]) -> str:
    """A file that sets only the switch at `path` to true."""
    lines = [f"{'  ' * depth}{name}:" for depth, name in enumerate(path[:-1])]
    lines.append(f"{'  ' * (len(path) - 1)}{path[-1]}: true")
    return "\n".join(lines) + "\n"


def _padded(content: str, size: int) -> bytes:
    """`content` followed by comment lines, up to exactly `size` bytes."""
    body = content.encode("utf-8")
    lines, rest = divmod(size - len(body), COMMENT_LINE_BYTES)
    filler = (b"#" * (COMMENT_LINE_BYTES - 1) + b"\n") * lines + b"#" * rest
    return body + filler


CHILD_LOAD: Final = """
import json
import sys
from pathlib import Path

from yakiire.core.errors import ConfigError
from yakiire.core.settings_file import load_settings

try:
    load_settings(Path(sys.argv[1]))
    result = {"error": None, "exit_code": None}
except ConfigError as error:
    result = {"error": str(error), "exit_code": error.exit_code}
print(json.dumps(result))
"""


def _in_a_child(home: Path) -> Outcome:
    """`load_settings(home)` in a child process that must end within ten seconds."""
    try:
        done = subprocess.run(
            [sys.executable, "-c", CHILD_LOAD, str(home)],
            capture_output=True,
            text=True,
            cwd=SRC,
            timeout=TEN_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"load_settings did not end within {TEN_SECONDS:.0f} s")
    assert done.returncode == 0, done.stderr
    reported = json.loads(done.stdout)
    return Outcome(error=reported["error"], exit_code=reported["exit_code"])


# --- the name, the size limit and the place -------------------------------------------------------


def test_the_file_is_called_config_yaml_and_may_be_256_kib() -> None:
    from yakiire.core.settings_file import (
        CONFIG_FILENAME,
        MAX_CONFIG_BYTES,
        config_path,
    )

    assert CONFIG_FILENAME == FILENAME
    assert MAX_CONFIG_BYTES == LIMIT_BYTES == 256 * 1024
    assert config_path(Path("/some/home")) == Path("/some/home/config.yaml")


# --- no file: the defaults ------------------------------------------------------------------------


def _empty_folder(root: Path) -> Path:
    return _home(root)


def _no_such_folder(root: Path) -> Path:
    return root / "no" / "such" / "home"


def _folder_is_a_file(root: Path) -> Path:
    path = root / "a-file"
    path.write_text("not a folder", encoding="utf-8")
    return path


def _folder_is_under_a_file(root: Path) -> Path:
    return _folder_is_a_file(root) / "home"


ABSENT: Final[dict[str, Callable[[Path], Path]]] = {
    "folder-without-the-file": _empty_folder,
    "folder-does-not-exist": _no_such_folder,
    "folder-is-a-file": _folder_is_a_file,
    "folder-is-under-a-file": _folder_is_under_a_file,
}


@pytest.mark.parametrize("make", ABSENT.values(), ids=list(ABSENT))
def test_a_file_that_is_not_there_gives_the_defaults(
    tmp_path: Path, make: Callable[[Path], Path]
) -> None:
    """S12 line 258, D-S12-11, D-S04-14, BUILD-SPEC 3.1: every switch off, no server allowed."""
    settings = _load(make(tmp_path))
    assert [_read(settings, flag) for flag in FLAGS] == [False, False, False, False]
    assert settings.discover.servers == ()
    assert settings == Settings()


def test_looking_for_the_file_creates_nothing(tmp_path: Path) -> None:
    missing = tmp_path / "no-state-folder"
    _load(missing)
    assert not missing.exists()
    empty = _home(tmp_path)
    _load(empty)
    assert list(empty.iterdir()) == []


# --- a file that is there ----------------------------------------------------------------------


def test_a_full_valid_file_comes_back_as_the_typed_values(tmp_path: Path) -> None:
    settings = _load(_home(tmp_path, FULL_FILE))
    assert settings == Settings(
        discover=DiscoverSettings(
            peer=PeerSettings(enabled=True),
            servers=("https://a.example:8443/mcp", "http://b.example/mcp"),
        ),
        papercuts={"mode": "local", "caps": {"lines": 6}},
        signals={"repos": []},
        scanner=ScannerSettings(
            approve_without_tty=True,
            skillspector=SkillSpectorSettings(enabled=True, osv_ack=True),
        ),
        ablate={"primary_models": ["model-a"]},
    )


@pytest.mark.parametrize("path", FLAGS, ids=_dotted)
def test_each_switch_is_read_from_the_file_and_the_others_stay_off(
    tmp_path: Path, path: tuple[str, ...]
) -> None:
    settings = _load(_home(tmp_path, _switch_on(path)))
    assert [_read(settings, flag) for flag in FLAGS] == [flag == path for flag in FLAGS]


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"\n\n  \n",
        b"# only a comment\n",
        b"scanner: {}\n",
        b"scanner:\n  skillspector: {}\ndiscover:\n  peer: {}\n",
    ],
    ids=[
        "empty",
        "blank-lines",
        "comment-only",
        "empty-section",
        "empty-nested-sections",
    ],
)
def test_a_file_with_nothing_to_set_gives_the_defaults(tmp_path: Path, content: bytes) -> None:
    assert _load(_home(tmp_path, content)) == Settings()


@pytest.mark.parametrize(
    "content",
    [
        b"\xef\xbb\xbf" + APPROVAL_ON.encode("utf-8"),
        APPROVAL_ON.replace("\n", "\r\n").encode(),
    ],
    ids=["byte-order-mark", "crlf-line-ends"],
)
def test_a_file_that_an_editor_on_windows_wrote_is_read(tmp_path: Path, content: bytes) -> None:
    assert _load(_home(tmp_path, content)).scanner.approve_without_tty is True


def test_a_symbolic_link_as_the_state_folder_is_followed(tmp_path: Path) -> None:
    """Only the last component is checked: `~/.yakiire` may be a link to a folder of dotfiles."""
    real = _home(tmp_path, APPROVAL_ON)
    link = tmp_path / "link-to-the-folder"
    link.symlink_to(real)
    assert _load(link).scanner.approve_without_tty is True


# --- the size limit: 256 KiB, in bytes, inclusive -----------------------------------------------


def test_a_file_of_exactly_256_kib_is_read(tmp_path: Path) -> None:
    data = _padded(APPROVAL_ON, LIMIT_BYTES)
    assert len(data) == LIMIT_BYTES
    assert _load(_home(tmp_path, data)).scanner.approve_without_tty is True


def test_a_file_one_byte_over_is_refused_and_the_message_names_the_file(
    tmp_path: Path,
) -> None:
    data = _padded(APPROVAL_ON, LIMIT_BYTES + 1)
    assert len(data) == LIMIT_BYTES + 1
    home = _home(tmp_path, data)
    error = _refusal(home)
    assert error.exit_code == EXIT_USAGE
    assert str(error).startswith(f"{home / FILENAME}: ")
    assert "larger than 262144 bytes" in str(error)


def test_the_size_is_counted_in_bytes_not_in_characters(tmp_path: Path) -> None:
    text = "#" + "é" * (LIMIT_BYTES // 2) + "\n"  # 131,074 characters, 262,146 bytes
    assert len(text) < LIMIT_BYTES < len(text.encode("utf-8"))
    assert "larger than 262144 bytes" in str(_refusal(_home(tmp_path, text)))


def test_the_message_of_a_file_over_the_limit_gives_the_limit_in_bytes_and_in_kib(
    tmp_path: Path,
) -> None:
    home = _home(tmp_path, _padded(APPROVAL_ON, LIMIT_BYTES + 1))
    message = str(_refusal(home))
    assert message == f"{home / FILENAME}: larger than 262144 bytes (256 KiB)"


# --- a file that is not what it seems: a refusal, never a hang ----------------------------------


def _link_to_a_valid_file(config: Path) -> None:
    target = config.parent.parent / "elsewhere.yaml"
    target.write_text(APPROVAL_ON, encoding="utf-8")
    config.symlink_to(target)


def _link_to_nothing(config: Path) -> None:
    config.symlink_to(config.parent.parent / "nothing-there")


def _link_to_zero(config: Path) -> None:
    config.symlink_to("/dev/zero")


def _directory(config: Path) -> None:
    config.mkdir()


def _named_pipe(config: Path) -> None:
    os.mkfifo(config)


def _bytes(content: bytes) -> Callable[[Path], None]:
    def build(config: Path) -> None:
        config.write_bytes(content)

    return build


REFUSED: Final[dict[str, tuple[Callable[[Path], None], Reason]]] = {
    "link-to-a-valid-file": (_link_to_a_valid_file, "symlink"),
    "link-to-nothing": (_link_to_nothing, "symlink"),
    "link-to-dev-zero": (_link_to_zero, "symlink"),
    "folder": (_directory, "not_regular"),
    "named-pipe": (_named_pipe, "not_regular"),
    "nul-byte": (_bytes(b"scanner: {}\n\x00"), "not_text"),
    "not-utf-8": (_bytes(b"scanner: {}\n# \xff\xfe\n"), "not_text"),
}
NEEDS: Final[dict[str, pytest.MarkDecorator]] = {
    "link-to-dev-zero": pytest.mark.skipif(
        not Path("/dev/zero").exists(), reason="no /dev/zero on this system"
    ),
    "named-pipe": pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here"),
}


@pytest.mark.parametrize(
    "name", [pytest.param(name, marks=NEEDS.get(name, [])) for name in REFUSED]
)
def test_a_file_that_is_not_a_plain_text_file_is_a_config_error_within_ten_seconds(
    tmp_path: Path, name: str
) -> None:
    """IC-14 for the configuration file; the message is the one of safeio for that reason."""
    build, reason = REFUSED[name]
    home = _home(tmp_path)
    build(home / FILENAME)
    outcome = _in_a_child(home)
    assert outcome.exit_code == EXIT_USAGE
    assert outcome.error == str(UnsafeFile(reason, str(home / FILENAME)))


def test_a_sparse_file_of_a_gibibyte_is_refused_as_too_large_within_ten_seconds(
    tmp_path: Path,
) -> None:
    home = _home(tmp_path)
    try:
        with (home / FILENAME).open("wb") as handle:
            handle.truncate(SPARSE_BYTES)
    except OSError as exc:
        pytest.skip(f"this file system cannot make a {SPARSE_BYTES}-byte sparse file: {exc}")
    outcome = _in_a_child(home)
    assert outcome.exit_code == EXIT_USAGE
    assert outcome.error is not None
    assert outcome.error.startswith(f"{home / FILENAME}: larger than 262144 bytes")


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root reads a file whatever its mode",
)
@pytest.mark.parametrize("what", ["the file", "the folder"])
def test_a_file_that_cannot_be_read_is_an_error_and_not_a_missing_file(
    tmp_path: Path, what: str
) -> None:
    """A permission error must never read as "no file, so the defaults"."""
    home = _home(tmp_path, APPROVAL_ON)
    locked = home / FILENAME if what == "the file" else home
    locked.chmod(0)
    try:
        error = _refusal(home)
    finally:
        locked.chmod(0o700 if locked.is_dir() else 0o600)
    assert error.exit_code == EXIT_USAGE
    assert str(error) == str(UnsafeFile("unreadable", str(home / FILENAME)))


# --- a text the strict reader refuses: the place, the reason, and none of the source ------------

YAML_REFUSED: Final[dict[str, tuple[str, str]]] = {
    "alias": (f"base: &x [{LEAK}]\nuse: *x\n", "YAML aliases are not allowed"),
    "alias-bomb": (alias_bomb(), "YAML aliases are not allowed"),
    "merge-key": (
        f"base: &x {{a: {LEAK}}}\nuse:\n  <<: *x\n",
        "YAML aliases are not allowed",
    ),
    "duplicate-key": (f"{LEAK}: 1\n{LEAK}: 2\n", "a key appears twice in one mapping"),
    "custom-tag": (
        f"scanner: !!python/object:os.system {LEAK}\n",
        "custom YAML tags are not allowed",
    ),
    "root-list": (f"- {LEAK}\n", "the file must be a mapping of keys to values"),
    "root-scalar": (f"{LEAK}\n", "the file must be a mapping of keys to values"),
    "syntax-error": (f"{LEAK}: [a, b\nc: d\n", "YAML syntax error"),
    "flow-nesting": (
        deep_flow_yaml(),
        "flow collections are nested more than 32 levels deep",
    ),
    "indent": (
        f"a:\n{' ' * 70}{LEAK}: 1\n",
        "a line is indented by more than 64 spaces",
    ),
    "non-text-key": (f"1: {LEAK}\n", "a top-level key must be text"),
}


@pytest.mark.parametrize("name", YAML_REFUSED)
def test_a_text_the_strict_reader_refuses_is_a_config_error_that_says_where_and_why(
    tmp_path: Path, name: str
) -> None:
    text, reason = YAML_REFUSED[name]
    home = _home(tmp_path, text)
    message = str(_refusal(home))
    assert message.startswith(f"{home / FILENAME}: line ")
    assert ", column " in message
    assert message.endswith(reason)
    assert LEAK not in message


def test_the_message_of_a_refused_text_is_the_path_the_place_and_the_fixed_reason(
    tmp_path: Path,
) -> None:
    """Lines and columns count from 1: the second `leaky-sentinel` starts at line 2, column 1."""
    home = _home(tmp_path, f"{LEAK}: 1\n{LEAK}: 2\n")
    error = _refusal(home)
    assert error.exit_code == EXIT_USAGE
    assert str(error) == (
        f"{home / FILENAME}: line 2, column 1: a key appears twice in one mapping"
    )


def test_an_alias_is_found_before_anything_is_expanded_and_the_file_is_refused(
    tmp_path: Path,
) -> None:
    home = _home(tmp_path, f"base: &x [{LEAK}]\nuse: *x\n")
    assert str(_refusal(home)) == (
        f"{home / FILENAME}: line 2, column 6: YAML aliases are not allowed"
    )


# --- a text the schema refuses: the file, the dotted key, what was expected ---------------------

SCHEMA_REFUSED: Final[dict[str, tuple[str, str]]] = {
    "word-yes": (
        f"scanner:\n  approve_without_tty: {LEAK}\n",
        "scanner.approve_without_tty: expected true or false, got text",
    ),
    "quoted-false": (
        'scanner:\n  approve_without_tty: "false"\n',
        "scanner.approve_without_tty: expected true or false, got text",
    ),
    "number": (
        "scanner:\n  skillspector:\n    osv_ack: 1\n",
        "scanner.skillspector.osv_ack: expected true or false, got a number",
    ),
    "typo-in-a-section": (
        "scanner:\n  approve_wihtout_tty: true\n",
        "scanner.approve_wihtout_tty: unknown key; the keys here are "
        "approve_without_tty, skillspector",
    ),
    "trace-is-not-supported-yet": (
        "trace: {content: {enabled: true}}\n",
        "trace: not supported in this version",
    ),
    "unknown-top-level-key": (
        f"{LEAK}: 1\n",
        f"{LEAK}: unknown key; the keys here are discover, papercuts, signals, scanner, ablate",
    ),
}


@pytest.mark.parametrize("name", SCHEMA_REFUSED)
def test_a_value_the_schema_refuses_is_a_config_error_that_names_the_file_and_the_key(
    tmp_path: Path, name: str
) -> None:
    text, reason = SCHEMA_REFUSED[name]
    home = _home(tmp_path, text)
    error = _refusal(home)
    assert error.exit_code == EXIT_USAGE
    assert str(error) == f"{home / FILENAME}: {reason}"


def test_a_refused_value_is_never_repeated_in_the_message(tmp_path: Path) -> None:
    text, _ = SCHEMA_REFUSED["word-yes"]
    assert LEAK not in str(_refusal(_home(tmp_path, text)))


# --- the two ways back to the YAML 1.1 words: a %YAML directive and an explicit tag -------------
#
# YAML 1.2 reads `yes` and `on` as text, and the settings refuse text for a switch (OD12, D-S01-2).
# The library reads them as booleans under a `%YAML 1.1` directive, and its `!!bool` constructor
# knows them, quoted or not. A file that does either is refused, for each of the four switches.

VERSION_MESSAGE: Final = "a %YAML directive may only name version 1.2"
TAG_MESSAGE: Final = "a scalar may not carry an explicit YAML tag, except !!str"
DIRECTIVE_1_1: Final = "%YAML 1.1\n---\n"
BOOL_TAGGED: Final = {
    "bool-tag-on-yes": "!!bool yes",
    "bool-tag-on-on": "!!bool on",
    "bool-tag-on-a-quoted-true": "!!bool 'true'",
    "bool-tag-on-the-canonical-true": "!!bool true",
    "bool-tag-verbatim": "!<tag:yaml.org,2002:bool> true",
}


def _switch_as(path: tuple[str, ...], value: str, prologue: str = "") -> str:
    """A file that sets only the switch at `path` to `value` as written, after `prologue`."""
    lines = [f"{'  ' * depth}{name}:" for depth, name in enumerate(path[:-1])]
    lines.append(f"{'  ' * (len(path) - 1)}{path[-1]}: {value}")
    return prologue + "\n".join(lines) + "\n"


@pytest.mark.parametrize("word", ["yes", "on"])
@pytest.mark.parametrize("path", FLAGS, ids=_dotted)
def test_a_yaml_1_1_directive_cannot_turn_a_switch_on_with_a_word(
    tmp_path: Path, path: tuple[str, ...], word: str
) -> None:
    home = _home(tmp_path, _switch_as(path, word, DIRECTIVE_1_1))
    error = _refusal(home)
    assert error.exit_code == EXIT_USAGE
    assert str(error) == f"{home / FILENAME}: line 1, column 1: {VERSION_MESSAGE}"


@pytest.mark.parametrize("spelling", BOOL_TAGGED.values(), ids=list(BOOL_TAGGED))
@pytest.mark.parametrize("path", FLAGS, ids=_dotted)
def test_an_explicit_bool_tag_cannot_turn_a_switch_on(
    tmp_path: Path, path: tuple[str, ...], spelling: str
) -> None:
    text = _switch_as(path, spelling)
    line = len(path)  # the switch is the last line of the file, one line per key of its path
    column = text.splitlines()[line - 1].index("!") + 1
    home = _home(tmp_path, text)
    error = _refusal(home)
    assert error.exit_code == EXIT_USAGE
    assert str(error) == f"{home / FILENAME}: line {line}, column {column}: {TAG_MESSAGE}"


@pytest.mark.parametrize("path", FLAGS, ids=_dotted)
def test_a_yaml_1_2_directive_and_a_plain_true_still_open_the_switch(
    tmp_path: Path, path: tuple[str, ...]
) -> None:
    home = _home(tmp_path, _switch_as(path, "true", "%YAML 1.2\n---\n"))
    assert _read(_load(home), path) is True


def test_a_str_tag_on_a_text_value_is_still_read(tmp_path: Path) -> None:
    home = _home(tmp_path, "discover:\n  servers: [!!str https://a.example/mcp]\n")
    assert _load(home).discover.servers == ("https://a.example/mcp",)


def test_a_str_tag_on_a_word_does_not_make_it_a_boolean(tmp_path: Path) -> None:
    home = _home(tmp_path, "scanner:\n  approve_without_tty: !!str true\n")
    assert str(_refusal(home)) == (
        f"{home / FILENAME}: scanner.approve_without_tty: expected true or false, got text"
    )


def test_a_reader_that_gives_neither_a_mapping_nor_a_problem_is_refused_not_defaulted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reader promises one of the two; if it ever gave neither, the gates must not open."""
    from yakiire.core import settings_file
    from yakiire.core.strictyaml import MappingLoad

    monkeypatch.setattr(settings_file, "load_mapping", lambda text: MappingLoad(None, None))
    home = _home(tmp_path, APPROVAL_ON)
    error = _refusal(home)
    assert error.exit_code == EXIT_USAGE
    assert str(error) == f"{home / FILENAME}: the text could not be read as a mapping"


def test_only_a_file_that_was_not_there_counts_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read that fails for another reason is an error even if the operating system's error
    behind it is a missing file (a file that vanished while it was being read)."""
    from yakiire.core import settings_file

    def vanished(path: Path, *, max_bytes: int) -> str:
        raise UnsafeFile("changed", str(path)) from FileNotFoundError()

    monkeypatch.setattr(settings_file, "read_untrusted_text", vanished)
    home = _home(tmp_path, APPROVAL_ON)
    assert str(_refusal(home)) == str(UnsafeFile("changed", str(home / FILENAME)))


@pytest.mark.parametrize(
    "content",
    [
        _padded(APPROVAL_ON, LIMIT_BYTES + 1),
        f"{LEAK}: 1\n{LEAK}: 2\n",
        "scanner: {nope: 1}\n",
    ],
    ids=["too-large", "yaml-problem", "schema-problem"],
)
def test_the_path_in_a_message_has_its_control_characters_shown_as_escapes(
    tmp_path: Path, content: bytes | str
) -> None:
    home = tmp_path / "h\x1b[2Jx"
    home.mkdir()
    data = content.encode("utf-8") if isinstance(content, str) else content
    (home / FILENAME).write_bytes(data)
    message = str(_refusal(home))
    assert "\x1b" not in message
    assert "h\\x1b[2Jx" in message


@pytest.mark.parametrize(
    ("content", "cause"),
    [
        (_padded(APPROVAL_ON, LIMIT_BYTES + 1), UnsafeFile),
        ("scanner: {nope: 1}\n", SettingsError),
        (f"{LEAK}: 1\n{LEAK}: 2\n", type(None)),
    ],
    ids=["too-large", "schema-problem", "yaml-problem"],
)
def test_a_refusal_keeps_the_error_that_caused_it(
    tmp_path: Path, content: bytes | str, cause: type[object]
) -> None:
    """The reason is not swallowed: a reader of the traceback sees where the message came from."""
    assert type(_refusal(_home(tmp_path, content)).__cause__) is cause


# --- the one place: never the working folder, a project file or the environment ----------------

# name: (folder that holds the file, folder the program works in, file name), under one root.
PLACEMENTS: Final[dict[str, tuple[str, str, str]]] = {
    "working-folder": ("repo/skills/demo", "repo/skills/demo", FILENAME),
    "scanned-skill-folder": ("repo/skills/demo", "repo", FILENAME),
    "repo-state-folder": ("repo/.yakiire", "repo", FILENAME),
    "parent-folder": ("repo", "repo/src/deep", FILENAME),
    "parent-of-the-state-folder": ("state", "repo", FILENAME),
    "folder-inside-the-state-folder": ("state/home/.yakiire", "repo", FILENAME),
    "other-name-in-the-state-folder": ("state/home", "repo", "config.yml"),
}


@pytest.mark.parametrize("name", PLACEMENTS)
def test_a_config_yaml_anywhere_but_in_the_state_folder_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """D-S12-11: a project file cannot set what only the state folder's file may set."""
    holder, work, filename = PLACEMENTS[name]
    home = tmp_path / "state" / "home"
    for folder in (home, tmp_path / holder, tmp_path / work):
        folder.mkdir(parents=True, exist_ok=True)
    (tmp_path / holder / filename).write_text(APPROVAL_ON, encoding="utf-8")
    monkeypatch.chdir(tmp_path / work)
    assert _load(home) == Settings()
    assert _load(home).scanner.approve_without_tty is False
    (home / FILENAME).write_text(APPROVAL_ON, encoding="utf-8")  # the control: here it is read
    assert _load(home).scanner.approve_without_tty is True


def test_neither_the_environment_nor_the_user_folder_is_a_second_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    decoy = tmp_path / "decoy"  # what $YAKIIRE_HOME says
    user = tmp_path / "user"  # what $HOME says
    for folder in (decoy, user / ".yakiire"):
        folder.mkdir(parents=True)
        (folder / FILENAME).write_text(APPROVAL_ON, encoding="utf-8")
    monkeypatch.setenv("YAKIIRE_HOME", str(decoy))
    monkeypatch.setenv("HOME", str(user))
    assert _load(_home(tmp_path)) == Settings()


@pytest.mark.parametrize("given", [".", "home", "../home"])
def test_a_relative_folder_is_refused_and_the_working_folder_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, given: str
) -> None:
    (tmp_path / "home").mkdir()
    for folder in (tmp_path, tmp_path / "home"):
        (folder / FILENAME).write_text(APPROVAL_ON, encoding="utf-8")
    monkeypatch.chdir(tmp_path / "home")
    error = _refusal(Path(given))
    assert error.exit_code == EXIT_USAGE
    assert str(error) == f"the state folder must be an absolute path, got '{given}'"


def test_a_relative_folder_is_shown_with_its_control_characters_escaped() -> None:
    error = _refusal(Path("h\x1b[2Jx"))
    assert str(error) == "the state folder must be an absolute path, got 'h\\x1b[2Jx'"


# --- it only reads ----------------------------------------------------------------------------

AUDIT: Final = """
import json
import sys
from pathlib import Path

from yakiire.core.settings_file import load_settings

home = Path(sys.argv[1])
events = []
WORLD = ("os.mkdir", "os.rename", "os.remove", "os.rmdir", "os.chmod", "os.truncate", "os.symlink",
         "os.link", "shutil.", "subprocess.", "socket.", "sqlite3.", "urllib.")


def hook(event, args):
    if event == "open" and str(args[0]).startswith(str(home)):
        events.append([event, str(args[0]), args[2]])
    elif event.startswith(WORLD):
        events.append([event])


sys.addaudithook(hook)
load_settings(home)
print(json.dumps(events))
"""


def _probe(
    code: str, *flags: str, arguments: tuple[str, ...] = ()
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *flags, "-c", code, *arguments],
        capture_output=True,
        text=True,
        cwd=SRC,
        check=False,
    )


@pytest.mark.parametrize("present", [True, False], ids=["file-present", "file-absent"])
def test_loading_opens_only_the_file_and_only_to_read_it(tmp_path: Path, present: bool) -> None:
    home = _home(tmp_path, APPROVAL_ON if present else None)
    result = _probe(AUDIT, arguments=(str(home),))
    assert result.returncode == 0, result.stderr
    events = json.loads(result.stdout)
    assert [event[:2] for event in events] == [["open", str(home / FILENAME)]]
    assert events[0][2] & WRITE_BITS == 0


# --- importing it costs nothing --------------------------------------------------------------

BANNED: Final = (
    "('ruamel', 'markdown_it', 'typer', 'yakiire.cli', 'yakiire.core.skillfmt',"
    " 'yakiire.core.lint', 'yakiire.security', 'yakiire.telemetry')"
)
LOADED: Final = (
    "import sys\n"
    "from pathlib import Path\n"
    "from yakiire.core.errors import ConfigError\n"
    "from yakiire.core.settings_file import load_settings\n"
    "try:\n"
    "    load_settings(Path(sys.argv[1]))\n"
    "except ConfigError:\n"
    "    pass\n"
    f"print(sorted({{m.split('.')[0] for m in sys.modules if m.startswith({BANNED})}}))\n"
)


def test_the_module_imports_with_only_the_standard_library() -> None:
    result = _probe("import yakiire.core.settings_file", "-S")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "content",
    [None, _padded(APPROVAL_ON, LIMIT_BYTES + 1)],
    ids=["no-file", "file-over-the-limit"],
)
def test_a_missing_or_oversized_file_loads_no_yaml_library_and_no_other_lane(
    tmp_path: Path, content: bytes | None
) -> None:
    """The size is judged before the text is parsed: only a file that may be parsed costs the
    import of the YAML library."""
    result = _probe(LOADED, arguments=(str(_home(tmp_path, content)),))
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[]"


def test_a_file_that_is_parsed_does_load_the_yaml_library_and_nothing_else_of_the_lanes(
    tmp_path: Path,
) -> None:
    """The control of the test above: the probe does see a library that is loaded."""
    result = _probe(LOADED, arguments=(str(_home(tmp_path, APPROVAL_ON)),))
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "['ruamel']"
