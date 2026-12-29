"""A lint report that quotes a file shows a secret in neither its text nor its JSON."""

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.claude_fakes import PRINT_ANSWER, install_fake
from tests.core.lint.cli_helpers import lint
from tests.core.lint.helpers import write_file
from tests.core.redact_helpers import ALNUM, anthropic_key, aws_access_key, github_token, pick
from yakiire.core.lint.catalog import BY_ID
from yakiire.core.lint.claude_validate import MAX_MESSAGE_CHARS, run_validate
from yakiire.core.lint.models import Finding, LintContext, SkillResult
from yakiire.core.lint.rules.fields import shown as quoted
from yakiire.core.lint.runner import Row, RunOutput, build_result
from yakiire.core.skillfmt.frontmatter import MAX_PROBLEM_CHARS, load_frontmatter

MARK: Final = "<redacted>"
DESCRIPTION: Final = "description: Use this skill when the user asks about demo files.\n"
SKILLS: Final = {
    "name": "---\nname: {token}\n" + DESCRIPTION + "---\n\n# Demo\n",
    "unknown-key": "---\nname: demo\n" + DESCRIPTION + "{token}: yes\n---\n\n# Demo\n",
    "link-target": "---\nname: demo\n"
    + DESCRIPTION
    + "---\n\nSee [notes](references/{token}.md).\n",
    "quoting-hint": "---\nname: demo\ndescription: Use this when: {token}\n---\n\n# Demo\n",
}


@pytest.mark.parametrize("case", list(SKILLS))
@pytest.mark.parametrize("flags", [(), ("--json",)], ids=["text", "json"])
def test_a_token_quoted_from_a_skill_is_redacted(
    case: str, flags: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = github_token()
    write_file(tmp_path / "demo", "SKILL.md", SKILLS[case].replace("{token}", token))
    monkeypatch.chdir(tmp_path)
    result = lint("check", "demo", *flags)
    assert MARK in result.stdout
    assert token not in result.stdout + result.stderr


def test_every_quoted_value_of_a_result_is_redacted() -> None:
    token = github_token()
    spec = BY_ID["SK-FM-005"]
    data = {"key": token, "nested": {"listed": [token, 3]}, "count": 2, "flag": None}
    found = Finding(
        spec.id, "warn", f"says {token}", "SKILL.md", 1, 1, hint=f"try {token}", data=data
    )
    result = build_result(
        path="demo",
        scope="skill",
        name=token,
        skill_sha256=None,
        aliases=(),
        stages=None,
        ran=RunOutput((Row(spec, "ran", (found,)),), (), False, False),
        ctx=LintContext(),
        suppress=tuple,
    )
    shown = result.to_dict()
    assert shown["name"] == MARK
    (finding,) = result.findings
    assert (finding.message, finding.hint) == (f"says {MARK}", f"try {MARK}")
    assert finding.to_dict()["data"] == {
        "key": MARK,
        "nested": {"listed": [MARK, 3]},
        "count": 2,
        "flag": None,
    }
    assert token not in repr(shown)


# --- a secret that stands across the place where a quote is cut -----------------------------------

PART: Final = 8  # the shortest piece of a secret that counts as shown
SHORT: Final = "a-" * 15  # what stands before the token, so that the cut falls inside it
LONG: Final = "a-" * 21
LONG_SKILLS: Final = {
    "name": "---\nname: " + LONG + "{token}\n" + DESCRIPTION + "---\n\n# Demo\n",
    "unknown-key": "---\nname: demo\n" + DESCRIPTION + LONG + "{token}: yes\n---\n\n# Demo\n",
    "link-target": "---\nname: demo\n"
    + DESCRIPTION
    + "---\n\nSee [notes](references/"
    + SHORT
    + "{token}.md).\n",
    "quoting-hint": "---\nname: demo\ndescription: Use this when: "
    + "a-" * 13
    + "{token}\n---\n\n# Demo\n",
    "duplicate-key": "---\nname: demo\n"
    + DESCRIPTION
    + (SHORT + "{token}: yes\n") * 2
    + "---\n\n# Demo\n",
}


def shown_parts(output: str, secret: str) -> list[str]:
    pieces = [secret[at : at + PART] for at in range(len(secret) - PART + 1)]
    return [piece for piece in pieces if piece in output]


def jwt() -> str:
    letters = "abcdefghijklmnopqrstuvwxyz"
    return "ey" + pick(letters, 20) + ".ey" + pick(letters, 40) + "." + pick(letters, 30)


def result_with(text: str) -> SkillResult:
    """The result of one finding that quotes `text` in its message, its hint and its data."""
    spec = BY_ID["SK-FM-005"]
    message = f'found "{text}" here'
    found = Finding(spec.id, "warn", message, "SKILL.md", 1, 1, hint=message, data={"key": text})
    return build_result(
        path="demo",
        scope="skill",
        name="demo",
        skill_sha256=None,
        aliases=(),
        stages=None,
        ran=RunOutput((Row(spec, "ran", (found,)),), (), False, False),
        ctx=LintContext(),
        suppress=tuple,
    )


@pytest.mark.parametrize("case", list(LONG_SKILLS))
@pytest.mark.parametrize("flags", [(), ("--json",)], ids=["text", "json"])
def test_a_token_that_stands_across_the_cut_of_a_quote_is_redacted(
    case: str, flags: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = github_token()
    write_file(tmp_path / "demo", "SKILL.md", LONG_SKILLS[case].replace("{token}", token))
    monkeypatch.chdir(tmp_path)
    result = lint("check", "demo", *flags)
    assert MARK in result.stdout
    assert shown_parts(result.stdout + result.stderr, token) == []


# each shape, with the part of it that must stay unseen: a public prefix or a JWT header is not one
SHAPES: Final[dict[str, tuple[Callable[[], str], Callable[[str], str]]]] = {
    "github": (github_token, lambda secret: secret[4:]),
    "aws": (aws_access_key, lambda secret: secret[4:]),
    "anthropic": (anthropic_key, lambda secret: secret[13:]),
    "jwt": (jwt, lambda secret: secret.split(".")[1]),
}


@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("limit", [80, 500])
def test_a_secret_of_a_known_shape_is_redacted_wherever_the_quote_is_cut(
    shape: str, limit: int
) -> None:
    make, hidden_part = SHAPES[shape]
    secret = make()
    hidden = hidden_part(secret)
    for kept in range(secret.index(hidden) + PART, min(len(secret), limit)):
        text = "w " * ((limit - kept) // 2) + " " * ((limit - kept) % 2) + secret
        assert text[:limit].endswith(secret[:kept])
        cut = quoted(text, limit)
        assert shown_parts(cut, hidden) == []
        (finding,) = result_with(cut).findings
        assert shown_parts(f"{finding.message} {finding.hint} {finding.data}", hidden) == []


def test_a_long_quote_with_no_secret_in_it_is_shown_as_it_stands() -> None:
    cut = quoted("plain words in a row " * 10)
    (finding,) = result_with(cut).findings
    assert (finding.message, finding.data) == (f'found "{cut}" here', {"key": cut})


def padding(length: int) -> str:
    return ("w " * length)[:length]


def url_with_a_dot_at(cut: int, head: str, before: int = 0) -> str:
    """A URL with a password, after plain words, whose dot is character `cut` of the value;
    `before` characters of the value stand in front of the returned text."""
    start = "https://u:"
    return padding(cut - before - len(start) - len(head) - 1) + start + head + ".end@example.test"


HINT_LEAD: Final = "Use this when: "
DOTTED_SKILLS: Final = {
    "name": ("---\nname: {url}\n" + DESCRIPTION + "---\n\n# Demo\n", 0),
    "unknown-key": ("---\nname: demo\n" + DESCRIPTION + "{url}: yes\n---\n\n# Demo\n", 0),
    "quoting-hint": (
        "---\nname: demo\ndescription: " + HINT_LEAD + "{url}\n---\n\n# Demo\n",
        len(HINT_LEAD),
    ),
}


@pytest.mark.parametrize("case", list(DOTTED_SKILLS))
@pytest.mark.parametrize("flags", [(), ("--json",)], ids=["text", "json"])
def test_a_url_password_is_redacted_when_the_quote_is_cut_right_after_its_dot(
    case: str, flags: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    head = pick(ALNUM, 20)
    skill, before = DOTTED_SKILLS[case]
    write_file(
        tmp_path / "demo", "SKILL.md", skill.replace("{url}", url_with_a_dot_at(80, head, before))
    )
    monkeypatch.chdir(tmp_path)
    result = lint("check", "demo", *flags)
    assert MARK in result.stdout
    assert shown_parts(result.stdout + result.stderr, head) == []


@pytest.mark.parametrize("flags", [(), ("--json",)], ids=["text", "json"])
def test_a_duplicate_key_with_a_double_quote_in_it_is_redacted_before_it_is_cut(
    flags: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = github_token()
    line = "a-" * 5 + 'x"y-' + "a-" * 10 + token + ": yes\n"
    skill = "---\nname: demo\n" + DESCRIPTION + line * 2 + "---\n\n# Demo\n"
    write_file(tmp_path / "demo", "SKILL.md", skill)
    monkeypatch.chdir(tmp_path)
    result = lint("check", "demo", *flags)
    assert MARK in result.stdout
    assert shown_parts(result.stdout + result.stderr, token) == []


def test_a_message_of_claude_validate_is_redacted_before_it_is_cut(tmp_path: Path) -> None:
    head = pick(ALNUM, 20)
    message = url_with_a_dot_at(MAX_MESSAGE_CHARS, head)
    entry = {"path": "name", "message": message, "code": None}
    document = {
        "success": False,
        "manifest": {"errors": [entry], "warnings": []},
        "contents": [],
    }
    plugin = tmp_path / "plugin"
    plugin.mkdir()
    fake = install_fake(tmp_path / "bin", validate=PRINT_ANSWER, answer=json.dumps(document))
    outcome = run_validate(plugin, claude_bin=os.fspath(fake))
    (found,) = outcome.findings
    assert MARK in found.message
    assert shown_parts(found.message, head) == []


def problem_of_a_tag_handle(handle: str) -> str:
    """The message for a tag handle that was never declared; the library names it in full."""
    (diagnostic,) = load_frontmatter(f"a: !{handle}!x y\n", 2).diagnostics
    return diagnostic.message


def test_the_problem_phrase_of_the_parser_is_redacted_before_it_is_cut() -> None:
    key = aws_access_key()
    plain = problem_of_a_tag_handle("Q")
    words_before = plain.index("Q") - (plain.index(": ") + len(": "))
    filler = "e" * (MAX_PROBLEM_CHARS - PART - 4 - words_before - 1)
    message = problem_of_a_tag_handle(f"{filler}-{key}-")
    assert message.endswith("...")
    assert shown_parts(message, key) == []


@pytest.mark.parametrize("flags", [(), ("--json",)], ids=["text", "json"])
def test_lint_stages_redacts_the_name_it_prints(
    flags: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = github_token()
    write_file(tmp_path / "demo", "SKILL.md", SKILLS["name"].replace("{token}", token))
    monkeypatch.chdir(tmp_path)
    result = lint("stages", "demo", *flags)
    assert result.exit_code == 0, result.stderr
    assert MARK in result.stdout
    assert shown_parts(result.stdout + result.stderr, token) == []


# --- secrets in paths and links ------------------------------------------------------------------


def linking_skill(root: Path, target: str) -> None:
    skill = "---\nname: demo\n" + DESCRIPTION + "---\n\nSee [notes](" + target + ").\n"
    write_file(root / "demo", "SKILL.md", skill)


@pytest.mark.parametrize(
    "form",
    [
        "references/API-Reference_v2/{secret}.md",
        "https://docs.example.test/Guides/V2/{secret}/Start",
        "https://docs.example.test/Guides/V2/Start?next={secret}",
        "{secret}",
    ],
    ids=["file-name", "link-segment", "link-query", "alone"],
)
@pytest.mark.parametrize("make", [github_token, lambda: pick(ALNUM, 48)], ids=["shape", "random"])
def test_a_secret_in_a_path_or_a_link_is_redacted(form: str, make: Callable[[], str]) -> None:
    secret = make()
    (finding,) = result_with(form.replace("{secret}", secret)).findings
    assert MARK in finding.message
    assert shown_parts(f"{finding.message} {finding.hint} {finding.data}", secret[4:]) == []


def test_a_random_looking_value_with_slashes_is_redacted() -> None:
    value = "/".join((pick(ALNUM, 13), pick(ALNUM, 13), pick(ALNUM, 18)))
    (finding,) = result_with(f"key {value} end").findings
    assert finding.data == {"key": f"key {MARK} end"}


@pytest.mark.parametrize(
    "form",
    ["{secret}.pem", "references/{secret}.txt", "https://docs.example.test/v1.0/{secret}"],
    ids=["key-file", "file-name", "link"],
)
def test_a_long_value_with_slashes_in_a_file_name_or_a_link_is_redacted(form: str) -> None:
    parts = [pick(ALNUM, 20) for _ in range(3)]
    (finding,) = result_with(form.replace("{secret}", "/".join(parts))).findings
    shown = f"{finding.message} {finding.hint} {finding.data}"
    assert [part for part in parts if shown_parts(shown, part)] == []


@pytest.mark.parametrize(
    "form",
    ["./{secret}.md", "../{secret}.txt", "/x/{secret}.pem", "see (/{secret}) here"],
    ids=["dot", "dot-dot", "absolute", "bracket"],
)
@pytest.mark.parametrize("count", [1, 3], ids=["one-segment", "three-segments"])
def test_a_long_value_behind_a_leading_slash_is_redacted(form: str, count: int) -> None:
    parts = [pick(ALNUM, 60 // count) for _ in range(count)]
    (finding,) = result_with(form.replace("{secret}", "/".join(parts))).findings
    shown = f"{finding.message} {finding.hint} {finding.data}"
    assert [part for part in parts if shown_parts(shown, part)] == []
    assert shown_parts(quoted(form.replace("{secret}", "/".join(parts)), 500), parts[-1]) == []


def test_a_long_value_after_a_long_plain_path_is_redacted() -> None:
    value = pick(ALNUM, 48)
    (finding,) = result_with("notes/" + "aaaaaaaa/" * 40 + value + ".md").findings
    assert shown_parts(f"{finding.message} {finding.hint} {finding.data}", value) == []


ZERO_WIDTH: Final = "\u200b"


@pytest.mark.parametrize("form", ["./{secret}.md", "/x/{secret}.pem", "see /{secret} here"])
@pytest.mark.parametrize("count", [1, 3], ids=["one-segment", "three-segments"])
def test_a_hidden_character_inside_a_slashed_run_hides_nothing(form: str, count: int) -> None:
    parts = [pick(ALNUM, 60 // count) for _ in range(count)]
    secret = "/".join(parts)
    split = secret[:9] + ZERO_WIDTH + secret[9:30] + ZERO_WIDTH + secret[30:]
    (finding,) = result_with(form.replace("{secret}", split)).findings
    texts = f"{finding.message} {finding.hint} {finding.data['key']}".replace(ZERO_WIDTH, "")
    assert [part for part in parts if shown_parts(texts, part)] == []


BEHIND_A_SLASH: Final = {
    "duplicate-key": "---\nname: demo\n"
    + DESCRIPTION
    + (SHORT + "./{secret}: yes\n") * 2
    + "---\n\n# Demo\n",
    "quoting-hint": "---\nname: demo\ndescription: Use this when: "
    + "a-" * 13
    + "./{secret}\n---\n\n# Demo\n",
}


@pytest.mark.parametrize("case", list(BEHIND_A_SLASH))
@pytest.mark.parametrize("flags", [(), ("--json",)], ids=["text", "json"])
def test_a_long_value_behind_a_slash_is_redacted_before_a_quote_is_cut(
    case: str, flags: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = pick(ALNUM, 48)
    write_file(tmp_path / "demo", "SKILL.md", BEHIND_A_SLASH[case].replace("{secret}", secret))
    monkeypatch.chdir(tmp_path)
    result = lint("check", "demo", *flags)
    assert MARK in result.stdout
    assert shown_parts(result.stdout + result.stderr, secret) == []


def test_text_with_nothing_to_redact_keeps_its_hidden_characters() -> None:
    plain = f"notes/first{ZERO_WIDTH}-steps/and/more/of/the/same/plain/words.md"
    (finding,) = result_with(plain).findings
    assert finding.data == {"key": plain}


# --- the settings file of a project ---------------------------------------------------------------

SETTINGS: Final = {
    "unknown-key": '"{token}" = 1\n',
    "cut-key": '"' + "a-" * 30 + '{token}" = 1\n',
    "table-twice": '["{token}"]\n["{token}"]\n',
    "rule-id": 'tier = "domain"\nignore = ["{token}"]\n',
}


@pytest.mark.parametrize("case", list(SETTINGS))
def test_a_token_quoted_from_the_settings_file_is_redacted(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = github_token()
    linking_skill(tmp_path, "notes.md")
    write_file(tmp_path, "yakiire-lint.toml", SETTINGS[case].replace("{token}", token))
    monkeypatch.chdir(tmp_path)
    result = lint("check", "demo", "--tier", "domain")
    assert result.exit_code == 2, result.output
    assert MARK in result.stderr
    assert shown_parts(result.stdout + result.stderr, token) == []
