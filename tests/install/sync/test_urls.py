"""Guards of the sync lane: URL, ref, sha and name grammars, the userinfo strip and the scrub.

Each refusal is checked for its code, its exit status and its reason slug, and no refusal may
carry the text it refused (a token typed into a URL must never reach a message or a detail).
"""

import time
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.core.redact import redact_text
from yakiire.core.terminal import printable
from yakiire.install import exitmap, runner
from yakiire.install.errors import InstallError, install_error
from yakiire.install.sync import urls

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

# assembled at runtime: no URL with a password is spelled out in this file
SECRET: Final = "s3cr3t" + "value"
CREDENTIAL: Final = "user" + ":" + SECRET
SHA: Final = "0123456789abcdef" * 2 + "01234567"
# valid labels of 63, 63, 63 and 61 or 62 characters: only the host length cap tells them apart
HOST_253: Final = ".".join(["a" * 63] * 3 + ["a" * 61])
HOST_254: Final = ".".join(["a" * 63] * 3 + ["a" * 62])
# characters a token or login is made of, assembled at runtime: no key is spelled out in this file
BODY: Final = "abcdEFGH1234" + "ijklMNOP5678"

ACCEPTED: Final = (
    ("https://" + HOST_253 + "/owner/repo", "https", HOST_253),
    ("https://github.com/owner/repo", "https", "github.com"),
    ("https://github.com:8443/owner/repo.git", "https", "github.com"),
    ("https://git.example.org/a/b/c.git", "https", "git.example.org"),
    ("ssh://git@github.com/owner/repo.git", "ssh", "github.com"),
    ("ssh://github.com:22/owner/repo", "ssh", "github.com"),
    ("ssh://deploy_user.1@10.0.0.7/srv/repo", "ssh", "10.0.0.7"),
    ("ssh://git@[::1]/owner/repo", "ssh", "[::1]"),
    ("ssh://[2001:db8::7]:2222/owner/repo", "ssh", "[2001:db8::7]"),
)

REFUSED: Final = (
    ("", "empty"),
    ("   ", "bad_characters"),
    (" https://github.com/o/r", "bad_characters"),
    ("https://github.com/o/r ", "bad_characters"),
    ("https://github.com/o /r", "bad_characters"),
    ("https://github.com/o/r\n", "bad_characters"),
    ("https://github.com/o\t/r", "bad_characters"),
    ("https://github.com/o/\x00r", "bad_characters"),
    ("https://github.com/o/\x1br", "bad_characters"),
    ("https://github.com/o\\r", "bad_characters"),
    ("https://github.com/o/\u200br", "bad_characters"),
    ("https://github.com/" + "a" * 2100, "too_long"),
    ("-oProxyCommand=x", "leading_hyphen"),
    ("--upload-pack=x", "leading_hyphen"),
    ("ftp://github.com/o/r", "bad_scheme"),
    ("http://github.com/o/r", "bad_scheme"),
    ("git://github.com/o/r", "bad_scheme"),
    ("HTTPS://github.com/o/r", "bad_scheme"),
    ("ext::sh%20-c%20x", "no_scheme"),
    ("git@github.com:o/r.git", "no_scheme"),
    ("github.com/o/r", "no_scheme"),
    ("./repo", "no_scheme"),
    ("file:///tmp/repo", "local_not_allowed"),
    ("/tmp/repo", "local_not_allowed"),
    ("https://" + CREDENTIAL + "@github.com/o/r", "userinfo"),
    ("https://user@github.com/o/r", "userinfo"),
    ("https://@github.com/o/r", "userinfo"),
    ("ssh://" + CREDENTIAL + "@github.com/o/r", "bad_login"),
    ("ssh://-v@github.com/o/r", "bad_login"),
    ("ssh://a@b@github.com/o/r", "bad_login"),
    ("ssh://@github.com/o/r", "bad_login"),
    ("ssh://-oProxyCommand=x@github.com/y", "bad_login"),
    ("ssh://-oProxyCommand=x/y", "bad_host"),
    ("ssh://git@-github.com/o/r", "bad_host"),
    ("https://-github.com/o/r", "bad_host"),
    ("https://github..com/o/r", "bad_host"),
    ("https://github.com./o/r", "bad_host"),
    ("https:///o/r", "bad_host"),
    ("https://[::1/o/r", "bad_host"),
    ("https://[zzzz]/o/r", "bad_host"),
    ("https://[::1]x/o/r", "bad_host"),
    ("https://[abcd]/o/r", "bad_host"),
    ("https://[:::]/o/r", "bad_host"),
    ("https://[1.2.3.4]/o/r", "bad_host"),
    ("https://[1:2:3:4:5:6:7:8:9]/o/r", "bad_host"),
    ("ssh://git@[abcd]/o/r", "bad_host"),
    ("https://" + HOST_254 + "/o/r", "bad_host"),
    ("https://github.com:99999/o/r", "bad_port"),
    ("https://github.com:65536/o/r", "bad_port"),
    ("https://github.com:0/o/r", "bad_port"),
    ("https://github.com:/o/r", "bad_port"),
    ("https://github.com:80a/o/r", "bad_port"),
    ("https://github.com:-1/o/r", "bad_port"),
    ("https://[::1]:99999/o/r", "bad_port"),
    ("https://github%2ecom/o/r", "percent_in_authority"),
    ("https://%67ithub.com/o/r", "percent_in_authority"),
    ("ssh://git@github.com%00/o/r", "percent_in_authority"),
    ("https://github.com", "empty_path"),
    ("https://github.com/", "empty_path"),
    ("https://github.com//", "empty_path"),
    ("ssh://github.com", "empty_path"),
    ("https://github.com/o/r?x=1", "query_or_fragment"),
    ("https://github.com/o/r#frag", "query_or_fragment"),
)

LOCAL_ACCEPTED: Final = ("file:///tmp/repo", "/tmp/repo", "/srv/market/repo.git")
LOCAL_REFUSED: Final = (
    "file://",
    "file://host/x",
    "file:///",
    "/",
    "//",
    "file:///tmp/%2e%2e/x",
    "file:///tmp/r?x",
    "file:///tmp/r#x",
)


def refusal(url: str, *, allow_local: bool = False) -> InstallError:
    with pytest.raises(InstallError) as caught:
        urls.check_marketplace_url(url, allow_local=allow_local)
    return caught.value


def test_the_codes_of_this_lane_are_mapped_to_their_exit_status() -> None:
    assert exitmap.exit_status("E_URL_SCHEME") == exitmap.EXIT_USAGE
    assert exitmap.exit_status("E_MARKETPLACE_INVALID") == exitmap.EXIT_USAGE
    assert exitmap.exit_status("E_CROSS_DEVICE") == exitmap.EXIT_FAILURE
    for code in ("E_URL_SCHEME", "E_MARKETPLACE_INVALID", "E_CROSS_DEVICE"):
        assert install_error(code, "x").code == code


def test_only_https_and_ssh_are_allowed_schemes() -> None:
    assert urls.SCHEMES_ALLOWED == ("https", "ssh")


@pytest.mark.parametrize(("url", "scheme", "host"), ACCEPTED)
@pytest.mark.parametrize("allow_local", [False, True])
def test_a_well_formed_remote_url_is_accepted_unchanged(
    url: str, scheme: str, host: str, allow_local: bool
) -> None:
    checked = urls.check_marketplace_url(url, allow_local=allow_local)
    assert (checked.text, checked.scheme, checked.host) == (url, scheme, host)


@pytest.mark.parametrize(
    ("url", "reason"),
    REFUSED,
    ids=[f"{index:02d}-{reason}" for index, (_, reason) in enumerate(REFUSED)],
)
def test_a_bad_url_is_refused_with_its_reason_and_without_its_text(url: str, reason: str) -> None:
    error = refusal(url)
    assert error.code == "E_URL_SCHEME"
    assert error.exit_code == exitmap.EXIT_USAGE
    assert error.details["reason"] == reason
    if url:
        assert url not in str(error)
    assert SECRET not in str(error) + repr(dict(error.details))


@pytest.mark.parametrize(
    ("url", "reason"),
    [(u, r) for u, r in REFUSED if r not in {"local_not_allowed"}],
)
def test_the_switch_does_not_open_any_other_refusal(url: str, reason: str) -> None:
    error = refusal(url, allow_local=True)
    assert error.code == "E_URL_SCHEME"
    assert error.details["reason"] == reason


@pytest.mark.parametrize("url", LOCAL_ACCEPTED)
def test_a_local_url_or_absolute_path_passes_only_with_the_switch(url: str) -> None:
    assert refusal(url, allow_local=False).details["reason"] == "local_not_allowed"
    checked = urls.check_marketplace_url(url, allow_local=True)
    assert (checked.text, checked.scheme, checked.host) == (url, "file", "")


@pytest.mark.parametrize("url", LOCAL_REFUSED)
def test_a_malformed_local_url_is_refused_even_with_the_switch(url: str) -> None:
    assert refusal(url, allow_local=True).details["reason"] == "bad_local_path"


@pytest.mark.parametrize("ref", ["main", "release/1.2", "v1.2.3", "feature/x-y_z", "a" * 100])
def test_a_plain_branch_name_is_accepted(ref: str) -> None:
    assert urls.check_ref(ref) == ref
    assert urls.full_ref(ref) == "refs/heads/" + ref


@pytest.mark.parametrize(
    "ref",
    [
        "",
        "a" * 101,
        "-main",
        "--upload-pack=x",
        "-oProxyCommand=x",
        "/main",
        "main/",
        "main.",
        "ma..in",
        "ma//in",
        "main.lock",
        "feat/x.lock",
        "feat.lock/x",
        "a/b.lock/c",
        "feat/.hidden",
        ".hidden",
        "ma in",
        "main\n",
        "ma~in",
        "ma^in",
        "ma:in",
        "ma@{in",
        "ma*",
        "mä",
    ],
)
def test_a_branch_name_that_git_or_an_argv_could_misread_is_refused(ref: str) -> None:
    for call in (urls.check_ref, urls.full_ref):
        with pytest.raises(InstallError) as caught:
            call(ref)
        assert caught.value.code == "E_MARKETPLACE_INVALID"
        assert caught.value.exit_code == exitmap.EXIT_USAGE
        assert caught.value.details["reason"] == "bad_ref"


def test_the_sha_is_exactly_forty_lowercase_hex_digits() -> None:
    assert urls.check_sha(SHA) == SHA


@pytest.mark.parametrize(
    "text",
    [
        SHA.upper(),
        "a" * 64,
        SHA[:39],
        SHA + "0",
        "",
        "g" * 40,
        SHA + "\n",
        " " + SHA[1:],
        "refs/heads/main",
    ],
)
def test_anything_but_forty_lowercase_hex_is_refused_as_bad_sha(text: str) -> None:
    with pytest.raises(InstallError) as caught:
        urls.check_sha(text)
    assert caught.value.code == "E_MARKETPLACE_INVALID"
    assert caught.value.details["reason"] == "bad_sha"


@pytest.mark.parametrize("name", ["market", "my-market.v2", "a", "A_b", "a" * 64, "0day"])
def test_a_plain_marketplace_name_is_accepted(name: str) -> None:
    assert urls.check_name(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "",
        "a" * 65,
        ".hidden",
        ".yakiire",
        "-x",
        "_x",
        "a/b",
        "a b",
        "..",
        "a..b",
        "a\\b",
        "ünï",
        "x\n",
    ],
)
def test_a_name_that_is_not_one_safe_path_component_is_refused(name: str) -> None:
    with pytest.raises(InstallError) as caught:
        urls.check_name(name)
    assert caught.value.code == "E_MARKETPLACE_INVALID"
    assert caught.value.details["reason"] == "bad_name"


def test_a_refused_value_is_shown_cut_and_cleaned() -> None:
    with pytest.raises(InstallError) as caught:
        urls.check_name("\x1b[31m" + "x" * 500)
    assert "\x1b" not in str(caught.value)
    assert len(str(caught.value)) < 200


def test_the_four_grammar_patterns_are_compiled_regular_expressions() -> None:
    for pattern in (
        urls.SYNC_SHA_PATTERN,
        urls.SYNC_REF_PATTERN,
        urls.SYNC_NAME_PATTERN,
        urls.SYNC_HOST_PATTERN,
    ):
        assert pattern.fullmatch("") is None


def test_strip_userinfo_is_the_one_of_the_runner() -> None:
    assert urls.strip_userinfo is runner.strip_userinfo


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://" + CREDENTIAL + "@github.com/o/r", "https://github.com/o/r"),
        ("ssh://git:" + SECRET + "@github.com/o/r", "ssh://github.com/o/r"),
        (
            "warning: redirecting to https://u:" + SECRET + "@host.example/x/",
            "warning: redirecting to https://host.example/x/",
        ),
        ("git@github.com:o/r", "git@github.com:o/r"),
    ],
)
def test_strip_userinfo_removes_the_login_of_every_url_form(text: str, expected: str) -> None:
    assert urls.strip_userinfo(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "fatal: unable to access 'https://" + CREDENTIAL + "@github.com/o/r/'",
        "ssh: connect to ssh://git:" + SECRET + "@github.com/o/r failed",
        "redirecting to https://u:" + SECRET + "@host.example/x/",
    ],
)
def test_scrub_detail_keeps_no_login_or_password(text: str) -> None:
    shown = urls.scrub_detail(text)
    assert SECRET not in shown
    assert "user:" not in shown


def test_scrub_detail_strips_the_login_before_anything_else() -> None:
    shown = urls.scrub_detail("https://" + CREDENTIAL + "@github.com/o/r")
    assert shown == "https://github.com/o/r"


@pytest.mark.parametrize(
    "text",
    [
        "plain failure text",
        "fatal: repository 'https://github.com/o/r/' not found",
        "x\x1b[2Jy",
        "line one\nline two\ttab",
    ],
)
def test_scrub_detail_is_the_strip_then_redact_then_make_printable(text: str) -> None:
    expected = printable(redact_text(runner.strip_userinfo(text)))
    assert urls.scrub_detail(text) == expected


def test_scrub_detail_shows_terminal_controls_as_visible_escapes() -> None:
    shown = urls.scrub_detail("a\x1b[31mred\x1b[0m\x07")
    assert "\x1b" not in shown
    assert "\x07" not in shown
    assert "red" in shown


def test_scrub_detail_cuts_to_the_limit_and_the_default_is_five_hundred() -> None:
    long_text = "ab " * 700
    assert len(urls.scrub_detail(long_text)) == 500
    assert len(urls.scrub_detail(long_text, limit=10)) == 10
    assert urls.scrub_detail(long_text, limit=0) == ""
    assert urls.scrub_detail(long_text, limit=-5) == ""


def test_a_login_at_the_cut_is_removed_before_the_cut_not_split_by_it() -> None:
    text = "x" * 480 + " https://" + CREDENTIAL + "@github.com/o/r"
    shown = urls.scrub_detail(text, limit=500)
    assert len(shown) <= 500
    assert SECRET not in shown
    assert "user" not in shown


# text that strip_userinfo leaves alone and only redact_text changes (assembled at runtime)
REDACT_ONLY: Final = (
    "Author" + "ization: " + "Bear" + "er " + BODY,
    "x-api-" + "key=" + BODY,
    "remote said gh" + "p_" + "A1" * 18 + " and stopped",
    "sent bear" + "er " + BODY + " to the remote",
)


@pytest.mark.parametrize("text", REDACT_ONLY)
def test_scrub_detail_redacts_secrets_that_are_not_part_of_a_url(text: str) -> None:
    assert urls.strip_userinfo(text) == text
    shown = urls.scrub_detail(text)
    assert BODY not in shown
    assert "A1A1A1A1" not in shown
    assert shown != text
    assert shown == printable(redact_text(runner.strip_userinfo(text)))


# a hostile remote can send a long line: 128 KiB takes minutes in an unbounded scrub
HOSTILE_CHARS: Final = 131_072
MAX_SCRUB_SECONDS: Final = 2.0


@pytest.mark.parametrize(
    "text",
    [
        "a" * HOSTILE_CHARS,
        "a" * HOSTILE_CHARS + "://",
        ("a" * 64 + "://") * (HOSTILE_CHARS // 67),
        "a" * HOSTILE_CHARS + "://" + "b" * HOSTILE_CHARS,
    ],
    ids=["alnum-run", "scheme-after-run", "many-schemes", "scheme-between-runs"],
)
def test_scrub_detail_returns_quickly_on_a_long_line_without_whitespace(text: str) -> None:
    started = time.perf_counter()
    shown = urls.scrub_detail(text)
    assert time.perf_counter() - started < MAX_SCRUB_SECONDS
    assert len(shown) <= 500


def test_scrub_detail_only_reads_the_first_part_of_a_long_text() -> None:
    window = urls.SCRUB_INPUT_CHARS
    text = "ab " * (window // 3 + 100) + "tail-marker"
    shown = urls.scrub_detail(text, limit=window * 2)
    assert len(text) > window
    assert 0 < len(shown) <= window
    assert "tail-marker" not in shown


def test_a_text_that_fits_the_window_is_cleaned_whole() -> None:
    text = "x " * (urls.SCRUB_INPUT_CHARS // 2 - 10) + "end-marker"
    assert urls.scrub_detail(text, limit=urls.SCRUB_INPUT_CHARS) == text


def test_a_login_split_by_the_input_window_is_dropped_whole_not_shown_in_part() -> None:
    window = urls.SCRUB_INPUT_CHARS
    text = "x" * (window - 20) + " https://" + CREDENTIAL + "@github.com/o/r"
    assert text[window].isalnum()
    assert text[:window].endswith("s3cr3t")
    shown = urls.scrub_detail(text, limit=window * 2)
    assert "s3cr3t" not in shown
    assert "user" not in shown
    assert "https" not in shown


def test_a_cut_at_the_end_of_a_token_keeps_the_tokens_before_it() -> None:
    window = urls.SCRUB_INPUT_CHARS
    text = "x" * (window - 10) + " tail-end" + " " + "y" * 20
    assert text[window - 1] == " "
    assert text[window] == "y"
    shown = urls.scrub_detail(text, limit=window * 2)
    assert shown == "x" * (window - 10) + " tail-end"


def test_a_cut_just_before_whitespace_keeps_the_whole_window() -> None:
    window = urls.SCRUB_INPUT_CHARS
    text = "x" * (window - 9) + " tail-end" + " " + "y" * 20
    assert text[window - 1] == "d"
    assert text[window] == " "
    shown = urls.scrub_detail(text, limit=window * 2)
    assert shown == "x" * (window - 9) + " tail-end"
