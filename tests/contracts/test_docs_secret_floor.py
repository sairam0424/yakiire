"""A random secret shorter than 32 characters is never found, and the documents say so.

`SCAN-SECRET-001` asks the redaction helper whether it would change a line. The entropy rule of
the helper looks only at runs of `ENTROPY_MIN_LEN` characters or more, so a random secret that is
shorter is found only when something else gives it away: a key name in front of it, a header, a
bearer or URL form, or a known prefix. That is the largest class of secrets the rule misses, and
the three shares that `test_docs_secret_figures.py` measures are all for tokens of 32 characters or
more. Here the floor is measured (4,000 random tokens at each length below it, none found), the
ways round it are run, and the three places that say it are tied to the constant of the helper, so
a floor that is lowered or raised is a red test, and so is a document that stops saying it.
"""

from collections.abc import Callable
from typing import Final

import pytest

from tests.contracts.test_docs_scoped import (
    CHANGELOG,
    CHANGELOG_REDACT,
    KNOWN,
    SECURITY,
    UNSEEN,
    Scoped,
    check,
    in_bullet,
    in_section,
)
from tests.contracts.test_docs_secret_figures import BASE64, LETTERS_AND_DIGITS, _share_not_found
from tests.core.redact_helpers import ALNUM, aws_access_key, pick, slack_bot
from yakiire.core.redact import ENTROPY_MIN_LEN
from yakiire.security.models import redact_secret_check

SHORT_LENGTHS: Final = (16, 24, ENTROPY_MIN_LEN - 1)
SHORT_SECRET_LENGTH: Final = 20
NEVER_FOUND: Final = 1.0


@pytest.mark.parametrize("length", SHORT_LENGTHS)
@pytest.mark.parametrize("alphabet", [LETTERS_AND_DIGITS, BASE64], ids=["alnum", "base64"])
def test_a_bare_random_token_below_the_floor_is_never_found(alphabet: str, length: int) -> None:
    assert length < ENTROPY_MIN_LEN
    assert _share_not_found(alphabet, length) == NEVER_FOUND


def test_at_the_floor_some_random_tokens_are_found() -> None:
    assert _share_not_found(LETTERS_AND_DIGITS, ENTROPY_MIN_LEN) < NEVER_FOUND


def _bare(secret: str) -> str:
    return f"The value is {secret} for now."


def _bearer(secret: str) -> str:
    return "Bear" + "er " + secret


GIVEN_AWAY: Final[dict[str, Callable[[str], str]]] = {
    "key name with =": lambda secret: f"password={secret}",
    "key name with :": lambda secret: f"token: {secret}",
    "header": lambda secret: f"Authorization: {secret}",
    "bearer": _bearer,
    "URL": lambda secret: f"https://user:{secret}@host.example/",
}


@pytest.mark.parametrize("name", sorted(GIVEN_AWAY))
def test_a_short_secret_is_found_when_a_name_a_header_a_bearer_or_a_url_gives_it_away(
    name: str,
) -> None:
    secret = pick(ALNUM, SHORT_SECRET_LENGTH)
    assert len(secret) < ENTROPY_MIN_LEN
    assert not redact_secret_check(_bare(secret))
    assert redact_secret_check(GIVEN_AWAY[name](secret))


@pytest.mark.parametrize("make", [aws_access_key, slack_bot], ids=["AKIA", "xoxb-"])
def test_a_short_secret_with_a_known_prefix_is_found(make: Callable[[], str]) -> None:
    secret = make()
    assert 0 < len(secret) < ENTROPY_MIN_LEN
    assert redact_secret_check(_bare(secret))


CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        SECURITY,
        UNSEEN,
        f"A random secret shorter than {ENTROPY_MIN_LEN} characters is never found unless a key "
        "name (`password=`, `token:`), a header, a bearer or URL form, or a known prefix "
        f"(`AKIA`, `xoxb-`) gives it away: the entropy rule starts at {ENTROPY_MIN_LEN} "
        "characters.",
        "the secrets below the floor of the entropy rule",
    ),
    in_section(
        SECURITY,
        KNOWN,
        f"Its entropy rule starts at {ENTROPY_MIN_LEN} characters, so a random secret shorter "
        f"than {ENTROPY_MIN_LEN} characters is not caught unless a key name, a header, a bearer "
        "or URL form, or a known prefix gives it away.",
        "the secrets below the floor of the entropy rule, in the known limits",
    ),
    in_bullet(
        CHANGELOG,
        CHANGELOG_REDACT,
        f"and it finds no random secret shorter than {ENTROPY_MIN_LEN} characters unless a key "
        "name or a known prefix gives it away",
        "the secrets below the floor of the entropy rule, in the changelog",
    ),
    in_section(
        CHANGELOG,
        "Known limits",
        f"a random secret shorter than {ENTROPY_MIN_LEN} characters that nothing gives away",
        "the secrets below the floor of the entropy rule, in the list of known limits",
    ),
)


@pytest.mark.parametrize("claim", CLAIMS, ids=lambda claim: f"{claim.document}: {claim.why}")
def test_each_document_says_what_the_helper_misses_below_the_floor(claim: Scoped) -> None:
    assert check((claim,)) == []
