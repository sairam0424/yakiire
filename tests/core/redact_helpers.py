"""Secret generators for the redaction tests.

Every secret is built at test time from a prefix plus random characters and is never written to
disk or committed (S05 T6(f), [F:gap-redaction-patterns-37]). Literals are split so that source
scanners do not mistake a prefix for a credential.
"""

import secrets
import string

ALNUM = string.ascii_letters + string.digits
WORD = ALNUM + "_"
WORD_DASH = WORD + "-"
AWS_TAIL = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
BASE64 = ALNUM + "+/"


def pick(alphabet: str, count: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(count))


def aws_access_key() -> str:
    return "AK" + "IA" + pick(AWS_TAIL, 16)


def github_token() -> str:
    return "gh" + "p_" + pick(ALNUM, 36)


def github_fine_grained() -> str:
    return "github" + "_pat_" + pick(WORD, 82)


def slack_bot() -> str:
    return "xo" + "xb-" + pick(ALNUM + "-", 24)


def slack_config() -> str:
    return "xo" + "xe-" + pick(ALNUM + "-", 24)


def slack_app(upper: bool) -> str:
    token = "xa" + "pp-1-" + pick(string.ascii_uppercase + string.digits, 10)
    token += "-" + pick(string.digits, 8) + "-" + pick(string.ascii_lowercase + string.digits, 12)
    return token.upper() if upper else token


def stripe_live() -> str:
    return "sk" + "_live_" + pick(ALNUM, 24)


def anthropic_key() -> str:
    return "sk-" + "ant-" + "api03-" + pick(WORD_DASH, 40)


def openai_project_key() -> str:
    return "sk-" + "proj-" + pick(WORD_DASH, 40)


def google_key() -> str:
    return "AI" + "za" + pick(WORD_DASH, 35)


def gitlab_token() -> str:
    return "gl" + "pat-" + pick(WORD_DASH, 24)


def npm_token() -> str:
    return "np" + "m_" + pick(ALNUM, 36)


def bedrock_key() -> str:
    return "AB" + "SK" + pick(BASE64, 120)


def jwt(part_length: int = 24) -> str:
    return (
        "e"
        + "y"
        + pick(ALNUM, part_length)
        + ".e"
        + "y"
        + pick(ALNUM, part_length)
        + "."
        + pick(ALNUM, 20)
    )


def pem_block(body_length: int = 24, terminated: bool = True) -> str:
    """A PEM-shaped private key block, assembled from pieces so no literal lives in the source."""
    kind = "RSA " + "PRIVATE " + "KEY"
    begin = "-----BEGIN " + kind + "-----"
    end = "-----END " + kind + "-----"
    return begin + "\n" + pick(BASE64, body_length) + "\n" + (end if terminated else "")


def userinfo_url(password: str, scheme: str = "https", host: str = "db.internal/app") -> str:
    """scheme://user:password@host, assembled at runtime for the same reason as the PEM block."""
    return scheme + "://" + "admin" + ":" + password + "@" + host


SHAPED_SECRETS = {
    "aws_access_key": aws_access_key,
    "github_token": github_token,
    "github_fine_grained": github_fine_grained,
    "slack_bot": slack_bot,
    "slack_config": slack_config,
    "slack_app_lower": lambda: slack_app(upper=False),
    "slack_app_upper": lambda: slack_app(upper=True),
    "stripe_live": stripe_live,
    "anthropic_key": anthropic_key,
    "openai_project_key": openai_project_key,
    "google_key": google_key,
    "gitlab_token": gitlab_token,
    "npm_token": npm_token,
    "bedrock_key": bedrock_key,
    "jwt": jwt,
}


def windows(secret: str, size: int = 8) -> list[str]:
    """Every substring of `secret` that is `size` characters long."""
    return [secret[i : i + size] for i in range(len(secret) - size + 1)]


def survivors(secret: str, output: str, size: int = 8) -> list[str]:
    """The `size`-character pieces of `secret` that still appear in `output`."""
    return [piece for piece in windows(secret, size) if piece in output]
