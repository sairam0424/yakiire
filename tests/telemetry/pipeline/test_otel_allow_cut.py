"""A free-form OTel string is redacted as a whole and only then cut to 256 characters.

A secret that begins before the limit and ends after it is therefore not kept in part. Each case
places the secret so that its first characters fall inside the limit and its end falls outside.
"""

from typing import Final

from tests.core.redact_helpers import aws_access_key, survivors, userinfo_url
from yakiire.core.redact import REDACTED
from yakiire.telemetry import otel_allow as oa

LIMIT: Final = 256
INSIDE: Final = 12  # characters of the secret that come before the limit


def test_a_url_credential_across_the_limit_is_redacted_before_the_cut() -> None:
    password = "hunter2" * 4
    url = userinfo_url(password)
    lead = "x " * ((LIMIT - INSIDE - url.index(password)) // 2)
    text = lead + url
    assert text.index(password) == LIMIT - INSIDE
    assert text.index("@") > LIMIT

    kept, dropped = oa.project_otel("tool_result", {"error_type": text})

    assert dropped == 0
    assert survivors(password, str(kept["error_type"])) == []
    assert kept == {"error_type": (lead + REDACTED + "db.internal/app")[:LIMIT]}


def test_a_shaped_key_across_the_limit_is_redacted_before_the_cut() -> None:
    key = aws_access_key()
    lead = "x " * ((LIMIT - INSIDE) // 2)
    text = f"{lead}{key} tail"
    assert text.index(key) == LIMIT - INSIDE
    assert text.index(key) + len(key) > LIMIT

    kept, dropped = oa.project_otel("tool_result", {"error_type": text})

    assert dropped == 0
    assert survivors(key, str(kept["error_type"])) == []
    assert kept == {"error_type": (lead + REDACTED + " tail")[:LIMIT]}
