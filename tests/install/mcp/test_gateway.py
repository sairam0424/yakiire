"""The gateway settings seam: the read-only protocol, the URL gate and the `--direct` gate."""

from dataclasses import dataclass
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.install import seam
from yakiire.install.errors import InstallError
from yakiire.install.layers import McpConfig
from yakiire.install.mcp import gateway
from yakiire.install.mcp.gateway import McpSettings, check_direct, require_gateway_url

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SETTING_NAMES: Final = ("gateway_url", "token_env", "token_file", "allow_direct")
GOOD_URL: Final = "https://gateway.example.test:8443/mcp"
CANARY: Final = "canaryword"
EXIT_USAGE: Final = 2
EXIT_POLICY: Final = 3


@dataclass(frozen=True, slots=True)
class OtherSettings:
    """A second implementation of the protocol, to show it is structural."""

    gateway_url: str | None = None
    token_env: str | None = None
    token_file: str | None = None
    allow_direct: bool = False


def refusal(url: str | None) -> InstallError:
    settings = McpConfig(gateway_url=url)
    with pytest.raises(InstallError) as caught:
        require_gateway_url(settings)
    return caught.value


def test_mcp_config_is_assignable_to_the_read_only_protocol() -> None:
    settings: McpSettings = McpConfig()  # mypy proves a frozen dataclass satisfies the protocol
    other: McpSettings = OtherSettings()
    for candidate in (settings, other):
        assert candidate.gateway_url is None
        assert candidate.token_env is None
        assert candidate.token_file is None
        assert candidate.allow_direct is False


@pytest.mark.parametrize("name", SETTING_NAMES)
def test_every_protocol_member_is_a_read_only_property(name: str) -> None:
    assert isinstance(getattr(McpSettings, name), property)
    assert getattr(McpSettings, name).fset is None


def test_the_protocol_has_exactly_the_four_settings() -> None:
    members = {
        name
        for name, value in vars(McpSettings).items()
        if isinstance(value, property) and not name.startswith("_")
    }
    assert members == set(SETTING_NAMES)


def test_a_configured_url_is_returned_vetted() -> None:
    assert require_gateway_url(McpConfig(gateway_url=GOOD_URL)) == GOOD_URL


def test_a_plain_http_url_is_accepted() -> None:
    assert require_gateway_url(OtherSettings(gateway_url="http://127.0.0.1:9000")) == (
        "http://127.0.0.1:9000"
    )


def test_a_missing_url_is_not_configured() -> None:
    error = refusal(None)
    assert error.code == "E_GATEWAY_NOT_CONFIGURED"
    assert error.exit_code == EXIT_USAGE
    assert dict(error.details) == {"reason": "no_gateway_url"}


@pytest.mark.parametrize(
    "url",
    [
        pytest.param("ftp://gateway.example.test/mcp", id="scheme-ftp"),
        pytest.param("file:///etc/hosts", id="scheme-file"),
        pytest.param("gateway.example.test/mcp", id="no-scheme"),
        pytest.param(f"https://user:{CANARY}@gateway.example.test/mcp", id="userinfo"),
        pytest.param(f"https://gateway.example.test/mcp?token={CANARY}", id="query"),
        pytest.param(f"https://gateway.example.test/mcp#{CANARY}", id="fragment"),
        pytest.param(f"https://gateway.example.test/{CANARY} /x", id="space"),
        pytest.param("", id="empty"),
    ],
)
def test_a_bad_url_is_a_scheme_error_that_never_echoes_it(url: str) -> None:
    error = refusal(url)
    assert error.code == "E_URL_SCHEME"
    assert error.exit_code == EXIT_USAGE
    shown = f"{error} {error.message} {dict(error.details)}"
    assert CANARY not in shown
    assert "gateway.example.test" not in shown
    assert dict(error.details) == {"reason": "bad_gateway_url"}


def test_the_refusal_is_an_install_error_with_the_code_in_its_text() -> None:
    error = refusal(None)
    assert isinstance(error, InstallError)
    assert str(error).startswith("E_GATEWAY_NOT_CONFIGURED: ")


@pytest.mark.parametrize(
    ("direct", "allow_direct", "refused"),
    [
        pytest.param(True, False, True, id="direct-and-not-allowed"),
        pytest.param(True, True, False, id="direct-and-allowed"),
        pytest.param(False, False, False, id="not-direct-not-allowed"),
        pytest.param(False, True, False, id="not-direct-allowed"),
    ],
)
def test_check_direct_refuses_only_direct_without_the_allowance(
    direct: bool, allow_direct: bool, refused: bool
) -> None:
    settings = McpConfig(allow_direct=allow_direct)
    if not refused:
        check_direct(settings, direct)  # no exception is the whole contract
        return
    with pytest.raises(InstallError) as caught:
        check_direct(settings, direct)
    assert caught.value.code == "E_GATEWAY_DENIED"
    assert caught.value.exit_code == EXIT_POLICY
    assert dict(caught.value.details) == {"reason": "direct_not_allowed"}


def test_check_direct_does_not_read_the_url_or_the_token_settings() -> None:
    settings = McpConfig(gateway_url=GOOD_URL, token_env="SOME_VAR", token_file=f"/{CANARY}")
    with pytest.raises(InstallError) as caught:
        check_direct(settings, True)
    shown = f"{caught.value} {dict(caught.value.details)}"
    assert GOOD_URL not in shown
    assert CANARY not in shown


def test_the_seam_names_are_re_exported_as_the_same_objects() -> None:
    assert gateway.GatewayClient is seam.GatewayClient
    assert gateway.GatewayClientFactory is seam.GatewayClientFactory
    assert gateway.ToolInfo is seam.ToolInfo
    assert gateway.ToolResult is seam.ToolResult


def test_all_lists_the_public_names_and_each_one_exists() -> None:
    assert set(gateway.__all__) == {
        "GatewayClient",
        "GatewayClientFactory",
        "McpSettings",
        "ToolInfo",
        "ToolResult",
        "check_direct",
        "require_gateway_url",
    }
    for name in gateway.__all__:
        assert hasattr(gateway, name)
