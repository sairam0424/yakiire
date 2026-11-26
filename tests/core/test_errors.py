"""Exit-code convention of D-X-5."""

import pytest

from yakiire.core.errors import ConfigError, YakiireError


@pytest.mark.parametrize(
    ("error", "expected"),
    [(YakiireError, 1), (ConfigError, 2)],
)
def test_exit_codes(error: type[YakiireError], expected: int) -> None:
    assert error.exit_code == expected


def test_config_error_is_a_yakiire_error() -> None:
    assert issubclass(ConfigError, YakiireError)
    with pytest.raises(YakiireError):
        raise ConfigError("bad value")
