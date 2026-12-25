"""`lock add --source-url` without `://` keeps a user name and password out of `skills.lock` (D-4).

An address that starts with `//`, or whose scheme is mistyped, has no `://`, and the part up to
its first `/` holds no user name, so the userinfo rule alone lets `user:password@` through.
"""

from typing import Final

import pytest

from yakiire.supplychain import lock_add_cmd
from yakiire.supplychain.lock_errors import BadUsage

# a made-up marker that a refusal must never repeat
PLANTED: Final = "zz-planted-value"


@pytest.mark.parametrize(
    "address",
    (
        f"//bot:{PLANTED}@host.test/org/repo",
        f"//{PLANTED}@host.test/org/repo",
        f"https:/bot:{PLANTED}@host.test/org/repo",
        f"https//bot:{PLANTED}@host.test/org/repo",
        f"/bot:{PLANTED}@host.test/org/repo",
    ),
    ids=("two-slashes", "two-slashes-user-only", "one-slash", "no-colon", "leading-slash"),
)
def test_an_address_with_userinfo_and_no_scheme_mark_is_refused(address: str) -> None:
    with pytest.raises(BadUsage) as caught:
        lock_add_cmd._checked_source_url(address)
    assert "credentials" in str(caught.value)
    assert PLANTED not in str(caught.value)


@pytest.mark.parametrize(
    "address",
    (
        "git@github.com:org/repo.git",
        "github.com/org/repo",
        "org/repo",
        "//host.test/org/repo",
        "a note: ask bob at example.test",
    ),
)
def test_an_address_with_no_userinfo_is_kept_as_it_is(address: str) -> None:
    assert lock_add_cmd._checked_source_url(address) == address
