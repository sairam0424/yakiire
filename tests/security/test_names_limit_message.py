"""The refusal of a limit below one names the limit that was given, in these words.

test_names.py holds that the refusal is a `ValueError` that says the limit must be at least 1; a
word added after the number still passes a search for that sentence, so the whole message is held.
"""

import pytest

from yakiire.security.names import shorten


@pytest.mark.parametrize("limit", [0, -1, -7])
def test_the_refusal_of_a_limit_below_one_says_which_limit_it_was(limit: int) -> None:
    with pytest.raises(ValueError, match=r"\Alimit must be at least 1, got -?\d+\Z") as caught:
        shorten("abc", limit)
    assert str(caught.value) == f"limit must be at least 1, got {limit}"
