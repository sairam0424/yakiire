"""A spy on the YAML class, to prove which guard stopped a block before the library saw it.

The frontmatter loader imports `YAML` from `ruamel.yaml` when it needs it, so replacing that
attribute for one test is enough to count what the loader does. The spy is a subclass of the real
class: it delegates every call, so the code under test behaves exactly as it does in production.
It only counts, and (when asked) fails `load` the way a library bug would, to show that the loader
turns the failure into a diagnostic instead of letting it out.
"""

from collections import Counter
from typing import Any

import pytest
from ruamel.yaml import YAML


def spy_on_yaml(
    monkeypatch: pytest.MonkeyPatch, *, load_error: BaseException | None = None
) -> Counter[str]:
    """Count the `YAML` objects built and the `parse` and `load` calls made for this test.

    Keys of the result: `constructed`, `parsed`, `loaded`. With `load_error`, `load` raises it
    (after being counted) instead of loading.
    """
    calls: Counter[str] = Counter()

    class SpyYaml(YAML):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            calls["constructed"] += 1
            super().__init__(*args, **kwargs)

        def parse(self, *args: Any, **kwargs: Any) -> Any:
            calls["parsed"] += 1
            return super().parse(*args, **kwargs)

        def load(self, *args: Any, **kwargs: Any) -> Any:
            calls["loaded"] += 1
            if load_error is not None:
                raise load_error
            return super().load(*args, **kwargs)

    monkeypatch.setattr("ruamel.yaml.YAML", SpyYaml)
    return calls
