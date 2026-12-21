"""W5-U13, the whole list: every name that PROC-5 denies is pinned by name.

`test_w5_proc_env.py` pins a literal minimum of the deny-list. This module pins all of it, so that
dropping any one name from `core.proc_env` turns a test red. The 32 names below are the list of the
frozen contract of the wave; the prefixes (`LD_`, `DYLD_`, `BASH_FUNC_`, `GIT_CONFIG_KEY_`,
`GIT_CONFIG_VALUE_`) are pinned as a tuple. The list is the contract's, copied here, not read from
the module: a test that took its expectation from the code it checks would pass for any list.
"""

from typing import Final

import pytest

from yakiire.core import proc, proc_env
from yakiire.core.proc import ProcRefused

CONTRACT_NAMES: Final = (
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "NODE_OPTIONS",
    "NODE_PATH",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "IFS",
    "SHELLOPTS",
    "GIT_EXEC_PATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_PROXY_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "PAGER",
    "EDITOR",
    "VISUAL",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_SYSTEM",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)
CONTRACT_PREFIXES: Final = ("LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")


def test_the_contract_lists_thirty_two_distinct_names() -> None:
    assert len(CONTRACT_NAMES) == 32
    assert len(set(CONTRACT_NAMES)) == 32


@pytest.mark.parametrize("name", CONTRACT_NAMES)
def test_every_name_of_the_contract_is_refused_by_index_whether_or_not_the_source_has_it(
    name: str,
) -> None:
    for source in ({}, {name: "a-value"}):
        with pytest.raises(ProcRefused) as caught:
            proc.pick_env(["PATH", name], source={"PATH": "/usr/bin", **source})
        assert str(caught.value) == "environment variable name number 1 is not allowed"
        assert name not in str(caught.value)


def test_the_module_denies_exactly_the_names_and_prefixes_of_the_contract() -> None:
    assert frozenset(CONTRACT_NAMES) == proc_env.DENIED_ENV_NAMES
    assert CONTRACT_PREFIXES == proc_env.DENIED_ENV_PREFIXES


@pytest.mark.parametrize("prefix", CONTRACT_PREFIXES)
def test_a_name_that_starts_with_a_denied_prefix_is_refused(prefix: str) -> None:
    with pytest.raises(ProcRefused, match="number 0 is not allowed"):
        proc.pick_env([prefix + "ANYTHING"], source={})
