"""Which module names make SCAN-EXEC-002 read a call with `shell=True` as a `subprocess` call.

Only a function of the module `subprocess` itself counts: a name that merely starts with the same
letters (`subprocess_utils`, `subprocessx`) is another module, and the module name alone is no
function. The tests of `test_pyast.py` use `other` for the negative cases, which a prefix test
that has lost its dot still tells apart.
"""

import pytest

from tests.security.code_helpers import CODE_FILE, code_view
from tests.security.rule_helpers import make_ctx
from yakiire.security.rules.pyast import scan_python

EXEC_002 = "SCAN-EXEC-002"
SHELL = "subprocess shell=True"


def notes(source: str) -> list[str]:
    """The note of each SCAN-EXEC-002 finding that `source` gives."""
    result = scan_python(code_view(source, CODE_FILE), make_ctx())
    return [each.note for each in result.findings if each.rule_id == EXEC_002]


@pytest.mark.parametrize(
    "source",
    [
        "from subprocess_utils import run\nrun(c, shell=True)",
        "from subprocessx import run\nrun(c, shell=True)",
        "from subprocess_utils import run as go\ngo(c, shell=True)",
        "import subprocess_utils\nsubprocess_utils.run(c, shell=True)",
        "import subprocess_utils as sp\nsp.run(c, shell=True)",
        "import subprocessx.run as sp\nsp(c, shell=True)",
        "import subprocess\nsubprocess(c, shell=True)",
    ],
    ids=[
        "from-import-underscore",
        "from-import-suffix",
        "from-import-aliased",
        "import-underscore",
        "import-underscore-aliased",
        "import-dotted-suffix-aliased",
        "the-module-called-itself",
    ],
)
def test_a_module_whose_name_only_starts_with_subprocess_is_not_subprocess(source: str) -> None:
    assert notes(source) == []


@pytest.mark.parametrize(
    "source",
    [
        "import subprocess\nsubprocess.run(c, shell=True)",
        "import subprocess.run as sp\nsp(c, shell=True)",
        "from subprocess import run\nrun(c, shell=True)",
        "import subprocess_utils\nimport subprocess\nsubprocess.run(c, shell=True)",
    ],
    ids=["attribute", "dotted-import-aliased", "from-import", "beside-a-longer-module-name"],
)
def test_a_function_of_the_module_subprocess_is_still_a_finding(source: str) -> None:
    assert notes(source) == [SHELL]
