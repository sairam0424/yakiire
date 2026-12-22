"""Every help string of the six installer apps, written once (the CT-22 twin pins them).

Pure text: this module holds no logic and no engine import, so building an app, or reading a
string in a test, loads nothing else. The apps (`install`, `plugin`, `skill`, `agent`, `config`,
`persona`) read their help from here and nowhere else.

Wording rules (S12G-1): a terminal prompt or an approval is never called a safety limit of the
tool; the text says what the option does and what it does not do. No string holds square brackets
(Rich would read them as markup). `--yes` answers an ordinary question only; `--no-scan` asks for
one extra override approval and the security gate still runs.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

INSTALL_HELP: Final = (
    "Install plugins and skills into the detected agents, "
    "or bring them in line with the configuration."
)
PLUGIN_HELP: Final = "Add, remove, list and inspect plugins."
SKILL_HELP: Final = "Add, remove, list and inspect skills."
AGENT_HELP: Final = (
    "List the known agents, detect the installed ones, or bring one up to date and run it."
)
CONFIG_HELP: Final = "Show, check and locate the effective configuration."
PERSONA_HELP: Final = "List, show, set and unset the persona."

APP_HELP: Final[Mapping[str, str]] = MappingProxyType(
    {
        "install": INSTALL_HELP,
        "plugin": PLUGIN_HELP,
        "skill": SKILL_HELP,
        "agent": AGENT_HELP,
        "config": CONFIG_HELP,
        "persona": PERSONA_HELP,
    }
)

COMMAND_HELP: Final[Mapping[str, str]] = MappingProxyType(
    {
        "install": (
            "Install the given references, or bring every detected agent in line with the "
            "configuration when none is given."
        ),
        "plugin add": "Add one plugin to the chosen agents.",
        "plugin remove": "Remove one plugin from the chosen agents.",
        "plugin list": "List the installed plugins, or the plugins the catalog offers.",
        "plugin info": "Show what is known about one plugin.",
        "skill add": "Add one skill to the chosen agents.",
        "skill remove": "Remove one skill from the chosen agents.",
        "skill list": "List the installed skills, or the skills the catalog offers.",
        "skill info": "Show what is known about one skill.",
        "agent list": "List the agents this tool knows.",
        "agent detect": "Detect which agents are installed here and where each one is.",
        "agent run": (
            "Bring one agent in line with the configuration, then start it. "
            "Arguments after -- go to the agent."
        ),
        "config show": "Show the effective configuration.",
        "config validate": "Check the configuration layers and report every problem.",
        "config path": "Show the path of each configuration layer.",
        "persona list": "List the personas that can be set.",
        "persona show": "Show the persona that is set.",
        "persona set": "Set the persona.",
        "persona unset": "Clear the persona.",
    }
)

OPTION_HELP: Final[Mapping[str, str]] = MappingProxyType(
    {
        "--home": "Use this folder as the home folder instead of the detected one.",
        "--cwd": "Use this folder as the working folder; the project root is looked up from it.",
        "--json": "Print machine-readable JSON.",
        "--format": "Output format: text or json.",
        "-q": "Print only the result and errors.",
        "--yes": (
            "Answer yes to an ordinary question. "
            "It never gives the extra override approval that --no-scan asks for."
        ),
        "--no-scan": (
            "Ask to install without the security scan. This asks for an extra override approval "
            "from a prompt, and the security gate still runs."
        ),
        "--agent": "Target this agent; repeat for more than one.",
        "--scope": "Where to install: user or project.",
        "--mode": "How to install: auto, native or skills-dir.",
        "--strict": "Fail when a control cannot be enforced for an agent.",
        "--force": "Overwrite local changes that would otherwise stop the run.",
        "--prune": "Also remove installed items that the configuration no longer lists.",
        "--frozen": "Install exactly what the lock file records, and fail if that differs.",
        "--dry-run": "Show what would run or change; write nothing.",
        "--no-sync": "Do not start the background marketplace sync.",
        "--purge": "Also drop the lock entry; this build removes the item only and says so.",
        "--available": "List what the catalog offers instead of what is installed.",
        "--explain": "Show which layer set each value.",
        "--layer": "Show only the layer with this name.",
        "--no-exec": "Print the plan and do not start the agent.",
        "--ephemeral": (
            "Claude only: with --no-exec, show the plugin folders an ephemeral run uses."
        ),
    }
)

ARGUMENT_HELP: Final[Mapping[str, str]] = MappingProxyType(
    {
        "REF": (
            "What to install: plugin:NAME (NAME may end in @MARKETPLACE or ==VERSION), "
            "skill:NAME, or a bare name."
        ),
        "PLUGIN": "The name of the plugin.",
        "SKILL": "The name of the skill.",
        "AGENT": "The agent to run, as shown by agent list.",
        "ARGS": "Arguments for the agent, written after --.",
        "PERSONA": "The name of the persona.",
    }
)


def _flat() -> dict[str, str]:
    table: dict[str, str] = {}
    for kind, part in (
        ("app", APP_HELP),
        ("command", COMMAND_HELP),
        ("option", OPTION_HELP),
        ("argument", ARGUMENT_HELP),
    ):
        for name, text in part.items():
            table[f"{kind}:{name}"] = text
    return table


# The closed table of every string above, keyed `app:NAME`, `command:NAME`, `option:FLAG` and
# `argument:NAME`; a test walks it, and a string that is not in it is not shown by any app.
HELP_TEXTS: Final[Mapping[str, str]] = MappingProxyType(_flat())
