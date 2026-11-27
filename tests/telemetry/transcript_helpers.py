"""Builders for synthetic Claude Code transcripts, shaped like real rows (measured 2026-11-27).

Only the keys the reader looks at are filled in. Text content is a canary-friendly placeholder: the
tests assert it never reaches the output.
"""

import json
from pathlib import Path
from typing import Any

SESSION = "391f3fdd-ec91-41a6-9d59-be5834a03a5c"
CWD = "/Users/someone/project"


def stamp(second: int, minute: int = 0) -> str:
    return f"2026-11-26T10:{minute:02d}:{second:02d}.000Z"


def assistant_skill(skill: object, tool_use_id: str, second: int, **extra: Any) -> dict[str, Any]:
    """An assistant row whose single content block is a `Skill` tool call."""
    row: dict[str, Any] = {
        "type": "assistant",
        "uuid": f"a-{tool_use_id}",
        "sessionId": SESSION,
        "timestamp": stamp(second),
        "cwd": CWD,
        "isSidechain": False,
        "message": {
            "role": "assistant",
            "content": [
                {
                    "type": "tool_use",
                    "id": tool_use_id,
                    "name": "Skill",
                    "input": {"skill": skill, "args": "PRIVATE-ARGS-CANARY"},
                }
            ],
        },
    }
    row.update(extra)
    return row


def skill_result(
    tool_use_id: str, second: int, *, is_error: bool = False, **extra: Any
) -> dict[str, Any]:
    """The user row that answers a tool call."""
    block: dict[str, Any] = {
        "type": "tool_result",
        "tool_use_id": tool_use_id,
        "content": "PRIVATE-RESULT-CANARY",
    }
    if is_error:
        block["is_error"] = True
    row: dict[str, Any] = {
        "type": "user",
        "uuid": f"r-{tool_use_id}",
        "sessionId": SESSION,
        "timestamp": stamp(second),
        "message": {"role": "user", "content": [block]},
    }
    row.update(extra)
    return row


def typed(name: str, prompt_id: str, second: int, **extra: Any) -> dict[str, Any]:
    """A user row for a typed slash command (a plain string, as Claude Code writes it)."""
    row: dict[str, Any] = {
        "type": "user",
        "uuid": f"u-{prompt_id}",
        "promptId": prompt_id,
        "sessionId": SESSION,
        "timestamp": stamp(second),
        "cwd": CWD,
        "isSidechain": False,
        "message": {
            "role": "user",
            "content": f"<command-message>{name}</command-message>\n"
            f"<command-name>/{name}</command-name>\n"
            "<command-args>PRIVATE-TYPED-CANARY</command-args>",
        },
    }
    row.update(extra)
    return row


def expansion(second: int) -> dict[str, Any]:
    """The injected meta message that follows a command which expands into the model."""
    return {
        "type": "user",
        "isMeta": True,
        "uuid": f"m-{second}",
        "sessionId": SESSION,
        "timestamp": stamp(second),
        "message": {
            "role": "user",
            "content": [{"type": "text", "text": "PRIVATE-EXPANSION-CANARY"}],
        },
    }


def local_output(second: int) -> dict[str, Any]:
    """What a built-in local command (`/model`, `/mcp`) leaves instead of an expansion."""
    return {
        "type": "user",
        "uuid": f"l-{second}",
        "sessionId": SESSION,
        "timestamp": stamp(second),
        "message": {
            "role": "user",
            "content": "<local-command-stdout>PRIVATE-STDOUT-CANARY</local-command-stdout>",
        },
    }


def caveat(second: int) -> dict[str, Any]:
    """The meta row Claude Code writes BEFORE a local command: it belongs to the next command."""
    return {
        "type": "user",
        "isMeta": True,
        "uuid": f"c-{second}",
        "sessionId": SESSION,
        "timestamp": stamp(second),
        "message": {
            "role": "user",
            "content": [
                {
                    "type": "text",
                    "text": "<local-command-caveat>Caveat: PRIVATE-CAVEAT</local-command-caveat>",
                }
            ],
        },
    }


def assistant_text(second: int) -> dict[str, Any]:
    return {
        "type": "assistant",
        "uuid": f"t-{second}",
        "sessionId": SESSION,
        "timestamp": stamp(second),
        "message": {"role": "assistant", "content": [{"type": "text", "text": "PRIVATE-REPLY"}]},
    }


def write_transcript(directory: Path, name: str, rows: list[Any]) -> Path:
    """Write one `.jsonl` file: dicts become JSON lines, str and bytes are written as they are."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    with path.open("wb") as handle:
        for row in rows:
            if isinstance(row, bytes):
                handle.write(row + b"\n")
            elif isinstance(row, str):
                handle.write(row.encode("utf-8") + b"\n")
            else:
                handle.write(json.dumps(row, separators=(",", ":")).encode("utf-8") + b"\n")
    return path
