"""Typed ways into parsed JSON, so a test can read a report without a cast or a suppression."""

import json


def obj(value: object) -> dict[str, object]:
    """`value` as a JSON object; the test fails when it is anything else."""
    assert isinstance(value, dict), type(value)
    return value


def arr(value: object) -> list[object]:
    """`value` as a JSON array."""
    assert isinstance(value, list), type(value)
    return value


def objs(value: object) -> list[dict[str, object]]:
    """`value` as a JSON array of objects."""
    return [obj(item) for item in arr(value)]


def parse(text: str) -> dict[str, object]:
    """The JSON object in `text`."""
    return obj(json.loads(text))


def skills_of(body: dict[str, object]) -> list[dict[str, object]]:
    """`skills` of a report."""
    return objs(body["skills"])
