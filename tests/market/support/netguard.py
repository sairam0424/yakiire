"""Refuse the socket entry points that reach a network, for one block, and give them back.

`blocked_network()` replaces `socket.socket.connect`, `socket.socket.connect_ex`,
`socket.create_connection` and `socket.getaddrinfo` with refusals that raise `NetworkBlocked`.
The message names the call, never the host or the port. On the way out, even when the body
raises, each name goes back to what the block found: a name a class only inherited is deleted
again instead of copied onto it, and a nested block gives back the outer block's refusal, not
the global original. `socket.socketpair()` is untouched: it joins two local ends and uses none
of the four calls.
"""

import socket
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Final, NoReturn


class NetworkBlocked(AssertionError):
    """A test reached for the network."""


@dataclass(frozen=True, slots=True)
class Target:
    """One name to replace: the class or module that owns it, the attribute and the label."""

    owner: object
    name: str
    label: str


SOCKET_TARGETS: Final[tuple[Target, ...]] = (
    Target(socket.socket, "connect", "socket.socket.connect"),
    Target(socket.socket, "connect_ex", "socket.socket.connect_ex"),
    Target(socket, "create_connection", "socket.create_connection"),
    Target(socket, "getaddrinfo", "socket.getaddrinfo"),
)

_ABSENT: Final = object()


def _refusal(label: str) -> Callable[..., NoReturn]:
    """A new refusal for each block, so a block that leaks its own is told apart from the rest."""

    def refuse(*args: object, **kwargs: object) -> NoReturn:
        raise NetworkBlocked(f"network access blocked: {label}")

    return refuse


def _found(target: Target) -> object:
    """What the owner itself holds under the name (not what it inherits), or `_ABSENT`."""
    return vars(target.owner).get(target.name, _ABSENT)


def _give_back(target: Target, found: object) -> None:
    if found is not _ABSENT:
        setattr(target.owner, target.name, found)
    elif target.name in vars(target.owner):
        delattr(target.owner, target.name)


@contextmanager
def blocked_network(targets: Sequence[Target] = SOCKET_TARGETS) -> Iterator[None]:
    """Refuse every target inside the block; restore each one in a finally, last in, first out."""
    found = [(target, _found(target)) for target in targets]
    try:
        for target in targets:
            setattr(target.owner, target.name, _refusal(target.label))
        yield
    finally:
        for target, previous in reversed(found):
            _give_back(target, previous)
