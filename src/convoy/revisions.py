"""Refusing a change to something that was changed since it was read.

Every item of the setup (an environment, a server, a firewall, a credential set)
has a revision: a hash of what is stored, which whoever reads the item gets along
with it and gives back with the change. If the item no longer has it, someone
else was there first, and the change is refused rather than undoing theirs.

It is made from the row, not stored in it, so nothing that writes a row can
forget to raise it. The check and the change happen under ``Store.setup_lock``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Any, Concatenate, Final, ParamSpec, Protocol, TypeVar

from .errors import ItemChangedError
from .store import CredentialSetRow, EnvHostRow, EnvironmentRow, FirewallRow, Store


class _Unchecked:
    __slots__ = ()

    def __repr__(self) -> str:
        return "<unchecked>"


# For what the service does by itself, which has no earlier reading to compare.
UNCHECKED: Final = _Unchecked()
# A revision, or None: the item must not exist yet.
Expected = str | None | _Unchecked


def _hash(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:20]


def host_revision(row: EnvHostRow | FirewallRow | None) -> str | None:
    return None if row is None else _hash(row.model_dump(mode="json"))


def credential_set_revision(row: CredentialSetRow | None) -> str | None:
    """Encrypting the same secret again gives another ciphertext, so this changes
    whenever one is entered, and says nothing about what it is."""
    if row is None:
        return None
    return _hash(row.model_dump(mode="json", exclude={"updated_at"}))


def environment_revision(store: Store, row: EnvironmentRow | None) -> str | None:
    """Also changes when a server, firewall or credential set comes or goes, as
    deleting the environment deletes them."""
    if row is None:
        return None
    return _hash(
        row.model_dump(mode="json"),
        sorted(r.id for r in store.list_env_hosts(row.name)),
        sorted(r.id for r in store.list_firewalls(row.name)),
        sorted(r.id for r in store.list_credential_sets(row.name)),
    )


def check_revision(what: str, current: str | None, expected: Expected) -> None:
    """Call it with ``Store.setup_lock`` held. Raises ItemChangedError."""
    if isinstance(expected, _Unchecked) or current == expected:
        return
    if current is None:
        raise ItemChangedError(f"{what} was deleted since you read it; reload and look again")
    if expected is None:
        raise ItemChangedError(
            f"{what} already exists; to change it, read it first and send its revision"
        )
    raise ItemChangedError(
        f"{what} was changed by someone else since you read it, so nothing was saved; "
        "reload and look again"
    )


class _HasStore(Protocol):
    _store: Store


S = TypeVar("S", bound=_HasStore)
P = ParamSpec("P")
R = TypeVar("R")


def setup_change(
    method: Callable[Concatenate[S, P], R],
) -> Callable[Concatenate[S, P], R]:
    """One change of the setup at a time, from its check to its last write."""

    def locked(self: S, /, *args: P.args, **kwargs: P.kwargs) -> R:
        with self._store.setup_lock:
            return method(self, *args, **kwargs)

    locked.__name__ = method.__name__
    locked.__doc__ = method.__doc__
    return locked
