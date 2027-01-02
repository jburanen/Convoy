"""Sending what starts a job in Convoy, so that it never starts twice.

Each such request has an id, which is saved before it is sent. If the answer is lost, the same
request goes out again with the same id, and Convoy answers with the job that is already there. The
id is kept until the job is done. So also after a restart of Majakka, asking for the same thing
leads to the job that Convoy has, and not to another one.

Secrets that belong to a request are not saved with it. They are only in memory, while it is sent.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from time import monotonic
from typing import Any, Generic, TypeVar
from uuid import uuid4

from majakka.core.plugins import CertificateError, PluginStore

from .api import Api, ApiError

MAX_USER = 64  # characters: Convoy refuses a request with a longer name
OLD = timedelta(days=1)
_AGAIN = 2.0  # seconds before the same request is sent again
_PATIENCE = 120.0  # seconds to go on with that
_QUICK_PATIENCE = 10.0  # while a user waits: Majakka gives a button 30 seconds
T = TypeVar("T")


def user_name(name: str) -> str | None:
    """As Convoy takes it."""
    printable = "".join(c if c.isprintable() else " " for c in name).strip()
    return printable[:MAX_USER].strip() or None


@dataclass(frozen=True)
class Sent(Generic[T]):
    key: str
    answer: T
    earlier: bool  # the id is of an earlier request, which got no answer or was not followed
    differs: bool  # and that one had other options, which are the ones that count


class Requests:
    def __init__(self, store: PluginStore) -> None:
        self._store = store
        self._lock = asyncio.Lock()

    async def send(
        self,
        api: Api,
        path: str,
        type_: type[T],
        body: dict[str, Any],
        *,
        user: str | None,
        about: str,
        key: str = "",
        quick: bool = False,
        allowed: Callable[[], bool] = lambda: True,
        secret: dict[str, str] | None = None,
    ) -> Sent[T]:
        """``about``: what makes it the same request, next to the path. ``allowed`` is asked before
        it goes out again, as it may be what starts the job. ``quick``: a user waits for it.
        ``secret``: more of the body, which is never saved.
        Raises ApiError, or CertificateError if nothing was sent."""
        key = key or _key(api.url, path, about)
        async with self._lock:
            entry = await self._store.get(key)
            if entry is None:
                named = body | ({"user": user} if user else {})
                saved: dict[str, Any] = {
                    "id": uuid4().hex,
                    "at": datetime.now(UTC).isoformat(),
                    "body": named,
                }
                await self._store.set(key, saved)
            else:
                saved = entry.value
        earlier = lost = entry is not None
        until = monotonic() + (_QUICK_PATIENCE if quick else _PATIENCE)
        while True:
            try:
                answer = await api.start(
                    path,
                    type_,
                    saved["body"] | (secret or {}) | {"request_id": saved["id"]},
                    8 if quick else 30,
                )
                break
            except CertificateError:  # before this one was sent
                if not lost:
                    await self.forget(key)
                raise
            except (ApiError, ConnectionError) as exc:
                if _refused(exc, lost):
                    await self.forget(key)
                    raise
                if isinstance(exc, ApiError) and exc.status in (401, 403):
                    raise ApiError(f"{exc} {_UNKNOWN}", exc.status) from exc
                lost = True
                if monotonic() >= until:
                    raise ApiError(f"{exc} {_UNKNOWN}") from exc
            await asyncio.sleep(_AGAIN)
            if not allowed():
                raise ApiError(
                    "Convoy did not answer, and the host may not restart any more, so the request "
                    f"was not sent again. {_UNKNOWN}"
                )
        differs = {k: v for k, v in saved["body"].items() if k != "user"} != body
        return Sent(key, answer, earlier, differs)

    async def pending(self, api: Api, path: str, about: str) -> bool:
        """Whether the same request went out before, and got no answer."""
        return await self._store.get(_key(api.url, path, about)) is not None

    async def started(self, key: str, job_id: str) -> None:
        if entry := await self._store.get(key):
            await self._store.set(key, entry.value | {"job": job_id})

    async def forget(self, key: str) -> None:
        """Its outcome is known: the next one is a new request."""
        await self._store.delete(key)

    async def clean_up(self) -> None:
        """Those with an unknown outcome stay, except uploads: a browser cannot go on with one."""
        before = datetime.now(UTC) - 2 * OLD
        for key in await self._store.keys():
            entry = await self._store.get(key)
            if entry is None or entry.updated_at > before:
                continue
            if key.startswith(UPLOAD) or (key.startswith(_REQUEST) and "job" in entry.value):
                await self._store.delete(key)


UPLOAD = "upload:"
_REQUEST = "request:"
_UNKNOWN = (
    "Convoy may have started it all the same: look at the deployments. If you start the same "
    "thing again here, it cannot run twice."
)


def _key(*of: str) -> str:
    return _REQUEST + hashlib.sha256(json.dumps(of).encode()).hexdigest()[:40]


def _refused(exc: Exception, lost: bool) -> bool:
    """Whether Convoy surely has no job for it. After a lost answer, only Convoy itself can say so,
    as it looks for the id first. But it checks the token before that."""
    if not isinstance(exc, ApiError):
        return False
    if exc.status in (401, 403):
        return not lost
    return exc.by_convoy or (400 <= exc.status < 500 and not lost)
