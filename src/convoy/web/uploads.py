"""Package uploads: the checks every upload gets, and uploads with a ticket.

A ticket lets a browser on Majakka's page send a package straight to Convoy
without ever holding an API token. Majakka's server, which has the token, asks
for the ticket (``POST /api/v1/uploads``) and gives it to the browser, which
then sends the raw file (``PUT /api/v1/uploads/<filename>``). The ticket is good
for that one file, once, within five minutes.

That PUT is the only thing in Convoy that answers other origins, and only the
one in the settings (``majakka_url``). It never looks at cookies.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import secrets
import shutil
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from ..envcompat import compat_env
from ..errors import OrchestratorError
from ..packages import PackageStore, check_filename
from ..services.automation import AutomationService, Caller
from ..store import ApiTokenRow, utcnow
from .api_tokens import ApiTokenManager, TokenScope

# Ceiling on one package upload. Check Point JHF bundles run to a few GB, so
# this has to be generous — it exists to stop an unbounded or repeated upload
# filling /data, which also holds the SQLite DB and the job archive, not to
# second-guess a legitimate package. Overridable for deployments with unusually
# large images.
MAX_UPLOAD_BYTES = int(compat_env().get("CONVOY_MAX_UPLOAD_BYTES") or 16 * 1024**3)
# Keep this much free beyond the incoming file, so an upload that just fits
# doesn't leave the DB with nowhere to write.
_FREE_SPACE_MARGIN = 1 * 1024**3
UPLOAD_CHUNK = 1024 * 1024

TICKET_PREFIX = "convoyup_"
TICKET_LIFETIME = timedelta(minutes=5)
# An upload may take hours, but not stand still: its partial file takes up space.
_IDLE_SECONDS = 300.0
_PREFLIGHT_SECONDS = "600"


def check_upload_size(size: int, directory: Path) -> None:
    """Refuse an upload over the limit, or one the package volume can't hold."""
    if size > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"upload is {size} bytes, over the {MAX_UPLOAD_BYTES}-byte limit",
        )
    # /data also holds the SQLite DB (jobs, sessions, encrypted credentials) and
    # the job archive, so filling it does not merely fail the upload — it starts
    # failing session and job writes too.
    free = shutil.disk_usage(directory).free
    if size + _FREE_SPACE_MARGIN > free:
        raise HTTPException(
            status_code=507,
            detail=(
                f"not enough free space to accept this upload: {size} bytes "
                f"incoming, {free} bytes free on the package volume"
            ),
        )


def staging_path(directory: Path) -> Path:
    return directory / f".upload-{uuid.uuid4().hex}"


@dataclass(frozen=True)
class UploadTicket:
    filename: str
    size: int
    caller: Caller
    token: ApiTokenRow  # the API token that asked for it
    expires_at: datetime


class UploadTickets:
    """In memory, as a hash: a restart ends them, and the client asks again."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tickets: dict[str, UploadTicket] = {}

    def issue(
        self, filename: str, size: int, caller: Caller, token: ApiTokenRow
    ) -> tuple[str, UploadTicket]:
        raw = TICKET_PREFIX + secrets.token_urlsafe(32)
        now = utcnow()
        ticket = UploadTicket(filename, size, caller, token, now + TICKET_LIFETIME)
        with self._lock:
            self._tickets = {k: t for k, t in self._tickets.items() if now < t.expires_at}
            self._tickets[_hash(raw)] = ticket
        return raw, ticket

    def redeem(self, raw: str) -> UploadTicket | None:
        """Takes the ticket: whatever becomes of the upload, it is used up."""
        with self._lock:
            ticket = self._tickets.pop(_hash(raw), None)
        return ticket if ticket is not None and utcnow() < ticket.expires_at else None


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


async def _receive(request: Request, staged: Path, size: int) -> None:
    """The body, to ``staged``. Raises unless it is exactly ``size`` bytes."""
    written = 0
    pending = bytearray()
    chunks = request.stream()
    with staged.open("wb") as out:
        while True:
            try:
                async with asyncio.timeout(_IDLE_SECONDS):
                    chunk = await anext(chunks, None)
            except TimeoutError:
                raise HTTPException(status_code=408, detail="the upload stood still") from None
            if chunk is not None:
                written += len(chunk)
                if written > size:
                    break
                pending += chunk
            if pending and (chunk is None or len(pending) >= UPLOAD_CHUNK):
                await asyncio.to_thread(out.write, bytes(pending))
                pending.clear()
            if chunk is None:
                break
    if written != size:
        raise _wrong_size(size)


def _wrong_size(size: int) -> HTTPException:
    return HTTPException(
        status_code=400, detail=f"the file does not have the {size} bytes the ticket is for"
    )


async def _upload(
    filename: str, request: Request, map_error: Callable[[OrchestratorError], HTTPException]
) -> JSONResponse:
    tickets: UploadTickets = request.app.state.upload_tickets
    tokens: ApiTokenManager = request.app.state.api_tokens
    packages: PackageStore = request.app.state.packages
    automation: AutomationService = request.app.state.automation

    scheme, _, raw = request.headers.get("authorization", "").partition(" ")
    ticket = tickets.redeem(raw.strip()) if scheme.lower() == "bearer" else None
    # The token again, so that revoking it ends its tickets too.
    if ticket is None or not await asyncio.to_thread(
        tokens.still_allows, ticket.token, TokenScope.DEPLOY
    ):
        raise HTTPException(
            status_code=401,
            detail="a valid upload ticket is required: each works once, for five minutes",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if filename != ticket.filename:
        raise HTTPException(status_code=400, detail=f"the ticket is for {ticket.filename!r}")
    declared = request.headers.get("content-length")
    if declared is not None and declared != str(ticket.size):
        raise _wrong_size(ticket.size)
    check_upload_size(ticket.size, packages.directory)

    staged = staging_path(packages.directory)
    try:
        await _receive(request, staged, ticket.size)
        job = await asyncio.to_thread(
            automation.store_upload, filename, ticket.size, staged, ticket.caller
        )
    except ClientDisconnect:  # nobody is left to read this
        raise HTTPException(status_code=400, detail="the upload broke off") from None
    except OrchestratorError as exc:
        raise map_error(exc) from exc
    except OSError as exc:
        if exc.errno not in (errno.ENOSPC, errno.EDQUOT):
            raise
        raise HTTPException(status_code=507, detail="the package volume is full") from exc
    finally:
        staged.unlink(missing_ok=True)
    from .api_v1 import job_out  # it imports this module

    return JSONResponse(job_out(job).model_dump(mode="json"))


def build_upload_router(
    prefix: str, map_error: Callable[[OrchestratorError], HTTPException]
) -> APIRouter:
    """The browser's side. Include it before the router that wants API tokens."""
    router = APIRouter(prefix=prefix, tags=["automation"])

    def cors(request: Request) -> dict[str, str]:
        """Headers for the answer. Raises for an origin that gets none."""
        origin = request.headers.get("origin")
        if origin is None:  # not a browser
            return {}
        if origin != request.app.state.majakka_origin:
            raise HTTPException(
                status_code=403,
                detail="uploads from this origin are not allowed (see CONVOY_MAJAKKA_URL)",
                headers={"Vary": "Origin"},
            )
        return {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}

    @router.options("/uploads/{filename}", include_in_schema=False)
    def preflight(filename: str, request: Request) -> Response:
        headers = cors(request)
        if headers:
            headers |= {
                "Access-Control-Allow-Methods": "PUT",
                "Access-Control-Allow-Headers": "Authorization, Content-Type",
                "Access-Control-Max-Age": _PREFLIGHT_SECONDS,
            }
        return Response(status_code=204, headers=headers)

    @router.put("/uploads/{filename}")
    async def upload(filename: str, request: Request) -> Response:
        """The raw file, with a ticket instead of an API token. Answers with the
        finished job, which says whether the package was stored."""
        headers = cors(request)
        try:
            response = await _upload(filename, request, map_error)
        except HTTPException as exc:  # with the headers, so the page can read why
            response = JSONResponse(
                {"detail": exc.detail}, exc.status_code, headers=dict(exc.headers or {})
            )
        response.headers.update(headers)
        return response

    return router


def checked_filename(filename: str, map_error: Callable[[OrchestratorError], HTTPException]) -> str:
    """Before a byte is written: the name ends up in remote shell commands."""
    try:
        return check_filename(filename)
    except OrchestratorError as exc:
        raise map_error(exc) from exc
