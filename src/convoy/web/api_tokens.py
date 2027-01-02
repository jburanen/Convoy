"""Bearer tokens for the automation API (``/api/v1``, see api_v1.py).

A token is for another system rather than a person, so it is separate from web
sessions in both directions: a session cookie is not accepted on ``/api/v1``,
and a token is not accepted anywhere else. That keeps the tokens themselves out
of its reach whatever its scope, and environments and credentials unless it was
made with the scope ``manage``. A token never gets another scope: it takes a new one.
"""

from __future__ import annotations

import re
import secrets
from datetime import timedelta
from enum import StrEnum

from ..errors import AuthError
from ..reporting import get_logger
from ..store import ApiTokenRow, Store, utcnow
from .auth import hash_token

logger = get_logger(__name__)

# Recognisable in a secret scanner's output, or in a file it was pasted into.
TOKEN_PREFIX = "convoy_"
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}\Z")
# A client may poll every few seconds: don't turn each poll into a DB write.
_TOUCH_INTERVAL = timedelta(minutes=1)


class TokenScope(StrEnum):
    READ = "read"  # hosts, packages, jobs and their logs
    DEPLOY = "deploy"  # also everything that changes a host or a package

    MANAGE = "manage"  # also the setup: environments, hosts and credentials (api_setup.py)

    def allows(self, wanted: TokenScope) -> bool:
        order = list(TokenScope)  # each has what those before it have
        return order.index(self) >= order.index(wanted)


class ApiTokenManager:
    def __init__(self, store: Store) -> None:
        self._store = store

    def create(
        self, name: str, scope: TokenScope, *, created_by: str, expires_days: int | None
    ) -> tuple[str, ApiTokenRow]:
        """The raw token, shown once and never stored, and its record."""
        name = name.strip()
        # Jobs run as "<user> via <token>": the name must not look like both.
        if not _NAME_RE.match(name) or " via " in name:
            raise AuthError(
                "a token name has up to 40 letters, digits, spaces, dots, hyphens or "
                "underscores, starts with a letter or digit, and has no ' via ' in it"
            )
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        now = utcnow()
        row = ApiTokenRow(
            name=name,
            token_hash=hash_token(token),
            scope=scope.value,
            created_by=created_by,
            created_at=now,
            expires_at=now + timedelta(days=expires_days) if expires_days else None,
        )
        self._store.insert_api_token(row)  # StoreError if the name is taken
        logger.info("api token created", token=name, scope=scope.value, user=created_by)
        return token, row

    def validate(self, token: str) -> ApiTokenRow | None:
        row = self._store.get_api_token(hash_token(token))
        now = utcnow()
        if row is None or (row.expires_at is not None and now >= row.expires_at):
            return None
        if row.last_used_at is None or now - row.last_used_at >= _TOUCH_INTERVAL:
            self._store.touch_api_token(row.id, now)
        return row

    def still_allows(self, token: ApiTokenRow, wanted: TokenScope) -> bool:
        """Is a token that was valid before neither revoked nor expired since?"""
        row = self._store.get_api_token(token.token_hash)
        return (
            row is not None
            and (row.expires_at is None or utcnow() < row.expires_at)
            and TokenScope(row.scope).allows(wanted)
        )

    def list(self) -> list[ApiTokenRow]:
        return self._store.list_api_tokens()

    def revoke(self, token_id: str, *, revoked_by: str | None) -> bool:
        removed = self._store.delete_api_token(token_id)
        if removed:
            logger.info("api token revoked", token_id=token_id, user=revoked_by)
        return removed
