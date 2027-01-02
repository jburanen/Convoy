"""Running without the web UI (``CONVOY_UI=off``).

Then /health, /api/v1 and the upload path are the only routes there are: the others
are never registered, so nothing has to guard them. Every route of /api/v1 wants an
API token or an upload ticket, so a headless Convoy counts as protected, whatever the
settings for signing in say.
"""

from __future__ import annotations

from collections.abc import Mapping

import structlog

from ..envcompat import compat_env
from ..errors import ConfigError
from ..store import Store, utcnow
from .auth import BASIC_AUTH_PASSWORD_ENV

logger = structlog.get_logger(__name__)

UI_ENV = "CONVOY_UI"
# meta table: set by the first headless start, and never removed.
_HEADLESS_META_KEY = "has_been_headless"
_ON = ("1", "true", "yes", "on")
_OFF = ("0", "false", "no", "off")


def ui_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """On unless it is turned off. A value that is neither stops the start: a typo
    must not open the UI of a Convoy that was meant to have none."""
    value = (compat_env(environ).get(UI_ENV) or "").strip().lower()
    if not value or value in _ON:
        return True
    if value in _OFF:
        return False
    raise ConfigError(f"{UI_ENV} must be on or off, got {value!r}")


def started_headless(store: Store) -> None:
    """Remember it, and say so. As a warning, since that is the level that is logged
    unless someone changes it."""
    store.set_meta(_HEADLESS_META_KEY, "1")
    now = utcnow()
    usable = [t for t in store.list_api_tokens() if t.expires_at is None or t.expires_at > now]
    logger.warning(
        "running headless: there is no web UI, and /api/v1 is the only way in",
        tokens=len(usable),
        hint=f"set {UI_ENV}=on for the web UI",
    )
    if not usable:
        logger.warning(
            "there is no API token that works, so nobody can get in yet",
            hint="create one: docker exec convoy convoy token create <name> --scope manage",
        )


def check_default_password(store: Store) -> None:
    """For a start with the web UI and the password that everyone knows. Whoever ran
    this Convoy headless had no reason to change it, and no login page that warned them.
    Raises ConfigError."""
    if store.get_meta(_HEADLESS_META_KEY) is None:
        return
    raise ConfigError(
        "refusing to turn the web UI back on with the default password (admin/admin): this "
        f"Convoy has run headless. Set {BASIC_AUTH_PASSWORD_ENV} to another password, or "
        f"configure LDAP, or set {UI_ENV}=off to stay headless"
    )
