"""Environment manager — DB-backed, UI-editable management environments.

Environments and their management-server inventories live in the database so the
web UI can add/edit them at runtime.
On first startup they are **seeded once** from config.yaml + inventory files;
after that the database is authoritative and the config files are ignored.

CDT's bulk firewall fleet is not stored here — it discovers its own targets at
deploy time. Firewalls patched directly via CPUSE live in their own table
(firewalls.py's FirewallManager) but share this module's ``rebuild()`` so both
kinds of host end up in the same per-environment Inventory/HostConnector.
Credentials stay in their own per-environment namespace (credentials.py);
deleting an environment also **purges its credentials** so a later same-named
environment can't inherit the old secrets.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable

from ..config import Config
from ..credentials import CredentialStore
from ..errors import InventoryError
from ..inventory import MANAGEMENT_PLANE_ROLES, Host, Inventory, Role, Site
from ..reporting import get_logger
from ..revisions import UNCHECKED, Expected, check_revision, environment_revision, setup_change
from ..store import EnvHostRow, FirewallRow, Store
from .common import ClientFactory, EnvironmentRegistry, HostConnector
from .flight_ops import normalize_checks

logger = get_logger(__name__)

# Names may contain upper/lowercase letters, digits, spaces, '_' and '-', and
# must start with a letter or digit (surrounding whitespace is stripped before
# validation, so a name can't end in a space either). Used verbatim as the URL
# path param (the UI percent-encodes it) and as the credential namespace key;
# case-sensitive, so "Corp" and "corp" are distinct environments.
_ENV_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,31}")
_SEEDED_META_KEY = "environments_seeded"

# Roles a management environment's inventory may hold (what this tool connects to
# and patches locally via CPUSE) — shared with services/common.py via inventory.
MANAGEMENT_ROLES = MANAGEMENT_PLANE_ROLES

# Roles that only exist in a Multi-Domain deployment — used to infer is_mds when
# seeding an environment from a config-defined inventory file.
_MDS_FAMILY_ROLES = (Role.PRIMARY_MDS, Role.SECONDARY_MDS, Role.MLM, Role.MDS)


class EnvironmentManager:
    """Owns environment/server persistence and keeps the live registry in sync."""

    def __init__(
        self,
        store: Store,
        registry: EnvironmentRegistry,
        credentials: CredentialStore | None,
        client_factory: ClientFactory | None = None,
        *,
        auth_enabled: bool = True,
    ) -> None:
        self._store = store
        self._registry = registry
        self._credentials = credentials
        self._client_factory = client_factory
        # Whether an authenticator (LDAP) is actually configured for this run —
        # storing credentials on disk requires it, same as the master key,
        # for every environment including one seeded from config.yaml with
        # credential_storage_enabled=True (see rebuild() and the module-level
        # comment on seed_from_config). Fixed for the process lifetime: auth
        # config is resolved once at startup and doesn't change without a
        # restart. Defaults True so tests exercising this class directly
        # (without auth in the picture) keep their prior behavior; create_app
        # is the one caller that passes the real value.
        self._auth_enabled = auth_enabled

    # -- startup ----------------------------------------------------------------

    def seed_from_config(self, config: Config) -> None:
        """First-run only: import config-defined environments + their inventory
        files into the DB. A meta flag makes this idempotent, so deleting every
        environment in the UI stays deleted across restarts."""
        if self._store.get_meta(_SEEDED_META_KEY):
            return
        for env_def in config.resolved_environments():
            inventory = Inventory.load(env_def.inventory) if env_def.inventory.is_file() else None
            # Config-seeded environments preserve the pre-feature behaviour of
            # storing credentials; only UI-created environments default to off.
            # This is a stored *preference*, not a guarantee — rebuild() still
            # ANDs it with auth being configured, so a seeded environment is no
            # more able to use storage without auth than a UI-created one.
            # MDS-ness is inferred from the seeded inventory (an operator setting
            # up a fresh environment via the UI declares it explicitly instead).
            is_mds = inventory is not None and any(
                h.role in _MDS_FAMILY_ROLES for h in _all_hosts(inventory)
            )
            self._store.insert_environment(
                env_def.name, credential_storage_enabled=True, is_mds=is_mds
            )
            if inventory is not None:
                for host in _all_hosts(inventory):
                    if host.role in MANAGEMENT_ROLES:
                        self._store.upsert_env_host(_row_from_host(env_def.name, host))
            else:
                logger.warning(
                    "seed: no inventory file for environment",
                    environment=env_def.name,
                    path=str(env_def.inventory),
                )
        self._store.set_meta(_SEEDED_META_KEY, "1")
        logger.info("environments seeded from config")

    def rebuild(self) -> None:
        """Rebuild the live registry from the database (call after any change).
        Management servers and firewalls are merged into one host list per
        environment — HostConnector gates which is which by role, so a single
        Inventory/connector serves both (see services/common.py).

        A connector's *effective* credential_storage_enabled is the DB flag
        AND auth being configured — never the DB flag alone. Same prerequisite
        for every environment, including one seeded from config.yaml with the
        flag already on (see seed_from_config): without auth, storage is
        unusable there exactly as it is for a UI-created environment that
        never got past set_credential_storage's own auth check."""
        connectors: dict[str, HostConnector] = {}
        for env in self._store.list_environments():
            hosts = [_host_from_row(r) for r in self._store.list_env_hosts(env.name)]
            hosts += [_host_from_row(r) for r in self._store.list_firewalls(env.name)]
            inventory = Inventory(sites=[Site(name=env.name, hosts=hosts)])
            connectors[env.name] = HostConnector(
                inventory,
                self._credentials,
                self._client_factory,
                environment=env.name,
                credential_storage_enabled=env.credential_storage_enabled and self._auth_enabled,
                is_mds=env.is_mds,
                api_only=env.api_only,
            )
        self._registry.rebuild(connectors)

    # -- environment CRUD --------------------------------------------------------

    @setup_change
    def create_environment(self, name: str, *, is_mds: bool = False) -> str:
        """Create an environment; returns the normalized (stripped) name."""
        name = name.strip()
        if not _ENV_NAME_RE.fullmatch(name):
            raise InventoryError(
                f"invalid environment name {name!r}: letters, digits, spaces, "
                "'_' and '-', starting with a letter or digit, max 32 chars"
            )
        try:
            self._store.insert_environment(name, credential_storage_enabled=False, is_mds=is_mds)
        except sqlite3.IntegrityError:
            raise InventoryError(f"environment {name!r} already exists") from None
        self.rebuild()
        return name

    @setup_change
    def set_environment_kind(self, name: str, is_mds: bool) -> None:
        """Declare an environment SMS or Multi-Domain (MDS) — decides which
        command variants (discovery, and future MDS-vs-SMS-specific tasks) apply
        to every server in it."""
        if not self._store.set_environment_kind(name, is_mds):
            raise InventoryError(f"unknown environment: {name!r}")
        self.rebuild()

    @setup_change
    def set_environment_access(self, name: str, api_only: bool) -> None:
        """Declare an environment SSH-reachable or API-only — decides whether
        HostConnector allows SSH to its management-plane hosts at all (see
        HostConnector.api_only). Orthogonal to is_mds."""
        if not self._store.set_environment_access(name, api_only):
            raise InventoryError(f"unknown environment: {name!r}")
        self.rebuild()

    @setup_change
    def set_environment_type(
        self, name: str, *, is_mds: bool, api_only: bool, expected: Expected = UNCHECKED
    ) -> None:
        """Set both kind and access mode together.

        The UI presents these as ONE choice — SmartCenter (SMS), Multi-Domain
        (MDS) or Smart-1 Cloud — so they have to move together: applying them as
        two separate calls leaves an environment briefly (or, if the second call
        fails, permanently) in a combination the operator never picked. Both
        setters remain for the two existing endpoints; this rebuilds once, at
        the end, rather than once per flag.
        """
        self._check(name, expected)
        if not self._store.set_environment_kind(name, is_mds):
            raise InventoryError(f"unknown environment: {name!r}")
        if not self._store.set_environment_access(name, api_only):
            raise InventoryError(f"unknown environment: {name!r}")
        self.rebuild()

    @setup_change
    def set_skip_verify_default(
        self, name: str, skip: bool, *, expected: Expected = UNCHECKED
    ) -> None:
        """Set the Management tab's default for the per-install "skip verify"
        checkbox — purely a UI default, doesn't change what any command does."""
        self._check(name, expected)
        if not self._store.set_environment_skip_verify_default(name, skip):
            raise InventoryError(f"unknown environment: {name!r}")

    @setup_change
    def set_flight_checks_default(self, name: str, checks: Iterable[str]) -> list[str]:
        """Set which pre-/post-flight checks the install dialog pre-selects —
        purely a UI default. Returns the list as saved."""
        saved = normalize_checks(checks)
        if not self._store.set_environment_flight_checks_default(name, saved):
            raise InventoryError(f"unknown environment: {name!r}")
        return saved

    @setup_change
    def set_credential_storage(
        self, name: str, enabled: bool, *, expected: Expected = UNCHECKED
    ) -> int:
        """Enable or disable credential storage for an environment.

        Disabling **purges** any stored credential sets for it — the operator opted
        out of keeping secrets on disk, so we don't leave them lying around (and
        they would be unused anyway). Servers are auto-unassigned via the FK.
        Returns the number of credential sets purged."""
        self._check(name, expected)
        if not self._store.set_environment_credential_storage(name, enabled):
            raise InventoryError(f"unknown environment: {name!r}")
        purged = 0
        if not enabled:
            purged = self._store.delete_environment_credential_sets(name)
            if purged:
                logger.info(
                    "purged credential sets on disabling storage", environment=name, count=purged
                )
        self.rebuild()
        return purged

    @setup_change
    def rename_environment(self, old: str, new: str, *, expected: Expected = UNCHECKED) -> str:
        """Rename an environment; its servers, credentials, and job history move
        with it atomically. Returns the normalized new name.

        A job already RUNNING against the old name keeps its in-memory name and
        will fail its next registry lookup — acceptable: renames are an
        operator action taken outside patching windows."""
        self._check(old, expected)
        new = new.strip()
        if not _ENV_NAME_RE.fullmatch(new):
            raise InventoryError(
                f"invalid environment name {new!r}: letters, digits, spaces, "
                "'_' and '-', starting with a letter or digit, max 32 chars"
            )
        if new == old:
            return new
        try:
            if not self._store.rename_environment(old, new):
                raise InventoryError(f"unknown environment: {old!r}")
        except sqlite3.IntegrityError:
            raise InventoryError(f"environment {new!r} already exists") from None
        logger.info("renamed environment", old=old, new=new)
        self.rebuild()
        return new

    @setup_change
    def reorder_environments(self, names: list[str]) -> None:
        """Set the order environments are listed in (Manage Environments and
        the env picker). ``names`` must name every environment exactly once."""
        if not self._store.reorder_environments(names):
            raise InventoryError(
                "environment order must list every environment exactly once; reload and try again"
            )
        self.rebuild()  # the registry, and so GET /api/environments, follows it

    @setup_change
    def delete_environment(self, name: str, *, expected: Expected = UNCHECKED) -> None:
        self._check(name, expected)
        if not self._store.delete_environment(name):
            raise InventoryError(f"unknown environment: {name!r}")
        # Purge credential sets too: a same-named environment created later must NOT
        # inherit the deleted one's secrets. env_hosts go via FK cascade.
        purged = self._store.delete_environment_credential_sets(name)
        if purged:
            logger.info(
                "purged credential sets on environment delete", environment=name, count=purged
            )
        self.rebuild()

    # -- credential-set assignment ----------------------------------------------

    @setup_change
    def assign_credential(self, environment: str, host_name: str, set_name: str | None) -> None:
        """Assign a credential set (by name) to a management server, or clear the
        assignment with ``None``. Rebuilds the registry so resolution sees it."""
        self._require_env(environment)
        set_id: str | None = None
        if set_name is not None:
            row = self._store.get_credential_set_by_name(environment, set_name)
            if row is None:
                raise InventoryError(
                    f"credential set {set_name!r} not found in environment {environment!r}"
                )
            set_id = row.id
        if not self._store.assign_credential_set(environment, host_name, set_id):
            raise InventoryError(f"server {host_name!r} not found in environment {environment!r}")
        self.rebuild()

    # -- management-server CRUD --------------------------------------------------

    def list_servers(self, environment: str) -> list[EnvHostRow]:
        self._require_env(environment)
        return self._store.list_env_hosts(environment)

    @setup_change
    def add_server(
        self,
        environment: str,
        *,
        name: str,
        address: str,
        role: str,
        ssh_user: str,
        ssh_port: int = 22,
        notes: str | None = None,
        mgmt_api_context: str | None = None,
    ) -> None:
        """Add or update a management server. Validates via the Host model. A newly
        added server inherits the environment's default credential set (if one is
        set), so manually-added and discovered servers are ready to use at once."""
        self._require_env(environment)
        parsed_role = _parse_management_role(role)
        # Reuse Host for field validation (name/address non-empty, port range).
        host = Host(
            name=name,
            address=address,
            role=parsed_role,
            ssh_port=ssh_port,
            ssh_user=ssh_user,
            mgmt_api_context=mgmt_api_context,
        )
        is_new = self._store.get_env_host(environment, host.name) is None
        if is_new and self._store.get_firewall(environment, host.name) is not None:
            raise InventoryError(
                f"name {host.name!r} already exists — it is already used by a firewall in "
                f"environment {environment!r}; names must be unique across servers and firewalls"
            )
        self._store.upsert_env_host(
            EnvHostRow(
                environment=environment,
                name=host.name,
                address=host.address,
                role=host.role.value,
                ssh_port=host.ssh_port,
                ssh_user=host.ssh_user,
                notes=notes,
                mgmt_api_context=host.mgmt_api_context,
            )
        )
        if is_new:
            default = self._store.get_default_credential_set(environment)
            if default is not None:
                self._store.assign_credential_set(environment, host.name, default.id)
        self.rebuild()

    @setup_change
    def remove_server(self, environment: str, name: str) -> None:
        self._require_env(environment)
        if not self._store.delete_env_host(environment, name):
            raise InventoryError(f"server {name!r} not found in environment {environment!r}")
        self.rebuild()

    # -- helpers -----------------------------------------------------------------

    def _check(self, name: str, expected: Expected) -> None:
        self._require_env(name)
        row = self._store.get_environment(name)
        check_revision(f"environment {name!r}", environment_revision(self._store, row), expected)

    def _require_env(self, environment: str) -> None:
        if not self._store.environment_exists(environment):
            raise InventoryError(f"unknown environment: {environment!r}")


def _all_hosts(inventory: Inventory) -> list[Host]:
    return [h for site in inventory.sites for h in site.hosts]


def _row_from_host(environment: str, host: Host) -> EnvHostRow:
    return EnvHostRow(
        environment=environment,
        name=host.name,
        address=host.address,
        role=host.role.value,
        ssh_port=host.ssh_port,
        ssh_user=host.ssh_user,
        notes=host.notes,
        mgmt_api_context=host.mgmt_api_context,
    )


def _host_from_row(row: EnvHostRow | FirewallRow) -> Host:
    return Host(
        name=row.name,
        address=row.address,
        role=Role(row.role),
        ssh_port=row.ssh_port,
        ssh_user=row.ssh_user,
        notes=row.notes,
        credential_set_id=row.credential_set_id,
        # FirewallRow has no such column — only a management server can be an
        # S1C tenant, and getattr keeps this one conversion serving both.
        mgmt_api_context=getattr(row, "mgmt_api_context", None),
    )


# Roles the UI offers when adding a server (legacy management/mds are accepted but
# not advertised). Used only to build the validation error message.
_OFFERED_ROLES = (
    Role.PRIMARY_SMS,
    Role.SECONDARY_SMS,
    Role.LOG_SERVER,
    Role.PRIMARY_MDS,
    Role.SECONDARY_MDS,
    Role.MLM,
    Role.SMARTEVENT,
)


def _parse_management_role(role: str) -> Role:
    try:
        parsed = Role(role)
    except ValueError:
        raise InventoryError(
            f"invalid role {role!r}: management environments hold "
            f"{', '.join(r.value for r in _OFFERED_ROLES)} servers"
        ) from None
    if parsed not in MANAGEMENT_ROLES:
        raise InventoryError(
            f"role {role!r} is not a management server role — firewalls are "
            "discovered by CDT, not added here"
        )
    return parsed
