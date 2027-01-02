"""Setting up Convoy from another system, through the automation API.

Like automation.py, it adds no way of its own to change anything: environments,
hosts and credential sets go through the services that Convoy's own pages use.
What it adds is for a caller that can't see those pages: everything about an
environment in one answer, a revision with each item that a change has to give
back (revisions.py), and request ids.

Secrets come in and never go out. They are not part of a request's fingerprint,
which is stored as plain text, so that only says which ones were given.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from ..credentials import CredentialKind, CredentialSetInfo, CredentialStore
from ..errors import CredentialError, InventoryError, JobConflictError, JobError
from ..inventory import Host
from ..reporting import get_logger
from ..revisions import (
    check_revision,
    credential_set_revision,
    environment_revision,
    host_revision,
    setup_change,
)
from ..store import EnvHostRow, EnvironmentRow, FirewallRow, JobRecord, JobStatus, RequestKey, Store
from ..transport.ssh import forget_host_key
from .api_access import ApiAccessDiagnosis, ApiAccessService
from .automation import Caller, once
from .common import EnvironmentRegistry, HostConnector
from .connect_primary import PrimaryConnectService
from .cred_ops import CredentialJobService
from .discovery import DiscoveryResult, DiscoveryService, DomainsResult
from .environments import EnvironmentManager
from .firewall_bootstrap import FirewallBootstrapService
from .firewalls import FirewallManager
from .mgmt_bootstrap import MgmtBootstrapService
from .prov_ops import UNSET, ProvisioningJobService, Unset
from .s1c import Smart1CloudConnection, Smart1CloudService

logger = get_logger(__name__)


class EnvironmentType(StrEnum):
    SMS = "sms"
    MDS = "mds"
    SMART1_CLOUD = "smart1cloud"

    @classmethod
    def of(cls, row: EnvironmentRow) -> EnvironmentType:
        if row.api_only:
            return cls.SMART1_CLOUD
        return cls.MDS if row.is_mds else cls.SMS

    @property
    def is_mds(self) -> bool:
        return self is EnvironmentType.MDS

    @property
    def api_only(self) -> bool:
        return self is EnvironmentType.SMART1_CLOUD


@dataclass(frozen=True)
class EnvironmentView:
    row: EnvironmentRow
    type: EnvironmentType
    stores_credentials: bool
    revision: str


@dataclass(frozen=True)
class SetupHost:
    row: EnvHostRow | FirewallRow
    credential_set: str | None
    revision: str


@dataclass(frozen=True)
class SetupCredentialSet:
    info: CredentialSetInfo
    used_by: list[str]  # names of hosts
    revision: str


@dataclass(frozen=True)
class SetupView:
    environment: EnvironmentView
    servers: list[SetupHost]
    firewalls: list[SetupHost]
    credential_sets: list[SetupCredentialSet]
    smart1cloud: Smart1CloudConnection | None


@dataclass(frozen=True)
class HostChange:
    """None, or UNSET where None is a value: leave it as it is, or the default
    for a new one."""

    address: str | None = None
    role: str | None = None
    ssh_user: str | None = None
    ssh_port: int | None = None
    notes: str | Unset | None = UNSET
    credential_set: str | Unset | None = UNSET
    # Only of a firewall.
    cluster_name: str | Unset | None = UNSET
    mds_domain: str | Unset | None = UNSET
    tags: list[str] | None = None


@dataclass(frozen=True, repr=False)  # a repr would have the secrets in it
class Secrets:
    """Of a credential set. None: leave it as it is."""

    ssh_password: str | None = None
    ssh_private_key: str | None = None
    expert_password: str | None = None
    api_key: str | None = None

    @property
    def given(self) -> list[str]:
        return [name for name, value in vars(self).items() if value is not None]


@dataclass(frozen=True, repr=False)
class NewAccount:
    """That a bootstrap makes on a server. With ``save_as`` it is also stored, as a
    credential set of that name: a new one, or the one that has ``revision``."""

    username: str
    password: str
    expert_password: str | None = None
    save_as: str | None = None
    revision: str | None = None


class SetupService:
    def __init__(
        self,
        *,
        store: Store,
        registry: EnvironmentRegistry,
        environments: EnvironmentManager,
        firewalls: FirewallManager,
        credentials: CredentialStore | None,
        locked_reason: str | None,
        auth_enabled: bool,
        hosts: ProvisioningJobService,
        credential_jobs: CredentialJobService | None,
        primary: PrimaryConnectService,
        api_access: ApiAccessService,
        mgmt_bootstrap: MgmtBootstrapService,
        firewall_bootstrap: FirewallBootstrapService,
        smart1cloud: Smart1CloudService,
        discovery: DiscoveryService,
    ) -> None:
        self._store = store
        self._registry = registry
        self._environments = environments
        self._firewalls = firewalls
        self._credentials = credentials
        self._locked_reason = locked_reason
        self._auth_enabled = auth_enabled
        self._hosts = hosts
        self._credential_jobs = credential_jobs
        self._primary = primary
        self._api_access = api_access
        self._mgmt_bootstrap = mgmt_bootstrap
        self._firewall_bootstrap = firewall_bootstrap
        self._smart1cloud = smart1cloud
        self._discovery = discovery

    # -- reading (contacts no host) ------------------------------------------------

    @setup_change  # not a change, but one that is half done must not be read
    def environments(self) -> list[EnvironmentView]:
        return [self._environment_view(row) for row in self._store.list_environments()]

    @setup_change
    def environment(self, name: str) -> EnvironmentView:
        row = self._store.get_environment(name)
        if row is None:
            raise InventoryError(f"unknown environment: {name!r}")
        return self._environment_view(row)

    @setup_change
    def view(self, name: str) -> SetupView:
        environment = self.environment(name)
        sets = self._store.list_credential_sets(name)
        names = {s.id: s.name for s in sets}

        def hosts(rows: Sequence[EnvHostRow | FirewallRow]) -> list[SetupHost]:
            return [
                SetupHost(r, names.get(r.credential_set_id or ""), host_revision(r) or "")
                for r in rows
            ]

        servers = hosts(self._store.list_env_hosts(name))
        firewalls = hosts(self._store.list_firewalls(name))
        return SetupView(
            environment=environment,
            servers=servers,
            firewalls=firewalls,
            credential_sets=[
                SetupCredentialSet(
                    info=CredentialStore.info_of(s),
                    used_by=[
                        h.row.name
                        for h in [*servers, *firewalls]
                        if h.row.credential_set_id == s.id
                    ],
                    revision=credential_set_revision(s) or "",
                )
                for s in sets
            ],
            smart1cloud=self._smart1cloud.connection(name),
        )

    def _environment_view(self, row: EnvironmentRow) -> EnvironmentView:
        return EnvironmentView(
            row=row,
            type=EnvironmentType.of(row),
            stores_credentials=self._registry.get(row.name).credential_storage_enabled,
            revision=environment_revision(self._store, row) or "",
        )

    # -- environments --------------------------------------------------------------

    @setup_change
    def create_environment(
        self, name: str, type_: EnvironmentType, store_credentials: bool, caller: Caller
    ) -> EnvironmentView:
        if store_credentials:
            self._may_store()
        name = self._environments.create_environment(name, is_mds=type_.is_mds)
        self._environments.set_environment_type(name, is_mds=type_.is_mds, api_only=type_.api_only)
        if store_credentials:
            self._environments.set_credential_storage(name, True)
        self._log("environment created", caller, environment=name, type=type_.value)
        return self.environment(name)

    @setup_change
    def rename_environment(
        self, name: str, new_name: str, revision: str, caller: Caller
    ) -> EnvironmentView:
        new = self._environments.rename_environment(name, new_name, expected=revision)
        self._log("environment renamed", caller, environment=new, earlier=name)
        return self.environment(new)

    @setup_change
    def set_type(
        self, name: str, type_: EnvironmentType, revision: str, caller: Caller
    ) -> EnvironmentView:
        self._environments.set_environment_type(
            name, is_mds=type_.is_mds, api_only=type_.api_only, expected=revision
        )
        self._log("environment type changed", caller, environment=name, type=type_.value)
        return self.environment(name)

    @setup_change
    def set_credential_storage(
        self, name: str, enabled: bool, revision: str, caller: Caller
    ) -> EnvironmentView:
        if enabled:
            self._may_store()
        purged = self._environments.set_credential_storage(name, enabled, expected=revision)
        self._log(
            "credential storage changed",
            caller,
            environment=name,
            enabled=enabled,
            purged_credentials=purged,
        )
        return self.environment(name)

    def delete_environment(self, name: str, revision: str, caller: Caller) -> None:
        self._environments.delete_environment(name, expected=revision)
        self._log("environment deleted", caller, environment=name)

    # -- hosts ---------------------------------------------------------------------

    def put_server(
        self,
        environment: str,
        name: str,
        change: HostChange,
        revision: str | None,
        caller: Caller,
    ) -> JobRecord:
        request = caller.request("server", environment, name, repr(change), revision)
        return once(
            self._store,
            request,
            lambda: self._put_server(environment, name, change, revision, caller, request),
        )

    @setup_change
    def _put_server(
        self,
        environment: str,
        name: str,
        change: HostChange,
        revision: str | None,
        caller: Caller,
        request: RequestKey | None,
    ) -> JobRecord:
        self._known(environment)
        now = self._store.get_env_host(environment, name)
        check_revision(f"server {name!r}", host_revision(now), revision)
        if now is not None and now.mgmt_api_context:
            raise InventoryError(
                f"{name!r} is the connection to Smart-1 Cloud: change it by connecting again"
            )
        address, role, user, port, notes = self._merged(name, change, now)
        return self._hosts.submit_put_server(
            environment,
            name=name,
            address=address,
            role=role,
            ssh_user=user,
            ssh_port=port,
            notes=notes,
            credential_set=change.credential_set,
            triggered_by=caller.name,
            request=request,
        )

    def put_firewall(
        self,
        environment: str,
        name: str,
        change: HostChange,
        revision: str | None,
        caller: Caller,
    ) -> JobRecord:
        request = caller.request("firewall", environment, name, repr(change), revision)
        return once(
            self._store,
            request,
            lambda: self._put_firewall(environment, name, change, revision, caller, request),
        )

    @setup_change
    def _put_firewall(
        self,
        environment: str,
        name: str,
        change: HostChange,
        revision: str | None,
        caller: Caller,
        request: RequestKey | None,
    ) -> JobRecord:
        self._known(environment)
        now = self._store.get_firewall(environment, name)
        check_revision(f"firewall {name!r}", host_revision(now), revision)
        address, role, user, port, notes = self._merged(name, change, now)
        return self._hosts.submit_put_firewall(
            environment,
            name=name,
            address=address,
            role=role,
            ssh_user=user,
            ssh_port=port,
            notes=notes,
            credential_set=change.credential_set,
            cluster_name=_or_now(change.cluster_name, now.cluster_name if now else None),
            mds_domain=_or_now(change.mds_domain, now.mds_domain if now else None),
            tags=change.tags if change.tags is not None else now.tags if now else [],
            replace_details=True,
            triggered_by=caller.name,
            request=request,
        )

    def delete_server(
        self, environment: str, name: str, revision: str, caller: Caller
    ) -> JobRecord:
        request = caller.request("server-delete", environment, name, revision)
        return once(
            self._store,
            request,
            lambda: self._hosts.submit_delete_server(
                environment, name, triggered_by=caller.name, expected=revision, request=request
            ),
        )

    def delete_firewall(
        self, environment: str, name: str, revision: str, caller: Caller
    ) -> JobRecord:
        request = caller.request("firewall-delete", environment, name, revision)
        return once(
            self._store,
            request,
            lambda: self._hosts.submit_delete_firewall(
                environment, name, triggered_by=caller.name, expected=revision, request=request
            ),
        )

    @setup_change
    def accept_host_key(
        self, environment: str, name: str, revision: str, caller: Caller
    ) -> tuple[Host, bool]:
        """Forget the SSH key of a host, so that the next connection takes the one
        it then has. ``revision``: the address may have changed since it was read."""
        host = self._known(environment).inventory.host(name)
        row = self._store.get_env_host(environment, name) or self._store.get_firewall(
            environment, name
        )
        check_revision(f"host {name!r}", host_revision(row), revision)
        removed = forget_host_key(host)
        logger.warning(
            "operator cleared a pinned SSH host key",
            environment=environment,
            host=name,
            address=host.address,
            had_pin=removed,
            user=caller.name,
        )
        return host, removed

    # -- credential sets -----------------------------------------------------------

    def put_credential_set(
        self,
        environment: str,
        name: str,
        ssh_username: str | None,
        secrets: Secrets,
        default_if_none: bool,
        revision: str | None,
        caller: Caller,
    ) -> JobRecord:
        jobs = self._storing(environment)
        request = caller.request(
            "credentials", environment, name, ssh_username, secrets.given, default_if_none, revision
        )
        return once(
            self._store,
            request,
            lambda: jobs.submit_put(
                environment,
                name=name,
                ssh_username=ssh_username,
                **vars(secrets),
                default_if_none=default_if_none,
                triggered_by=caller.name,
                expected=revision,
                request=request,
            ),
        )

    def delete_credential_set(
        self, environment: str, name: str, revision: str, caller: Caller
    ) -> JobRecord:
        jobs = self._storing(environment)
        request = caller.request("credentials-delete", environment, name, revision)
        return once(
            self._store,
            request,
            lambda: jobs.submit_delete(
                environment, name, triggered_by=caller.name, expected=revision, request=request
            ),
        )

    def set_default_credential_set(
        self, environment: str, name: str, revision: str, caller: Caller
    ) -> None:
        if not self._storing(environment).set_default(environment, name, expected=revision):
            raise InventoryError(f"credential set {name!r} not found in {environment!r}")
        self._log("default credential set changed", caller, environment=environment, set=name)

    # -- what contacts a server ----------------------------------------------------

    def discover(self, environment: str, primary: str | None, caller: Caller) -> DiscoveryResult:
        """Blocking (SSH and the Management API). ``primary``: the only one if None."""
        connector = self._known(environment)
        name = primary or connector.primary_mgmt_host().name
        self._log("discovery", caller, environment=environment, server=name)
        return self._discovery.discover(environment, name)

    def discover_firewalls(
        self, environment: str, domain: str | None, caller: Caller
    ) -> DiscoveryResult:
        self._log("firewall discovery", caller, environment=environment, domain=domain)
        return self._discovery.discover_firewalls(environment, domain=domain)

    def domains(self, environment: str) -> DomainsResult:
        return self._discovery.list_domains(environment)

    def bootstrap_server(
        self,
        environment: str,
        *,
        address: str,
        ssh_port: int,
        login_username: str,
        login_password: str,
        account: NewAccount | str,
        claim: bool,
        caller: Caller,
    ) -> JobRecord:
        """``account``: one to make, or the name of the credential set that has it.
        ``claim``: if it is there already, take it over and reset its password.

        It is stored before the job starts, as in the web UI: once it is on the
        server, Convoy has it, however the job ends."""
        asked: list[object] = [environment, address, ssh_port, login_username]
        if isinstance(account, str):
            asked += [None, account]
        else:
            asked.append(account.username)
            if account.save_as is not None:
                asked += [account.save_as, account.revision]
        if claim:
            asked.append("claim")
        request = caller.request("bootstrap-server", *asked)

        def submit() -> JobRecord:
            made = (
                self._stored_account(environment, account) if isinstance(account, str) else account
            )
            what = {
                "address": address,
                "login_username": login_username,
                "login_password": login_password,
                "account_username": made.username,
                "account_password": made.password,
            }
            if made.save_as is not None:
                self._mgmt_bootstrap.check(environment, **what)  # before anything is stored
                self._store_account(environment, made, made.save_as, caller)
            try:
                return self._mgmt_bootstrap.submit_bootstrap(
                    environment,
                    ssh_port=ssh_port,
                    claim=claim,
                    triggered_by=caller.name,
                    request=request,
                    **what,
                )
            except JobConflictError as exc:
                if made.save_as is None:
                    raise
                raise JobConflictError(
                    f"{exc} (the credential set {made.save_as!r} was stored)"
                ) from exc

        return once(self._store, request, submit)

    def account_exists(
        self,
        environment: str,
        *,
        address: str,
        ssh_port: int,
        login_username: str,
        login_password: str,
        account: str,
        stored: bool,
        caller: Caller,
    ) -> bool | None:
        """Blocking (SSH). ``stored``: ``account`` is the name of its credential set."""
        username = self._stored_account(environment, account).username if stored else account
        self._log("account check", caller, environment=environment, address=address)
        return self._mgmt_bootstrap.account_exists(
            environment,
            address=address,
            ssh_port=ssh_port,
            login_username=login_username,
            login_password=login_password,
            account_username=username,
        )

    def _stored_account(self, environment: str, name: str) -> NewAccount:
        self._storing(environment)
        row = self._store.get_credential_set_by_name(environment, name)
        if row is None or self._credentials is None:
            raise InventoryError(f"credential set {name!r} not found in {environment!r}")
        login = self._credentials.get_set_bundle(row.id, name).get(CredentialKind.SSH_PASSWORD)
        if login is None or not login.username:
            raise CredentialError(
                f"credential set {name!r} needs an SSH username and a password, not a key, to "
                "make its account on a server"
            )
        return NewAccount(login.username, login.reveal())

    def _store_account(
        self, environment: str, account: NewAccount, name: str, caller: Caller
    ) -> None:
        job = self._storing(environment).submit_put(
            environment,
            name=name,
            ssh_username=account.username,
            ssh_password=account.password,
            ssh_private_key=None,
            expert_password=account.expert_password,
            api_key=None,
            default_if_none=True,
            triggered_by=caller.name,
            expected=account.revision,
        )
        if job.status is not JobStatus.SUCCEEDED:
            raise CredentialError(f"the account could not be stored: {job.error}")

    def connect_primary(
        self,
        environment: str,
        *,
        name: str,
        address: str,
        ssh_port: int,
        credential_set: str,
        confirm_address_change: bool,
        revision: str | None,
        caller: Caller,
    ) -> JobRecord:
        """The API key that it makes goes to the credential set and nowhere else."""
        request = caller.request(
            "connect-primary",
            environment,
            name,
            address,
            ssh_port,
            credential_set,
            confirm_address_change,
            revision,
        )

        def submit() -> JobRecord:
            self._storing(environment)
            connector = self._known(environment)
            if connector.api_only:
                raise JobError(
                    f"environment {environment!r} is a Smart-1 Cloud environment: connect to that"
                )
            store = self._credentials
            info = store.get_info(environment, credential_set) if store else None
            if info is None:
                raise InventoryError(
                    f"credential set {credential_set!r} not found in {environment!r}"
                )
            if info.ssh_auth == "none" or not info.ssh_username or not info.has_expert:
                raise CredentialError(
                    f"credential set {credential_set!r} needs an SSH login and an expert-mode "
                    "password to connect with"
                )
            return self._primary.submit_connect_primary(
                environment,
                name=name,
                address=address,
                role="primary_mds" if connector.is_mds else "primary_sms",
                ssh_user=info.ssh_username,
                ssh_port=ssh_port,
                credential_set=credential_set,
                is_mds=connector.is_mds,
                confirm_address_change=confirm_address_change,
                triggered_by=caller.name,
                reveal=False,
                expected=revision,
                request=request,
            )

        return once(self._store, request, submit)

    def diagnose_api_access(self, environment: str) -> ApiAccessDiagnosis:
        self._known(environment)
        return self._api_access.diagnose(environment)

    def repair_api_access(self, environment: str, caller: Caller) -> JobRecord:
        request = caller.request("repair-api-access", environment)
        return once(
            self._store,
            request,
            lambda: self._api_access.submit_repair(
                environment, triggered_by=caller.name, request=request
            ),
        )

    def bootstrap_firewall(self, environment: str, name: str, caller: Caller) -> JobRecord:
        request = caller.request("bootstrap-firewall", environment, name)
        return once(
            self._store,
            request,
            lambda: self._firewall_bootstrap.submit_bootstrap(
                environment, name, triggered_by=caller.name, request=request
            ),
        )

    def connect_smart1cloud(
        self,
        environment: str,
        *,
        maas_prefix: str,
        tenant_uuid: str,
        api_key: str,
        revision: str | None,
        caller: Caller,
    ) -> JobRecord:
        request = caller.request("smart1cloud", environment, maas_prefix, tenant_uuid, revision)
        return once(
            self._store,
            request,
            lambda: self._smart1cloud.submit_connect(
                environment,
                maas_prefix=maas_prefix,
                tenant_uuid=tenant_uuid,
                api_key=api_key,
                triggered_by=caller.name,
                expected=revision,
                request=request,
            ),
        )

    # -- helpers -------------------------------------------------------------------

    def _known(self, environment: str) -> HostConnector:
        return self._registry.get(environment)  # InventoryError if it is not

    def _may_store(self) -> None:
        if not self._auth_enabled:
            raise JobError("storing credentials needs authentication to be set up in Convoy first")

    def _storing(self, environment: str) -> CredentialJobService:
        stores = self._known(environment).credential_storage_enabled
        if self._credential_jobs is None:
            raise CredentialError(self._locked_reason or "the credential store is locked")
        if not stores:
            raise CredentialError(
                f"environment {environment!r} does not store credentials: turn that on first, or "
                "enter them for each job in Convoy's own UI"
            )
        return self._credential_jobs

    @staticmethod
    def _merged(
        name: str, change: HostChange, now: EnvHostRow | FirewallRow | None
    ) -> tuple[str, str, str, int, str | None]:
        address = change.address or (now.address if now else None)
        role = change.role or (now.role if now else None)
        if address is None or role is None:
            raise InventoryError(f"{name!r} is new, so it needs an address and a role")
        return (
            address,
            role,
            change.ssh_user or (now.ssh_user if now else "admin"),
            change.ssh_port or (now.ssh_port if now else 22),
            _or_now(change.notes, now.notes if now else None),
        )

    @staticmethod
    def _log(what: str, caller: Caller, **about: object) -> None:
        logger.info(what, user=caller.name, **about)


def _or_now(new: str | Unset | None, now: str | None) -> str | None:
    return now if isinstance(new, Unset) else new


__all__ = [
    "EnvironmentType",
    "EnvironmentView",
    "HostChange",
    "NewAccount",
    "Secrets",
    "SetupHost",
    "SetupService",
    "SetupView",
]
