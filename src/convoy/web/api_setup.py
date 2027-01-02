"""The part of the automation API that sets up Convoy: ``/api/v1/setup``.

The same contract as the rest (api_v1.py, docs/api.md), with two differences.
Every route needs the scope ``manage``, reading included: who the hosts and
accounts are is of no use to a client that only patches. And every change of an
existing item needs its ``revision``, as it was read, and is refused (409) if
the item has another one by now.

No answer has a stored secret in it, only whether one is set. Neither does an
error: FastAPI's own would repeat what was sent (SecretFreeRoute).
"""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from typing import Annotated, Any, Literal, cast

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field, SecretStr, model_validator

from ..errors import OrchestratorError
from ..inventory import FIREWALL_ROLES
from ..services.discovery import DiscoveryResult
from ..services.prov_ops import UNSET
from ..services.provisioning import generate_password
from ..services.setup import (
    EnvironmentType,
    EnvironmentView,
    HostChange,
    NewAccount,
    Secrets,
    SetupHost,
    SetupService,
)
from ..store import FirewallRow
from .api_tokens import TokenScope
from .api_v1 import API_PREFIX, CallerIn, JobIn, JobOut, Token, authenticate, job_out, mapped

MAX_SECRET = 20_000


class SecretFreeRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handle = super().get_route_handler()

        async def without_input(request: Request) -> Response:
            try:
                return await handle(request)
            except RequestValidationError as exc:
                raise HTTPException(
                    422, [{k: e[k] for k in ("type", "loc", "msg")} for e in exc.errors()]
                ) from None

        return without_input


Name = Annotated[str, Field(min_length=1, max_length=255)]
Port = Annotated[int, Field(ge=1, le=65535)]
Secret = Annotated[SecretStr, Field(min_length=1, max_length=MAX_SECRET)]


class ChangeIn(CallerIn):
    revision: str  # of the item, as it was read


class ChangeJobIn(JobIn):
    revision: str


class PutJobIn(JobIn):
    revision: str | None = None  # None: it is new


class EnvironmentCreateIn(CallerIn):
    name: str
    type: EnvironmentType = EnvironmentType.SMS
    store_credentials: bool = False


class RenameIn(ChangeIn):
    name: str


class TypeIn(ChangeIn):
    type: EnvironmentType


class StorageIn(ChangeIn):
    enabled: bool  # False deletes the credential sets of the environment


class ServerIn(PutJobIn):
    """Of an existing one, what is left out stays as it is."""

    name: Name
    address: Name | None = None
    role: str | None = None
    ssh_user: Name | None = None
    ssh_port: Port | None = None
    notes: str | None = Field(default=None, max_length=2000)
    credential_set: str | None = None  # null: none. Left out of a new one: the default


class FirewallIn(ServerIn):
    cluster_name: str | None = None
    mds_domain: str | None = None
    tags: list[str] | None = None


class CredentialSetIn(PutJobIn):
    """Of an existing one, a secret that is left out stays as it is."""

    name: Name
    ssh_username: str | None = None
    ssh_password: Secret | None = None
    ssh_private_key: Secret | None = None
    expert_password: Secret | None = None
    api_key: Secret | None = None
    default_if_none: bool = False


class DiscoverIn(CallerIn):
    primary: str | None = None  # None: the only one there is


class DiscoverFirewallsIn(CallerIn):
    domain: str | None = None  # needed in a Multi-Domain environment


class BootstrapServerIn(JobIn):
    """``login_*`` is an account that the server has, used once and not stored.
    ``account_*`` is the one to make. With ``expert_password``, the server's, it is
    also stored as a credential set, called ``credential_set`` or else like the
    account, and gets a generated password if it has none here. Without
    ``account_*``, it is the account of that credential set."""

    address: Name
    ssh_port: Port = 22
    login_username: Name
    login_password: Secret
    account_username: Name | None = None
    account_password: Secret | None = None
    expert_password: Secret | None = None
    credential_set: Name | None = None
    credential_revision: str | None = None  # of a set to change. None: it is new
    claim: bool = False  # if the account is there: take it over, and reset its password

    @model_validator(mode="after")
    def _one_account(self) -> BootstrapServerIn:
        if self.account_username is None and self.account_password is not None:
            raise ValueError("account_password needs account_username")
        if self.account_username is None:
            if self.credential_set is None:
                raise ValueError("give account_username and account_password, or credential_set")
            if self.expert_password is not None or self.credential_revision is not None:
                raise ValueError("without account_*, the credential_set is only read")
        elif self.expert_password is None and (self.credential_set or self.credential_revision):
            raise ValueError("storing the account as a credential set needs expert_password")
        elif self.expert_password is None and self.account_password is None:
            raise ValueError("a password is only generated if expert_password is there to store it")
        return self

    def account(self) -> NewAccount | str:
        if self.account_username is None:
            return self.credential_set or ""
        expert = _plain(self.expert_password)
        return NewAccount(
            self.account_username,
            _plain(self.account_password) or generate_password(),
            expert,
            (self.credential_set or self.account_username) if expert else None,
            self.credential_revision,
        )


class AccountCheckIn(CallerIn):
    """As for ``BootstrapServerIn``, with one of the two last."""

    address: Name
    ssh_port: Port = 22
    login_username: Name
    login_password: Secret
    account_username: Name | None = None
    credential_set: Name | None = None

    @model_validator(mode="after")
    def _one_account(self) -> AccountCheckIn:
        if (self.account_username is None) == (self.credential_set is None):
            raise ValueError("give account_username or credential_set")
        return self


class AccountCheckOut(BaseModel):
    exists: bool | None  # None: the server's answer does not say


class ConnectPrimaryIn(PutJobIn):
    """``revision``: of the server of this name, if there is one."""

    name: Name
    address: Name
    ssh_port: Port = 22
    credential_set: Name  # to log in with, and for the API key that is made
    confirm_address_change: bool = False


class ConfirmedIn(JobIn):
    confirmed: Literal[True]


class Smart1CloudIn(PutJobIn):
    """``revision``: of the server it was stored as, if it was connected before."""

    maas_prefix: Name  # or the host name, or the login URL
    tenant_uuid: Name
    api_key: Secret


class HostKeyIn(ChangeIn):
    confirmed: Literal[True]


class EnvironmentOut(BaseModel):
    name: str
    type: EnvironmentType
    store_credentials: bool
    revision: str


class ServerOut(BaseModel):
    name: str
    address: str
    role: str
    ssh_user: str  # only used if no credential set is assigned
    ssh_port: int
    notes: str | None
    credential_set: str | None
    revision: str


class FirewallOut(ServerOut):
    cluster_name: str | None
    mds_domain: str | None
    tags: list[str]


class CredentialSetOut(BaseModel):
    name: str
    ssh_username: str | None
    ssh_auth: str  # password, key or none
    has_expert_password: bool
    has_api_key: bool
    default: bool  # new hosts get it
    used_by: list[str]
    revision: str


class Smart1CloudOut(BaseModel):
    maas_host: str
    tenant_uuid: str
    login_url: str
    credential_set: str | None
    has_api_key: bool
    server: str  # what it is stored as, among the servers


class SetupOut(BaseModel):
    environment: EnvironmentOut
    servers: list[ServerOut]
    firewalls: list[FirewallOut]
    credential_sets: list[CredentialSetOut]
    smart1cloud: Smart1CloudOut | None


class FoundOut(BaseModel):
    name: str
    address: str
    role: str
    already_there: bool
    needs_review: bool  # the role is a guess
    note: str | None
    cluster_name: str | None
    mds_domain: str | None


class DiscoveryOut(BaseModel):
    found: list[FoundOut]
    warnings: list[str]


class DomainsOut(BaseModel):
    domains: list[str]
    warnings: list[str]


class ApiAccessOut(BaseModel):
    started: bool | None  # None: not known
    only_local: bool | None
    error: str | None


class HostKeyOut(BaseModel):
    host: str
    address: str
    cleared: bool  # False: there was none to forget


class DoneOut(BaseModel):
    ok: bool = True


async def _require_manage(request: Request) -> None:
    await authenticate(request, TokenScope.MANAGE)


def _setup(request: Request) -> SetupService:
    service: SetupService = request.app.state.setup
    return service


Setup = Annotated[SetupService, Depends(_setup)]


def _environment_out(view: EnvironmentView) -> EnvironmentOut:
    return EnvironmentOut(
        name=view.row.name,
        type=view.type,
        store_credentials=view.stores_credentials,
        revision=view.revision,
    )


def _server(host: SetupHost) -> dict[str, Any]:
    row = host.row
    return {
        "name": row.name,
        "address": row.address,
        "role": row.role,
        "ssh_user": row.ssh_user,
        "ssh_port": row.ssh_port,
        "notes": row.notes,
        "credential_set": host.credential_set,
        "revision": host.revision,
    }


def _firewall_out(host: SetupHost) -> FirewallOut:
    row = cast("FirewallRow", host.row)
    return FirewallOut(
        **_server(host), cluster_name=row.cluster_name, mds_domain=row.mds_domain, tags=row.tags
    )


def _found(result: DiscoveryResult, domain: str | None = None) -> DiscoveryOut:
    return DiscoveryOut(
        found=[
            FoundOut(
                name=s.name,
                address=s.address,
                role=s.detected_role.value,
                already_there=s.already_in_inventory,
                needs_review=s.needs_review,
                note=s.note,
                cluster_name=s.cluster_name,
                mds_domain=domain if s.detected_role in FIREWALL_ROLES else None,
            )
            for s in result.servers
        ],
        warnings=result.warnings,
    )


def _change(body: ServerIn) -> HostChange:
    given = body.model_dump(exclude={"user", "request_id", "revision", "name"})
    for name in ("notes", "credential_set", "cluster_name", "mds_domain"):
        if name in given and name not in body.model_fields_set:
            given[name] = UNSET
    return HostChange(**given)


def _plain(secret: SecretStr | None) -> str | None:
    return secret.get_secret_value() if secret is not None else None


def build_setup_router(map_error: Callable[[OrchestratorError], HTTPException]) -> APIRouter:
    router = APIRouter(
        prefix=f"{API_PREFIX}/setup",
        tags=["setup"],
        dependencies=[Depends(_require_manage)],
        route_class=SecretFreeRoute,
    )
    at = "/environments/{environment}"

    # -- environments --------------------------------------------------------------

    @router.get("/environments")
    def environments(setup: Setup) -> list[EnvironmentOut]:
        return [_environment_out(v) for v in setup.environments()]

    @router.post("/environments", status_code=201)
    def create(body: EnvironmentCreateIn, token: Token, setup: Setup) -> EnvironmentOut:
        with mapped(map_error):
            return _environment_out(
                setup.create_environment(
                    body.name, body.type, body.store_credentials, body.caller(token)
                )
            )

    @router.get(at)
    def environment(environment: str, setup: Setup) -> SetupOut:
        """All of its setup. Contacts no host."""
        with mapped(map_error):
            view = setup.view(environment)
        cloud = view.smart1cloud
        return SetupOut(
            environment=_environment_out(view.environment),
            servers=[ServerOut(**_server(h)) for h in view.servers],
            firewalls=[_firewall_out(h) for h in view.firewalls],
            credential_sets=[
                CredentialSetOut(
                    name=s.info.name,
                    ssh_username=s.info.ssh_username,
                    ssh_auth=s.info.ssh_auth,
                    has_expert_password=s.info.has_expert,
                    has_api_key=s.info.has_api,
                    default=s.info.is_default,
                    used_by=s.used_by,
                    revision=s.revision,
                )
                for s in view.credential_sets
            ],
            smart1cloud=Smart1CloudOut(
                maas_host=cloud.maas_host,
                tenant_uuid=cloud.tenant_uuid,
                login_url=cloud.login_url,
                credential_set=cloud.credential_set,
                has_api_key=cloud.has_api_key,
                server=cloud.name,
            )
            if cloud
            else None,
        )

    @router.post(at + "/rename")
    def rename(environment: str, body: RenameIn, token: Token, setup: Setup) -> EnvironmentOut:
        """Its hosts, credential sets and jobs go along."""
        with mapped(map_error):
            return _environment_out(
                setup.rename_environment(environment, body.name, body.revision, body.caller(token))
            )

    @router.post(at + "/type")
    def set_type(environment: str, body: TypeIn, token: Token, setup: Setup) -> EnvironmentOut:
        with mapped(map_error):
            return _environment_out(
                setup.set_type(environment, body.type, body.revision, body.caller(token))
            )

    @router.post(at + "/credential-storage")
    def storage(environment: str, body: StorageIn, token: Token, setup: Setup) -> EnvironmentOut:
        """Turning it off deletes the credential sets of the environment."""
        with mapped(map_error):
            return _environment_out(
                setup.set_credential_storage(
                    environment, body.enabled, body.revision, body.caller(token)
                )
            )

    @router.post(at + "/delete")
    def delete(environment: str, body: ChangeIn, token: Token, setup: Setup) -> DoneOut:
        """With its hosts and credential sets. Its jobs stay."""
        with mapped(map_error):
            setup.delete_environment(environment, body.revision, body.caller(token))
        return DoneOut()

    # -- hosts (each answers with the finished job, which may have failed) ---------

    @router.post(at + "/servers")
    def put_server(environment: str, body: ServerIn, token: Token, setup: Setup) -> JobOut:
        """Add a management server, or change one."""
        with mapped(map_error):
            return job_out(
                setup.put_server(
                    environment, body.name, _change(body), body.revision, body.caller(token)
                )
            )

    @router.post(at + "/servers/{name}/delete")
    def delete_server(
        environment: str, name: str, body: ChangeJobIn, token: Token, setup: Setup
    ) -> JobOut:
        """Only from Convoy: nothing happens to the server."""
        with mapped(map_error):
            return job_out(
                setup.delete_server(environment, name, body.revision, body.caller(token))
            )

    @router.post(at + "/firewalls")
    def put_firewall(environment: str, body: FirewallIn, token: Token, setup: Setup) -> JobOut:
        """Add a firewall, or change one."""
        with mapped(map_error):
            return job_out(
                setup.put_firewall(
                    environment, body.name, _change(body), body.revision, body.caller(token)
                )
            )

    @router.post(at + "/firewalls/{name}/delete")
    def delete_firewall(
        environment: str, name: str, body: ChangeJobIn, token: Token, setup: Setup
    ) -> JobOut:
        """Only from Convoy: nothing happens to the firewall."""
        with mapped(map_error):
            return job_out(
                setup.delete_firewall(environment, name, body.revision, body.caller(token))
            )

    @router.post(at + "/hosts/{name}/accept-host-key")
    def accept_host_key(
        environment: str, name: str, body: HostKeyIn, token: Token, setup: Setup
    ) -> HostKeyOut:
        """Forget the SSH key that the host had. The next connection takes the
        one it then shows, and sends it the credentials: only do this if the
        host is known to have been rebuilt."""
        with mapped(map_error):
            host, cleared = setup.accept_host_key(
                environment, name, body.revision, body.caller(token)
            )
        return HostKeyOut(host=host.name, address=host.address, cleared=cleared)

    # -- credential sets -----------------------------------------------------------

    @router.post(at + "/credential-sets")
    def put_credentials(
        environment: str, body: CredentialSetIn, token: Token, setup: Setup
    ) -> JobOut:
        """Add a credential set, or change one. Answers with the finished job,
        which may have failed."""
        with mapped(map_error):
            return job_out(
                setup.put_credential_set(
                    environment,
                    body.name,
                    body.ssh_username,
                    Secrets(
                        ssh_password=_plain(body.ssh_password),
                        ssh_private_key=_plain(body.ssh_private_key),
                        expert_password=_plain(body.expert_password),
                        api_key=_plain(body.api_key),
                    ),
                    body.default_if_none,
                    body.revision,
                    body.caller(token),
                )
            )

    @router.post(at + "/credential-sets/{name}/default")
    def default_credentials(
        environment: str, name: str, body: ChangeIn, token: Token, setup: Setup
    ) -> DoneOut:
        """The set that new hosts get."""
        with mapped(map_error):
            setup.set_default_credential_set(environment, name, body.revision, body.caller(token))
        return DoneOut()

    @router.post(at + "/credential-sets/{name}/delete")
    def delete_credentials(
        environment: str, name: str, body: ChangeJobIn, token: Token, setup: Setup
    ) -> JobOut:
        """The hosts that used it have none then."""
        with mapped(map_error):
            return job_out(
                setup.delete_credential_set(environment, name, body.revision, body.caller(token))
            )

    # -- connecting ----------------------------------------------------------------

    @router.post(at + "/bootstrap-server", status_code=202)
    def bootstrap_server(
        environment: str, body: BootstrapServerIn, token: Token, setup: Setup
    ) -> JobOut:
        """Make the account that Convoy will use on a management server, and store
        it as a credential set if there is an ``expert_password``."""
        with mapped(map_error):
            return job_out(
                setup.bootstrap_server(
                    environment,
                    address=body.address,
                    ssh_port=body.ssh_port,
                    login_username=body.login_username,
                    login_password=body.login_password.get_secret_value(),
                    account=body.account(),
                    claim=body.claim,
                    caller=body.caller(token),
                )
            )

    @router.post(at + "/bootstrap-server/check")
    def check_account(
        environment: str, body: AccountCheckIn, token: Token, setup: Setup
    ) -> AccountCheckOut:
        """Whether the account is on the server already, so that a bootstrap needs
        ``claim``. Signs in, changes nothing, and takes as long as the server does."""
        with mapped(map_error):
            exists = setup.account_exists(
                environment,
                address=body.address,
                ssh_port=body.ssh_port,
                login_username=body.login_username,
                login_password=body.login_password.get_secret_value(),
                account=body.account_username or body.credential_set or "",
                stored=body.account_username is None,
                caller=body.caller(token),
            )
        return AccountCheckOut(exists=exists)

    @router.post(at + "/connect-primary", status_code=202)
    def connect_primary(
        environment: str, body: ConnectPrimaryIn, token: Token, setup: Setup
    ) -> JobOut:
        """Add the primary management server, and make an API key on it, which
        goes to the credential set."""
        with mapped(map_error):
            return job_out(
                setup.connect_primary(
                    environment,
                    name=body.name,
                    address=body.address,
                    ssh_port=body.ssh_port,
                    credential_set=body.credential_set,
                    confirm_address_change=body.confirm_address_change,
                    revision=body.revision,
                    caller=body.caller(token),
                )
            )

    @router.get(at + "/api-access")
    def api_access(environment: str, setup: Setup) -> ApiAccessOut:
        """Whether the Management API of the primary can be reached. Asks it over
        SSH, and takes as long as that does."""
        with mapped(map_error):
            found = setup.diagnose_api_access(environment)
        return ApiAccessOut(
            started=found.overall_started, only_local=found.restricted_to_local, error=found.error
        )

    @router.post(at + "/api-access/repair", status_code=202)
    def repair_api_access(
        environment: str, body: ConfirmedIn, token: Token, setup: Setup
    ) -> JobOut:
        """Let others than the server itself use its Management API. Restarts the
        API, which interrupts its other sessions."""
        with mapped(map_error):
            return job_out(setup.repair_api_access(environment, body.caller(token)))

    @router.post(at + "/smart1cloud")
    def smart1cloud(environment: str, body: Smart1CloudIn, token: Token, setup: Setup) -> JobOut:
        """Log in to the tenant, and store the connection if that works. Answers
        with the finished job, which may have failed."""
        with mapped(map_error):
            return job_out(
                setup.connect_smart1cloud(
                    environment,
                    maas_prefix=body.maas_prefix,
                    tenant_uuid=body.tenant_uuid,
                    api_key=body.api_key.get_secret_value(),
                    revision=body.revision,
                    caller=body.caller(token),
                )
            )

    @router.post(at + "/discover")
    def discover(
        environment: str, token: Token, setup: Setup, body: DiscoverIn | None = None
    ) -> DiscoveryOut:
        """Ask the primary for the other management servers. Adds none of them.
        Takes as long as the server does."""
        body = body or DiscoverIn()
        with mapped(map_error):
            return _found(setup.discover(environment, body.primary, body.caller(token)))

    @router.get(at + "/domains")
    def domains(environment: str, setup: Setup) -> DomainsOut:
        """Of a Multi-Domain environment. Asks the primary."""
        with mapped(map_error):
            found = setup.domains(environment)
        return DomainsOut(domains=found.domains, warnings=found.warnings)

    @router.post(at + "/discover-firewalls")
    def discover_firewalls(
        environment: str, token: Token, setup: Setup, body: DiscoverFirewallsIn | None = None
    ) -> DiscoveryOut:
        """Ask the primary for the firewalls. Adds none of them."""
        body = body or DiscoverFirewallsIn()
        with mapped(map_error):
            found = setup.discover_firewalls(environment, body.domain, body.caller(token))
        return _found(found, body.domain)

    @router.post(at + "/firewalls/{name}/bootstrap", status_code=202)
    def bootstrap_firewall(
        environment: str, name: str, body: ConfirmedIn, token: Token, setup: Setup
    ) -> JobOut:
        """Make the account of the firewall's credential set on the firewall,
        through the Management API. Changes its administrators."""
        with mapped(map_error):
            return job_out(setup.bootstrap_firewall(environment, name, body.caller(token)))

    return router
