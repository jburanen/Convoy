"""The automation API: ``/api/v1``, for other systems that run deployments.

Unlike the UI's own routes, which change along with the UI, this is a contract:
docs/api.md. Add routes, optional request fields and response fields freely.
Change or remove something only under a new version, and that includes a default,
a status code, and turning a field that is always there into one that may be null.

Every route needs ``Authorization: Bearer <token>`` (api_tokens.py). The check
is on the router, and goes by method: GET needs the scope ``read`` and anything
else ``deploy``, so a new route can't be left open by forgetting to say so. The
setup of Convoy itself needs ``manage`` throughout (api_setup.py). The check
applies even when the UI runs without authentication. The one exception is the
upload itself, which takes a ticket (uploads.py).

What changes something is a POST with a JSON body, deleting included. The body
refuses fields it doesn't know, so that a misspelt ``dry_run`` or ``request_id``
is an error and not an install. An install or uninstall is a dry run unless the
caller says ``"dry_run": false``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from .. import __version__
from ..errors import OrchestratorError
from ..flightcheck import FlightCheck
from ..packages import PackageStore, package_kind
from ..services.automation import (
    CREDENTIAL_JOB_KINDS,
    PACKAGE_JOB_KINDS,
    AutomationService,
    Caller,
    DeploymentRefused,
    HostView,
    InstallPlan,
)
from ..store import ApiTokenRow, JobRecord, JobStatus
from .api_tokens import ApiTokenManager, TokenScope
from .uploads import UploadTickets, check_upload_size, checked_filename

API_PREFIX = "/api/v1"
MAX_JOBS = 200


def _check_user(name: str) -> str:
    name = name.strip()
    if not name or not name.isprintable():
        raise ValueError("a user name has at least one character, and only printable ones")
    return name


class CallerIn(BaseModel):
    """Unknown fields are refused: a misspelt ``dry_run`` must not be ignored."""

    model_config = ConfigDict(extra="forbid")

    # The person behind the request. For the log and the Jobs tab: it is what
    # the client says, and permits nothing.
    user: Annotated[str, Field(max_length=64), AfterValidator(_check_user)] | None = None

    def caller(self, token: ApiTokenRow) -> Caller:
        return Caller(token.name, self.user)


class JobIn(CallerIn):
    # Sent again with the same request, it answers with the job that is already
    # there, however that ended. A new attempt needs a new id.
    request_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._:-]{1,100}$")

    def caller(self, token: ApiTokenRow) -> Caller:
        return Caller(token.name, self.user, self.request_id)


class ImportIn(JobIn):
    package: str = Field(min_length=1)  # a file name from GET /packages


class CloudImportIn(JobIn):
    package: str = Field(min_length=1, max_length=256)  # as Check Point's cloud names it


class AgentUpgradeIn(JobIn):
    package: str = Field(min_length=1)  # a deployment_agent from GET /packages


class InstallIn(JobIn):
    # One of the host's ``ready`` packages, or the file name it was imported from.
    package: str = Field(min_length=1)
    dry_run: bool = True
    verify_first: bool = True  # CPUSE's own `installer verify`; Spark has none
    flight_checks: list[FlightCheck] = Field(default_factory=list)


class UninstallIn(JobIn):
    package: str = Field(min_length=1)  # one of the host's ``installed`` packages
    dry_run: bool = True


class KeepIn(JobIn):
    keep: bool  # False: delete it after the retention time, from now


class UploadIn(JobIn):
    filename: str = Field(min_length=1, max_length=255)
    size: int = Field(ge=1)  # bytes


class StatusOut(BaseModel):
    version: str
    token: str
    scope: TokenScope


class HostOut(BaseModel):
    environment: str
    name: str
    address: str
    kind: Literal["management", "firewall", "spark"]
    role: str
    version: str | None
    jhf: str | None
    agent_build: str | None
    cluster: str | None
    cluster_role: str | None
    ping_ok: bool | None
    checked_at: datetime | None  # None: never
    ready: list[str]  # imported, not installed
    installed: list[str]
    flight_checks: list[str]  # those an install on it accepts
    problem: str | None  # why it can't be deployed to through this API


class PackageOut(BaseModel):
    filename: str
    size: int
    sha256: str
    kind: str  # archive, spark_image, deployment_agent or unknown
    version: str | None
    take: int | None
    category: str | None
    created_at: datetime
    kept: bool  # until someone deletes it
    expires_at: datetime | None  # when it is deleted by itself; None if kept


class JobOut(BaseModel):
    id: str
    kind: str
    environment: str | None  # None, as host, for a job on a stored package
    host: str | None
    package: str | None
    credential_set: str | None  # of a job that changed one
    status: JobStatus
    finished: bool
    status_text: str | None
    error: str | None
    username: str | None  # "alice via majakka", "api:majakka", or a user of the UI
    cancel_requested: bool
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class EventOut(BaseModel):
    seq: int  # rises, with gaps
    ts: datetime
    level: str
    message: str


class InstallOut(BaseModel):
    """Of an install or an uninstall."""

    dry_run: bool
    ok: bool  # whether it can start, or did
    package: str | None  # the one that is, or would be, installed
    blockers: list[str]
    warnings: list[str]
    job: JobOut | None  # None after a dry run


class UploadOut(BaseModel):
    """One of ``ticket`` and ``job``."""

    ticket: str | None
    expires_at: datetime | None
    job: JobOut | None  # of the upload this request_id already made


async def authenticate(request: Request, wanted: TokenScope) -> None:
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    tokens: ApiTokenManager = request.app.state.api_tokens
    row: ApiTokenRow | None = None
    if scheme.lower() == "bearer" and value.strip():
        row = await run_in_threadpool(tokens.validate, value.strip())
    if row is None:
        raise HTTPException(
            status_code=401,
            detail="a valid API token is required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not TokenScope(row.scope).allows(wanted):
        raise HTTPException(
            status_code=403, detail=f"this API token can't do that: it needs the scope {wanted}"
        )
    request.state.api_token = row


async def _require_token(request: Request) -> None:
    reads = request.method in ("GET", "HEAD")
    await authenticate(request, TokenScope.READ if reads else TokenScope.DEPLOY)


def _token(request: Request) -> ApiTokenRow:
    row: ApiTokenRow = request.state.api_token
    return row


def _automation(request: Request) -> AutomationService:
    service: AutomationService = request.app.state.automation
    return service


def _sees_setup(request: Request) -> bool:
    return TokenScope(_token(request).scope).allows(TokenScope.MANAGE)


Token = Annotated[ApiTokenRow, Depends(_token)]
SeesSetup = Annotated[bool, Depends(_sees_setup)]
Automation = Annotated[AutomationService, Depends(_automation)]


def _host_out(view: HostView) -> HostOut:
    host, state = view.host, view.state
    kind: Literal["management", "firewall", "spark"] = "management"
    if host.role.value == "spark_firewall":
        kind = "spark"
    elif host.role.value in ("firewall", "cluster_member"):
        kind = "firewall"
    return HostOut(
        environment=view.environment,
        name=host.name,
        address=host.address,
        kind=kind,
        role=host.role.value,
        version=state.version if state else None,
        jhf=state.jhf if state else None,
        agent_build=state.agent_build if state else None,
        cluster=view.cluster,
        cluster_role=state.cluster_role if state else None,
        ping_ok=state.ping_ok if state else None,
        checked_at=state.checked_at if state else None,
        ready=state.installable if state else [],
        installed=state.installed if state else [],
        flight_checks=view.flight_checks,
        problem=view.problem,
    )


def job_out(job: JobRecord) -> JobOut:
    on_package = job.kind in PACKAGE_JOB_KINDS  # its target is the file name
    on_credentials = job.kind in CREDENTIAL_JOB_KINDS
    package: Any = job.params.get("package") or job.params.get("package_id")
    if on_package:
        package = job.target
    return JobOut(
        id=job.id,
        kind=job.kind,
        environment=None if on_package else job.environment,
        host=None if on_package or on_credentials else job.target,
        package=str(package) if package else None,
        credential_set=job.target if on_credentials else None,
        status=job.status,
        finished=job.status.is_terminal,
        status_text=job.status_text,
        error=job.error,
        username=job.username,
        cancel_requested=job.cancel_requested,
        created_at=job.created_at,
        started_at=job.started_at,
        finished_at=job.finished_at,
    )


def _install_out(plan: InstallPlan, job: JobRecord | None) -> InstallOut:
    return InstallOut(
        dry_run=job is None,
        ok=plan.assessment.ok,
        package=plan.package,
        blockers=plan.assessment.blockers,
        warnings=plan.assessment.warnings,
        job=job_out(job) if job else None,
    )


def _refused(exc: DeploymentRefused) -> JSONResponse:
    found = exc.assessment
    return JSONResponse(
        {"detail": str(exc), "blockers": found.blockers, "warnings": found.warnings}, 409
    )


@contextmanager
def mapped(map_error: Callable[[OrchestratorError], HTTPException]) -> Iterator[None]:
    try:
        yield
    except OrchestratorError as exc:
        raise map_error(exc) from exc


def build_router(map_error: Callable[[OrchestratorError], HTTPException]) -> APIRouter:
    router = APIRouter(
        prefix=API_PREFIX, tags=["automation"], dependencies=[Depends(_require_token)]
    )

    @router.get("/status")
    def status(token: Token) -> StatusOut:
        return StatusOut(version=__version__, token=token.name, scope=TokenScope(token.scope))

    @router.get("/hosts")
    def hosts(automation: Automation, environment: str | None = None) -> list[HostOut]:
        """Every host with its last known state. Contacts none of them."""
        with mapped(map_error):
            return [_host_out(v) for v in automation.hosts(environment)]

    # -- packages ------------------------------------------------------------------

    @router.get("/packages")
    def packages(request: Request) -> list[PackageOut]:
        store: PackageStore = request.app.state.packages
        return [
            PackageOut(
                filename=p.filename,
                size=p.size,
                sha256=p.sha256,
                kind=package_kind(p.filename),
                version=p.direct_base_version,
                take=p.take_number,
                category=p.category,
                created_at=p.created_at,
                kept=p.pinned,
                expires_at=p.expires_at,
            )
            for p in store.list()
        ]

    @router.post("/packages/{filename}/keep")
    def keep(filename: str, body: KeepIn, token: Token, automation: Automation) -> JobOut:
        """Keep a package, or let the retention time run again. Answers with the
        finished job."""
        with mapped(map_error):
            return job_out(automation.keep_package(filename, body.keep, body.caller(token)))

    @router.post("/packages/{filename}/delete")
    def delete(
        filename: str, token: Token, automation: Automation, body: JobIn | None = None
    ) -> JobOut:
        """Delete a package from Convoy, not from any host. Answers with the
        finished job."""
        with mapped(map_error):
            return job_out(automation.delete_package(filename, (body or JobIn()).caller(token)))

    @router.post("/uploads")
    def upload_ticket(
        body: UploadIn, token: Token, automation: Automation, request: Request
    ) -> UploadOut:
        """A ticket to send this one file with (uploads.py)."""
        store: PackageStore = request.app.state.packages
        tickets: UploadTickets = request.app.state.upload_tickets
        caller = body.caller(token)
        checked_filename(body.filename, map_error)
        with mapped(map_error):
            if job := automation.uploaded(body.filename, body.size, caller):
                return UploadOut(ticket=None, expires_at=None, job=job_out(job))
        check_upload_size(body.size, store.directory)
        raw, ticket = tickets.issue(body.filename, body.size, caller, token)
        return UploadOut(ticket=raw, expires_at=ticket.expires_at, job=None)

    # -- hosts ---------------------------------------------------------------------

    @router.post("/environments/{environment}/hosts/{name}/refresh")
    def refresh(
        environment: str,
        name: str,
        token: Token,
        automation: Automation,
        body: CallerIn | None = None,
    ) -> HostOut:
        """Detect the host's state now. Takes as long as the host does."""
        with mapped(map_error):
            caller = (body or CallerIn()).caller(token)
            return _host_out(automation.refresh(environment, name, caller))

    @router.post("/environments/{environment}/hosts/{name}/import", status_code=202)
    def import_package(
        environment: str, name: str, body: ImportIn, token: Token, automation: Automation
    ) -> JobOut:
        """Copy a stored package to the host, ready to install. Restarts nothing."""
        with mapped(map_error):
            return job_out(
                automation.import_package(environment, name, body.package, body.caller(token))
            )

    @router.post("/environments/{environment}/hosts/{name}/import-cloud", status_code=202)
    def import_cloud(
        environment: str, name: str, body: CloudImportIn, token: Token, automation: Automation
    ) -> JobOut:
        """Let the host get a package from Check Point's cloud itself, ready to
        install. Restarts nothing."""
        with mapped(map_error):
            return job_out(
                automation.import_cloud(environment, name, body.package, body.caller(token))
            )

    @router.post("/environments/{environment}/hosts/{name}/agent-upgrade", status_code=202)
    def agent_upgrade(
        environment: str, name: str, body: AgentUpgradeIn, token: Token, automation: Automation
    ) -> JobOut:
        """Upgrade the CPUSE Deployment Agent from a stored package. Restarts
        the agent, not the host."""
        with mapped(map_error):
            return job_out(
                automation.upgrade_agent(environment, name, body.package, body.caller(token))
            )

    @router.post("/environments/{environment}/hosts/{name}/agent-cloud-update", status_code=202)
    def agent_cloud_update(
        environment: str,
        name: str,
        token: Token,
        automation: Automation,
        body: JobIn | None = None,
    ) -> JobOut:
        """Let the CPUSE Deployment Agent update itself from Check Point's cloud."""
        with mapped(map_error):
            caller = (body or JobIn()).caller(token)
            return job_out(automation.update_agent_from_cloud(environment, name, caller))

    @router.post("/environments/{environment}/hosts/{name}/install", response_model=InstallOut)
    def install(
        environment: str,
        name: str,
        body: InstallIn,
        token: Token,
        automation: Automation,
        response: Response,
    ) -> InstallOut | JSONResponse:
        """A dry run says what would be refused or is worth knowing. A real one
        (202) starts the job, which may restart the host, or is refused (409)."""
        with mapped(map_error):
            try:
                plan, job = automation.install(
                    environment,
                    name,
                    body.package,
                    body.caller(token),
                    dry_run=body.dry_run,
                    verify_first=body.verify_first,
                    flight_checks=body.flight_checks,
                )
            except DeploymentRefused as exc:
                return _refused(exc)
        if job is not None:
            response.status_code = 202
        return _install_out(plan, job)

    @router.post("/environments/{environment}/hosts/{name}/uninstall", response_model=InstallOut)
    def uninstall(
        environment: str,
        name: str,
        body: UninstallIn,
        token: Token,
        automation: Automation,
        response: Response,
    ) -> InstallOut | JSONResponse:
        """As install: a dry run unless told otherwise. The host goes back to an
        earlier version, and may restart."""
        with mapped(map_error):
            try:
                plan, job = automation.uninstall(
                    environment, name, body.package, body.caller(token), dry_run=body.dry_run
                )
            except DeploymentRefused as exc:
                return _refused(exc)
        if job is not None:
            response.status_code = 202
        return _install_out(plan, job)

    # -- jobs ----------------------------------------------------------------------

    @router.get("/jobs")
    def jobs(
        automation: Automation,
        setup: SeesSetup,
        limit: int = 50,
        environment: str | None = None,
        host: str | None = None,
        active: bool = False,
    ) -> list[JobOut]:
        """Deployment and package jobs, the newest first, whoever started them.
        With the scope ``manage``, also those that set up Convoy."""
        found = automation.jobs(
            limit=max(1, min(limit, MAX_JOBS)),
            environment=environment,
            host=host,
            active=active,
            setup=setup,
        )
        return [job_out(j) for j in found]

    @router.get("/jobs/{job_id}")
    def job(job_id: str, automation: Automation, setup: SeesSetup) -> JobOut:
        with mapped(map_error):
            return job_out(automation.job(job_id, setup=setup))

    @router.get("/jobs/{job_id}/events")
    def events(
        job_id: str, automation: Automation, setup: SeesSetup, after: int = 0
    ) -> list[EventOut]:
        """The job's log, after the line with this ``seq``. A line that counts
        progress is rewritten in place, so read those again until it is done."""
        with mapped(map_error):
            return [
                EventOut(seq=e.seq, ts=e.ts, level=e.level, message=e.message)
                for e in automation.events(job_id, after, setup=setup)
            ]

    @router.post("/jobs/{job_id}/cancel", status_code=202)
    def cancel(
        job_id: str,
        token: Token,
        automation: Automation,
        setup: SeesSetup,
        body: CallerIn | None = None,
    ) -> JobOut:
        """Ask the job to stop at its next safe point. An install that has
        started on the host runs on. Refused (409) if the job is finished."""
        with mapped(map_error):
            caller = (body or CallerIn()).caller(token)
            return job_out(automation.cancel(job_id, caller, setup=setup))

    # Last. Without it, an unknown path would fall through to the static UI,
    # past the token check.
    @router.api_route(
        "/{path:path}",
        methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        include_in_schema=False,
    )
    def unknown(path: str) -> None:
        raise HTTPException(status_code=404, detail="no such API route")

    return router
