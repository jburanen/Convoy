"""The automation API: ``/api/v1``, for other systems that run deployments.

Unlike the UI's own routes, which change along with the UI, this is a contract:
add to it freely, but change or remove something only under a new version.

Every route needs ``Authorization: Bearer <token>`` (api_tokens.py). The check
is on the router, and goes by method: GET needs the scope ``read`` and anything
else ``deploy``, so a new route can't be left open by forgetting to say so. It
applies even when the UI runs without authentication.

An install is a dry run unless the caller says ``"dry_run": false``.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from .. import __version__
from ..errors import OrchestratorError
from ..flightcheck import FlightCheck
from ..packages import PackageStore, package_kind
from ..services.automation import AutomationService, HostView
from ..store import ApiTokenRow, JobEvent, JobRecord, JobStatus
from .api_tokens import ApiTokenManager, TokenScope

API_PREFIX = "/api/v1"
MAX_JOBS = 200


class _In(BaseModel):
    """Unknown fields are refused: a misspelt ``dry_run`` must not be ignored."""

    model_config = ConfigDict(extra="forbid")


class ImportIn(_In):
    package: str = Field(min_length=1)  # a file name from GET /packages


class InstallIn(_In):
    # One of the host's ``ready`` packages, or the file name it was imported from.
    package: str = Field(min_length=1)
    dry_run: bool = True
    verify_first: bool = True  # CPUSE's own `installer verify`; Spark has none
    flight_checks: list[FlightCheck] = Field(default_factory=list)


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


class JobOut(BaseModel):
    id: str
    kind: str
    environment: str
    host: str | None
    package: str | None
    status: JobStatus
    finished: bool
    status_text: str | None
    error: str | None
    username: str | None
    cancel_requested: bool
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class InstallOut(BaseModel):
    dry_run: bool
    ok: bool  # whether it can start, or did
    package: str | None  # the one that is, or would be, installed
    blockers: list[str]
    warnings: list[str]
    job: JobOut | None  # None after a dry run


async def _require_token(request: Request) -> None:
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
    wanted = TokenScope.READ if request.method in ("GET", "HEAD") else TokenScope.DEPLOY
    if not TokenScope(row.scope).allows(wanted):
        raise HTTPException(
            status_code=403, detail=f"this API token can't do that: it needs the scope {wanted}"
        )
    request.state.api_token = row


def _token(request: Request) -> ApiTokenRow:
    row: ApiTokenRow = request.state.api_token
    return row


def _automation(request: Request) -> AutomationService:
    service: AutomationService = request.app.state.automation
    return service


Token = Annotated[ApiTokenRow, Depends(_token)]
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


def _job_out(job: JobRecord) -> JobOut:
    package: Any = job.params.get("package") or job.params.get("package_id")
    return JobOut(
        id=job.id,
        kind=job.kind,
        environment=job.environment,
        host=job.target,
        package=str(package) if package else None,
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


def _started_by(token: ApiTokenRow) -> str:
    """On the Jobs tab; no directory user name has a colon."""
    return f"api:{token.name}"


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
        try:
            return [_host_out(v) for v in automation.hosts(environment)]
        except OrchestratorError as exc:
            raise map_error(exc) from exc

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
            )
            for p in store.list()
        ]

    @router.post("/environments/{environment}/hosts/{name}/refresh")
    def refresh(environment: str, name: str, automation: Automation) -> HostOut:
        """Detect the host's state now. Takes as long as the host does."""
        try:
            return _host_out(automation.refresh(environment, name))
        except OrchestratorError as exc:
            raise map_error(exc) from exc

    @router.post("/environments/{environment}/hosts/{name}/import", status_code=202)
    def import_package(
        environment: str, name: str, body: ImportIn, token: Token, automation: Automation
    ) -> JobOut:
        """Copy a stored package to the host, ready to install. Restarts nothing."""
        try:
            return _job_out(
                automation.submit_import(
                    environment, name, body.package, triggered_by=_started_by(token)
                )
            )
        except OrchestratorError as exc:
            raise map_error(exc) from exc

    @router.post("/environments/{environment}/hosts/{name}/install")
    def install(
        environment: str,
        name: str,
        body: InstallIn,
        token: Token,
        automation: Automation,
        response: Response,
    ) -> InstallOut:
        """A dry run says what would be refused or is worth knowing. A real one
        (202) starts the job, which may restart the host, or is refused (409)."""
        try:
            plan = automation.plan_install(environment, name, body.package, body.flight_checks)
            found = plan.assessment
            job = None
            if not body.dry_run:
                if not found.ok:
                    raise HTTPException(status_code=409, detail="; ".join(found.blockers))
                job = automation.submit_install(
                    environment,
                    name,
                    body.package,
                    verify_first=body.verify_first,
                    flight_checks=body.flight_checks,
                    triggered_by=_started_by(token),
                )
                response.status_code = 202
        except OrchestratorError as exc:
            raise map_error(exc) from exc
        return InstallOut(
            dry_run=body.dry_run,
            ok=found.ok,
            package=plan.package,
            blockers=found.blockers,
            warnings=found.warnings,
            job=_job_out(job) if job else None,
        )

    @router.get("/jobs")
    def jobs(
        automation: Automation,
        limit: int = 50,
        environment: str | None = None,
        host: str | None = None,
        active: bool = False,
    ) -> list[JobOut]:
        """Deployment jobs, the newest first."""
        found = automation.jobs(
            limit=max(1, min(limit, MAX_JOBS)), environment=environment, host=host, active=active
        )
        return [_job_out(j) for j in found]

    @router.get("/jobs/{job_id}")
    def job(job_id: str, automation: Automation) -> JobOut:
        try:
            return _job_out(automation.job(job_id))
        except OrchestratorError as exc:
            raise map_error(exc) from exc

    @router.get("/jobs/{job_id}/events")
    def events(job_id: str, automation: Automation, after: int = 0) -> list[JobEvent]:
        """The job's log, after the line with this ``seq``."""
        try:
            return automation.events(job_id, after)
        except OrchestratorError as exc:
            raise map_error(exc) from exc

    @router.post("/jobs/{job_id}/cancel", status_code=202)
    def cancel(job_id: str, automation: Automation) -> JobOut:
        """Ask the job to stop at its next safe point. An install that has
        started on the host runs on."""
        try:
            automation.cancel(job_id)
            return _job_out(automation.job(job_id))
        except OrchestratorError as exc:
            raise map_error(exc) from exc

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
