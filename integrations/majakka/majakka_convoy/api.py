"""The automation API of Convoy (``/api/v1``), and what it answers with."""

from __future__ import annotations

from datetime import datetime
from typing import Any, NamedTuple, TypeVar
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, TypeAdapter, ValidationError

MAX_EVENTS = 200  # lines of a job's log to show, the last ones
T = TypeVar("T")


class ApiError(RuntimeError):
    """The message is for the user. ``status`` is 0 if there was no answer."""

    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


class Status(BaseModel):
    version: str
    token: str
    scope: str

    @property
    def deploys(self) -> bool:
        return self.scope == "deploy"


class ConvoyHost(BaseModel):
    """A management server or firewall in Convoy, which need not be a host in Majakka."""

    environment: str
    name: str
    address: str
    kind: str
    version: str | None = None
    jhf: str | None = None
    cluster: str | None = None
    cluster_role: str | None = None
    checked_at: datetime | None = None
    ready: list[str] = []
    installed: list[str] = []
    flight_checks: list[str] = []
    problem: str | None = None

    @property
    def key(self) -> str:
        """Names are only unique within an environment."""
        return f"{self.environment}/{self.name}"


class Package(BaseModel):
    filename: str
    kind: str

    def suits(self, host: ConvoyHost) -> bool:
        return self.kind == ("spark_image" if host.kind == "spark" else "archive")


class Job(BaseModel):
    id: str
    kind: str
    environment: str | None = None  # None, as host, for a job on a package of Convoy
    host: str | None = None
    package: str | None = None
    status: str
    finished: bool
    status_text: str | None = None
    error: str | None = None
    username: str | None = None
    cancel_requested: bool = False
    created_at: datetime


class JobLine(BaseModel):
    level: str
    message: str


class Install(BaseModel):
    ok: bool
    package: str | None = None
    blockers: list[str] = []
    warnings: list[str] = []
    job: Job | None = None


class Address(NamedTuple):
    host: str
    port: int
    prefix: str
    tls: bool


def parse_url(url: str) -> Address:
    """Raises ApiError."""
    try:
        found = urlsplit(url.strip())
        port = found.port
    except ValueError as exc:
        raise ApiError("The address of Convoy is not valid.") from exc
    if found.scheme not in ("http", "https") or not found.hostname:
        raise ApiError("The address of Convoy starts with https:// or http://.")
    if found.username or found.password or found.query or found.fragment:
        raise ApiError("The address of Convoy is only a name, a port and a path.")
    tls = found.scheme == "https"
    return Address(found.hostname, port or (443 if tls else 80), found.path.rstrip("/"), tls)


class Api:
    def __init__(self, http: Any, prefix: str = "") -> None:
        self._http, self._base = http, prefix + "/api/v1"

    async def _ask(
        self,
        method: str,
        path: str,
        type_: type[T],
        body: Any = None,
        timeout: float = 30,
        **query: Any,
    ) -> T:
        """Raises ApiError. CertificateError, a ConnectionError, passes through."""
        r = await self._http.request(
            method, self._base + path, params=query or None, json=body, timeout=timeout
        )
        if not r.ok:
            raise ApiError(_problem(r), r.status)
        try:
            return TypeAdapter(type_).validate_json(r.text)
        except ValidationError as exc:
            raise ApiError("What answers there is not the API of Convoy.", r.status) from exc

    async def status(self) -> Status:
        return await self._ask("GET", "/status", Status)

    async def hosts(self) -> list[ConvoyHost]:
        return await self._ask("GET", "/hosts", list[ConvoyHost])

    async def packages(self) -> list[Package]:
        return await self._ask("GET", "/packages", list[Package])

    async def jobs(self, limit: int) -> list[Job]:
        return await self._ask("GET", "/jobs", list[Job], limit=limit)

    async def job(self, job_id: str) -> Job:
        return await self._ask("GET", f"/jobs/{_part(job_id)}", Job)

    async def log(self, job_id: str) -> str:
        lines = await self._ask("GET", f"/jobs/{_part(job_id)}/events", list[JobLine])
        return "\n".join(
            x.message if x.level == "info" else f"{x.level}: {x.message}"
            for x in lines[-MAX_EVENTS:]
        )

    async def cancel(self, job_id: str) -> Job:
        return await self._ask("POST", f"/jobs/{_part(job_id)}/cancel", Job)

    async def refresh(self, host: ConvoyHost) -> ConvoyHost:
        return await self._ask("POST", f"{_path(host)}/refresh", ConvoyHost, timeout=300)

    async def import_package(self, host: ConvoyHost, package: str) -> Job:
        return await self._ask("POST", f"{_path(host)}/import", Job, {"package": package})

    async def install(
        self,
        host: ConvoyHost,
        package: str,
        *,
        dry_run: bool,
        verify_first: bool = True,
        flight_checks: list[str] | None = None,
    ) -> Install:
        body = {
            "package": package,
            "dry_run": dry_run,
            "verify_first": verify_first,
            "flight_checks": flight_checks or [],
        }
        return await self._ask("POST", f"{_path(host)}/install", Install, body)


def _part(text: str) -> str:
    return quote(text, safe="")


def _path(host: ConvoyHost) -> str:
    return f"/environments/{_part(host.environment)}/hosts/{_part(host.name)}"


def _problem(r: Any) -> str:
    if r.status == 401:
        return (
            "Convoy refused the API token. Check that it was not revoked and has not expired, and "
            "that Convoy is version 1.9.0 or newer."
        )
    try:
        said = r.json().get("detail")
    except (ValueError, AttributeError):
        said = None
    if isinstance(said, str) and said:
        return f"Convoy: {said[:1000]}"
    return f"Convoy answered with an error ({r.status})."
