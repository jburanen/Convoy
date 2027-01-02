"""The automation API of Convoy (``/api/v1``), and what it answers with."""

from __future__ import annotations

from datetime import datetime
from typing import Any, NamedTuple, TypeVar
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, TypeAdapter, ValidationError

MAX_EVENTS = 200  # lines of a job's log to show, the last ones
T = TypeVar("T")


class ApiError(RuntimeError):
    """The message is for the user. ``status`` is 0 if there was no answer. ``by_convoy``: Convoy
    itself refused it, and not something in between, such as a proxy."""

    def __init__(self, message: str, status: int = 0, *, by_convoy: bool = False) -> None:
        super().__init__(message)
        self.status = status
        self.by_convoy = by_convoy


class Status(BaseModel):
    version: str
    token: str
    scope: str

    @property
    def deploys(self) -> bool:
        return self.scope in ("deploy", "manage")

    @property
    def manages(self) -> bool:
        return self.scope == "manage"


class ConvoyHost(BaseModel):
    """A management server or firewall in Convoy, which need not be a host in Majakka."""

    environment: str
    name: str
    address: str
    kind: str
    version: str | None = None
    jhf: str | None = None
    agent_build: str | None = None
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
    kind: str  # archive, spark_image, deployment_agent or unknown
    size: int = 0
    version: str | None = None
    take: int | None = None
    created_at: datetime | None = None
    kept: bool = False
    expires_at: datetime | None = None  # when Convoy deletes it, unless it is kept

    def suits(self, host: ConvoyHost) -> bool:
        return self.kind == ("spark_image" if host.kind == "spark" else "archive")


class Job(BaseModel):
    id: str
    kind: str
    environment: str | None = None  # None, as host, for a job on a package of Convoy
    host: str | None = None
    package: str | None = None
    credential_set: str | None = None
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


class Ticket(BaseModel):
    """For one upload. ``job``: it was already made, and there is no ticket."""

    ticket: str | None = None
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
    def __init__(self, http: Any, url: str, prefix: str = "") -> None:
        self.url = url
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
            raise _problem(r)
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

    async def active_jobs(self) -> list[Job]:
        return await self._ask("GET", "/jobs", list[Job], limit=200, active="true")

    async def job(self, job_id: str) -> Job:
        return await self._ask("GET", f"/jobs/{_part(job_id)}", Job)

    async def log(self, job_id: str) -> str:
        lines = await self._ask("GET", f"/jobs/{_part(job_id)}/events", list[JobLine])
        return "\n".join(
            x.message if x.level == "info" else f"{x.level}: {x.message}"
            for x in lines[-MAX_EVENTS:]
        )

    async def cancel(self, job_id: str, user: str | None) -> Job:
        return await self._ask("POST", f"/jobs/{_part(job_id)}/cancel", Job, _by(user))

    async def refresh(self, host: ConvoyHost, user: str | None) -> ConvoyHost:
        path = f"{host_path(host)}/refresh"
        return await self._ask("POST", path, ConvoyHost, _by(user), timeout=300)

    async def sign_in(self, environment: str, host: str, user: str | None) -> None:
        """Let Convoy look at a host that is not in the last list yet. Raises ApiError."""
        path = f"/environments/{_part(environment)}/hosts/{_part(host)}/refresh"
        await self._ask("POST", path, dict[str, Any], _by(user), timeout=300)

    async def simulate(
        self, host: ConvoyHost, verb: str, body: dict[str, Any], user: str | None
    ) -> Install:
        """A dry run of an install or uninstall."""
        body = body | {"dry_run": True} | _by(user)
        return await self._ask("POST", f"{host_path(host)}/{verb}", Install, body)

    async def start(self, path: str, type_: type[T], body: dict[str, Any], timeout: float) -> T:
        """Only for Requests.send(), which makes sure that it does not start twice."""
        return await self._ask("POST", path, type_, body, timeout=timeout)

    async def get(self, path: str, type_: type[T], timeout: float = 30) -> T:
        """Of the setup (setup.py)."""
        return await self._ask("GET", path, type_, timeout=timeout)

    async def change(
        self, path: str, type_: type[T], body: dict[str, Any], user: str | None, timeout: float
    ) -> T:
        """Of the setup, what starts no job."""
        return await self._ask("POST", path, type_, body | _by(user), timeout=timeout)


def _by(user: str | None) -> dict[str, str]:
    return {"user": user} if user else {}


def _part(text: str) -> str:
    return quote(text, safe="")


def host_path(host: ConvoyHost) -> str:
    return f"/environments/{_part(host.environment)}/hosts/{_part(host.name)}"


def setup_path(*parts: str) -> str:
    """``parts``: an environment, and what of it."""
    return "/".join(["/setup/environments", *map(_part, parts)])


def package_path(filename: str) -> str:
    return f"/packages/{_part(filename)}"


def upload_path(prefix: str, filename: str) -> str:
    return f"{prefix}/api/v1/uploads/{_part(filename)}"


def _problem(r: Any) -> ApiError:
    try:
        said = r.json().get("detail")
    except (ValueError, AttributeError):
        said = None
    if r.status == 401:
        text = (
            "Convoy refused the API token. Check that it was not revoked and has not expired, and "
            "that Convoy is version 1.9.0 or newer."
        )
    elif isinstance(said, str) and said:
        text = f"Convoy: {said[:1000]}"
    else:
        text = f"Convoy answered with an error ({r.status})."
    return ApiError(text, r.status, by_convoy=bool(said))
