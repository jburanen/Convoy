"""Convoy: patch Check Point management servers and firewalls from Majakka.

Convoy does the work and decides what is safe: which jobs may run together, and whether an install
may start. This plugin asks its API (api.py), shows what it says (pages.py), and waits for its jobs,
so that a workflow only goes on once the host is done. It never connects to a Check Point host.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from time import monotonic
from typing import Any

from majakka.core.models import HealthStatus, Host
from majakka.core.plugins import (
    ActionResult,
    ActionSpec,
    Button,
    Buttons,
    Capability,
    CertificateError,
    CertificateSource,
    DrawerContent,
    DrawerSpec,
    FieldType,
    InputField,
    PanelContent,
    PanelSpec,
    Plugin,
    PluginContext,
    PluginManifest,
    PluginTier,
    Question,
    RefreshSpec,
    Suggest,
    Suggestion,
    Text,
    pem,
)
from pydantic import ValidationError

from . import pages
from .api import Api, ApiError, ConvoyHost, Job, parse_url
from .pages import CHECK, CHECKS, State

_KEY = "state"
_SETUP = "Enter the address of Convoy and an API token in the settings of this plugin."
_PLAIN = (
    "The address of Convoy has http://, which would send the API token unprotected. Use https://, "
    "or allow http:// in the settings of this plugin."
)
_POLL = 5.0  # seconds between two looks at a job
# Convoy may restart, or be behind a management server that does: a job goes on meanwhile.
_PATIENCE = 900.0
_JOBS_SHOWN = 100

_HOST = InputField(
    name="host",
    label="Host in Convoy",
    required=True,
    placeholder="default/fw-01",
    help="The environment and the name of the host, as in Convoy.",
    suggest=Suggest.PLUGIN,
)


class ConvoyPlugin(Plugin):
    manifest = PluginManifest(
        id="convoy",
        short_name="convoy",
        long_name="Convoy",
        # A truck.
        icon='<path d="M2 6h12v10H2zM14 10h4l4 3v3h-8z"/><circle cx="6.5" cy="17.5" r="1.8"/>'
        '<circle cx="17.5" cy="17.5" r="1.8"/>',
        version="0.1.0",
        description="Import and install hotfixes and upgrades on Check Point management servers "
        "and firewalls, through Convoy.",
        author="Convoy contributors",
        homepage="https://github.com/jburanen/convoy",
        source_url="https://github.com/jburanen/convoy/tree/main/integrations/majakka/majakka_convoy",
        tier=PluginTier.MODULAR,
        api_version="9.7",
        capabilities=[Capability.FIREWALL],
        refresh=RefreshSpec(action="list"),
        sidebar=True,
        settings=[
            InputField(
                name="url",
                label="Address of Convoy",
                placeholder="https://convoy.example.lan:8080",
                max_length=300,
            ),
            InputField(
                name="token",
                label="API token",
                type=FieldType.SECRET,
                max_length=200,
                help="Made in Convoy with the button API tokens. With the scope Read, this plugin "
                "only shows things. With Deploy, it can import and install too.",
            ),
            InputField(
                name="certificate",
                label="Trusted certificate",
                lines=6,
                max_length=20_000,
                fetch_certificate=True,
                placeholder="-----BEGIN CERTIFICATE-----",
                help="Only if the system does not trust the certificate of Convoy, such as a "
                "self-signed one. Then only exactly this certificate is accepted.",
            ),
            InputField(
                name="plain",
                label="Allow http://",
                type=FieldType.BOOL,
                default=False,
                help="Anyone on the way can then read the API token, and use it to install on "
                "your firewalls. Only for a network that nobody else is on.",
            ),
        ],
        actions=[
            ActionSpec(
                short_name="list",
                name="Read the hosts and packages",
                description="Read what Convoy knows. It contacts no host for this.",
                workflow=True,
                reads_only=True,
                timeout_seconds=120,
            ),
            ActionSpec(
                short_name="check",
                name="Check a host again",
                description="Let Convoy look at the version and the packages of a host now.",
                workflow=True,
                reads_only=True,
                inputs=[_HOST],
                timeout_seconds=360,
            ),
            ActionSpec(
                short_name="import",
                name="Import a package",
                description="Let Convoy copy one of its packages to a host, ready to install, and "
                "wait until it is there. Nothing restarts.",
                workflow=True,
                inputs=[
                    _HOST,
                    InputField(
                        name="package",
                        label="Package",
                        required=True,
                        help="The name of its file in Convoy.",
                        suggest=Suggest.PLUGIN,
                    ),
                ],
                timeout_seconds=6 * 3600,
            ),
            ActionSpec(
                short_name="install",
                name="Install a package",
                description="Let Convoy install a package that is ready on one host, and wait "
                "until it is done. The host may restart. Use a step for each host: the next one "
                "only starts if this one went well.",
                workflow=True,
                simulates_with="dry_run",
                inputs=[
                    _HOST,
                    InputField(
                        name="package",
                        label="Package",
                        required=True,
                        help="As it is listed as ready, or the file that it was imported from.",
                        suggest=Suggest.PLUGIN,
                    ),
                    InputField(
                        name="dry_run",
                        label="Only check whether it could be installed",
                        type=FieldType.BOOL,
                        default=True,
                    ),
                    InputField(
                        name="verify_first",
                        label="Verify the package first",
                        type=FieldType.BOOL,
                        default=True,
                    ),
                    InputField(
                        name="flight_checks",
                        label="Compare before and after",
                        help=f"Separated by commas: {', '.join(CHECKS)}. Which ones a host has "
                        "depends on its kind. If anything differs, this step fails.",
                        suggest=Suggest.PLUGIN,
                        several=True,
                    ),
                ],
                timeout_seconds=12 * 3600,
            ),
            ActionSpec(
                short_name="cancel",
                name="Cancel a job of Convoy",
                description="Ask Convoy to stop a job at its next safe point.",
            ),
        ],
        drawers=[
            DrawerSpec(id="import", title="Import on", actions=["import"]),
            DrawerSpec(id="install", title="Install on", actions=["install"]),
        ],
        panels=[
            PanelSpec(
                id="overview",
                title="Check Point hosts",
                description="How many hosts Convoy has, and how many have a package ready.",
                min_width=360,
                width=12,
                height=2,
                fit="height",
                refresh_seconds=60,
                actions=["list"],
                kind="glance",
            ),
            PanelSpec(
                id="jobs",
                title="Deployments",
                description="The latest jobs of Convoy, whoever started them.",
                min_width=480,
                width=12,
                height=4,
                refresh_seconds=15,
                actions=["cancel"],
                kind="table",
            ),
            PanelSpec(
                id="hosts",
                title="Hosts",
                description="The version and packages of each host, to import and install.",
                min_width=480,
                width=12,
                height=7,
                fit="window",
                refresh_seconds=60,
                actions=["list", "check"],
                kind="table",
            ),
        ],
    )

    def __init__(self, ctx: PluginContext) -> None:
        super().__init__(ctx)
        self._last: State | None = None
        self._error = ""  # why the last read failed

    # ------------------------------------------------------------------ lifecycle
    async def setup(self) -> None:
        if entry := await self.ctx.cache.get(_KEY):
            try:
                self._last = State.model_validate(entry.value)
            except ValidationError:  # from another version of the plugin
                await self.ctx.cache.delete(_KEY)

    def can_refresh(self) -> bool:
        return self._ready()

    def _setting(self, name: str) -> str:
        return str(self.ctx.settings().get(name) or "").strip()

    def _ready(self) -> bool:
        return bool(self._setting("url")) and self.ctx.secret("token") is not None

    def _state(self) -> State | None:
        state = self._last
        return state if state and state.url == self._setting("url") else None

    async def certificate_source(self, field: str, values: dict[str, Any]) -> CertificateSource:
        try:
            at = parse_url(str(values.get("url") or ""))
        except ApiError as exc:
            raise ValueError(str(exc)) from exc
        if not at.tls:
            raise ValueError("An address with http:// has no certificate.")
        return CertificateSource(at.host, at.port)

    async def suggestions(self, action: str, field: str, hosts: Sequence[Host]) -> list[Suggestion]:
        if field == "flight_checks":
            return [Suggestion(value=c, label=name) for c, name in CHECKS.items()]
        state = self._state()
        if state is None:
            return []
        if field == "host":
            kinds = pages.KINDS
            return [
                Suggestion(value=h.key, label=kinds.get(h.kind, h.kind))
                for h in state.hosts
                if h.problem is None
            ]
        if field != "package":
            return []
        names = {p.filename: "In Convoy" for p in state.packages}
        if action == "install":
            names = {n: f"Ready on {h.key}"[:200] for h in state.hosts for n in h.ready} | names
        return [Suggestion(value=n, label=label) for n, label in names.items()]

    # ------------------------------------------------------------------ asking
    @asynccontextmanager
    async def _api(self) -> AsyncIterator[Api]:
        """Raises ApiError, also where the transport raises a ConnectionError."""
        token = self.ctx.secret("token")
        if token is None or not self._setting("url"):
            raise ApiError(_SETUP)
        at = parse_url(self._setting("url"))
        if not at.tls and self.ctx.settings().get("plain") is not True:
            raise ApiError(_PLAIN)
        certificate = pem(self._setting("certificate")) if at.tls else None
        headers = {"Authorization": f"Bearer {token.reveal()}"}
        async with self.ctx.transports.open_server_api(
            at.host, port=at.port, headers=headers, certificate=certificate, tls=at.tls
        ) as http:
            yield Api(http, at.prefix)

    async def _read(self) -> State:
        url = self._setting("url")
        try:
            async with self._api() as api:
                status, hosts, packages = await asyncio.gather(
                    api.status(), api.hosts(), api.packages()
                )
        except (ApiError, ConnectionError, ValueError) as exc:
            self._error = str(exc)
            raise
        state = State(
            url=url, read_at=datetime.now(UTC), status=status, hosts=hosts, packages=packages
        )
        self._last, self._error = state, ""
        try:
            await self.ctx.cache.set(_KEY, state.model_dump(mode="json"))
        except ValueError as exc:  # too large: it stays in memory
            self.ctx.logger.warning("convoy.not_cached", error=str(exc))
        return state

    async def _read_again(self) -> None:
        """So that the panels and drawers have what an action changed. What the action did is
        done: that this fails is for the panels to say."""
        with suppress(ApiError, ConnectionError, ValueError):
            await self._read()

    async def _find(self, api: Api, key: str) -> ConvoyHost:
        """As Convoy has it now, not as it was last read."""
        found = next((h for h in await api.hosts() if h.key == key.strip()), None)
        if found is None:
            raise ApiError(f"Convoy has no host {key[:200]!r}. Write it as environment/name.")
        return found

    async def _wait(self, api: Api, job: Job) -> Job:
        """Until the job is done, whatever that takes: the action has the limit. An answer that
        does not come says nothing about the job, so it only gives up after a while."""
        heard = monotonic()
        while not job.finished:
            await asyncio.sleep(_POLL)
            try:
                job = await api.job(job.id)
                heard = monotonic()
            except (ApiError, ConnectionError) as exc:
                gone = isinstance(exc, ApiError) and 0 < exc.status < 500
                if gone or isinstance(exc, CertificateError) or monotonic() - heard > _PATIENCE:
                    raise ApiError(
                        f"{exc} Convoy's job {job.id} may still be running: look at it in Convoy "
                        "before you start anything else on this host."
                    ) from exc
        return job

    async def _follow(self, api: Api, job: Job, done: str) -> ActionResult:
        job = await self._wait(api, job)
        try:
            log = await api.log(job.id)
        except (ApiError, ConnectionError) as exc:
            log = f"The log of the job could not be read: {exc}"
        await self._read_again()
        if job.status == "succeeded":
            return ActionResult(message=done, output=log)
        where = f"{job.environment}/{job.host}"
        if job.status == "succeeded_warn":
            message = f"{done} But something differs from before, so look at it first: {job.error}"
        else:
            said = job.status.replace("_", " ")
            message = f"{pages.job_name(job)} on {where}: {said}. {job.error or ''}".strip()
        return ActionResult(ok=False, message=message, output=log)

    # ------------------------------------------------------------------ actions
    async def run_action(
        self, action: str, host: Host | None, inputs: dict[str, Any]
    ) -> ActionResult:
        try:
            if action == "list":
                state = await self._read()
                return ActionResult(
                    message=f"{len(state.hosts)} hosts, {len(state.packages)} packages."
                )
            async with self._api() as api:
                at = await self._find(api, str(inputs["host"]))
                if action == "check":
                    at = await api.refresh(at)
                    await self._read_again()
                    ready = ", ".join(at.ready) or "nothing"
                    about = " ".join(filter(None, (at.version, at.jhf))) or "version not known"
                    return ActionResult(message=f"{at.key}: {about}. Ready to install: {ready}.")
                if action == "import":
                    package = str(inputs["package"])
                    job = await self._start(api.import_package(at, package))
                    return await self._follow(api, job, f"{package} is ready on {at.key}.")
                if action == "install":
                    return await self._install(api, at, inputs)
        except (ApiError, ConnectionError, ValueError) as exc:
            return ActionResult(ok=False, message=str(exc))
        raise ValueError(f"Unknown action: {action}")

    async def _install(self, api: Api, at: ConvoyHost, inputs: dict[str, Any]) -> ActionResult:
        package = str(inputs["package"])
        # Only a clear no is a no: without an answer, nothing is installed.
        dry_run = inputs.get("dry_run") is not False
        checks = [c for x in str(inputs.get("flight_checks") or "").split(",") if (c := x.strip())]
        if unknown := [c for c in checks if c not in at.flight_checks]:
            has = ", ".join(at.flight_checks) or "none"
            raise ApiError(f"{at.key} cannot compare {', '.join(unknown)}. It has: {has}.")
        verify = inputs.get("verify_first") is not False
        asked = api.install(at, package, dry_run=dry_run, verify_first=verify, flight_checks=checks)
        if dry_run:
            found = await asked
            output = "\n".join([*found.blockers, *(f"Note: {w}" for w in found.warnings)])
            if not found.ok:
                message = f"{package} cannot be installed on {at.key}: {found.blockers[0]}"
                return ActionResult(ok=False, message=message, output=output)
            message = f"{found.package} can be installed on {at.key}. Nothing was changed."
            return ActionResult(message=message, output=output, changed=False)
        found = await self._start(asked)
        if found.job is None:
            raise ApiError("Convoy did not start the installation.")
        result = await self._follow(api, found.job, f"{found.package} is installed on {at.key}.")
        notes = [f"Note: {w}" for w in found.warnings]
        return result.model_copy(update={"output": "\n".join([*notes, result.output]).strip()})

    async def _start(self, request: Any) -> Any:
        """Never sent again: without an answer, Convoy may have started it all the same."""
        try:
            return await request
        except CertificateError:
            raise  # before anything was sent
        except ConnectionError as exc:
            raise ApiError(
                f"{exc} Convoy may have started the job all the same: look there before you try "
                "again."
            ) from exc

    # ------------------------------------------------------------------ panels
    async def panel(self, panel_id: str) -> PanelContent:
        if not self._ready():
            return PanelContent(blocks=[Text(text=_SETUP)])
        if panel_id == "jobs":
            return await self._jobs_panel()
        state = self._state()
        again = Button(
            action="list",
            label="Read again",
            icon="refresh",
            last=state.read_at if state else None,
        )
        problem = [Text(text=self._error, status=HealthStatus.WARNING)] if self._error else []
        if state is None:
            nothing = [] if problem else [Text(text="Convoy was not read yet.")]
            return PanelContent(blocks=[*problem, *nothing, Buttons(items=[again])])
        if panel_id == "overview":
            return PanelContent(
                blocks=[*problem, *pages.overview(state)],
                title_hint=f"Convoy {state.status.version}"[:80],
            )
        return PanelContent(blocks=[pages.hosts_table(state, again)])

    async def _jobs_panel(self) -> PanelContent:
        """Asks Convoy, as jobs change all the time. That reads its database, and no host."""
        try:
            async with asyncio.timeout(8), self._api() as api:
                jobs = await api.jobs(_JOBS_SHOWN)
        except (ApiError, ConnectionError, TimeoutError, ValueError) as exc:
            text = str(exc) or "Convoy did not answer in time."
            return PanelContent(blocks=[Text(text=text, status=HealthStatus.WARNING)])
        state = self._state()
        return PanelContent(
            blocks=[pages.jobs_table(jobs, state is not None and state.status.deploys)]
        )

    async def panel_action(
        self, panel_id: str, action: str, params: dict[str, str]
    ) -> ActionResult:
        try:
            if action == "list":
                job = await self.ctx.start_job("list")
                return ActionResult(message="Reading Convoy…", job_id=job)
            if action == "check":
                host = self._known(params)
                job = await self.ctx.start_job("check", inputs={"host": host.key})
                return ActionResult(message=f"Checking {host.name}…", job_id=job)
            if action == "cancel":
                async with self._api() as api:
                    await api.cancel(params.get("job", ""))
                return ActionResult(message="Convoy stops the job at its next safe point.")
        except (ApiError, ConnectionError, ValueError) as exc:
            return ActionResult(ok=False, message=str(exc))
        raise ValueError(f"Unknown action: {action}")

    def _known(self, view: dict[str, str]) -> ConvoyHost:
        state = self._state()
        host = state.host(view.get("host", "")) if state else None
        if host is None:
            raise ValueError("Convoy has no such host. Read it again.")
        return host

    # ------------------------------------------------------------------ drawers
    async def drawer_view(self, drawer_id: str, view: dict[str, str]) -> DrawerContent:
        host, state = self._known(view), self._state()
        assert state is not None  # _known() found the host in it
        if drawer_id == "import":
            return pages.import_drawer(state, host)
        return pages.install_drawer(host)

    async def drawer_action(
        self, drawer_id: str, action: str, params: dict[str, str]
    ) -> ActionResult:
        try:
            host, package = self._known(params), params.get("package", "")
            if action == "import":
                job = await self.ctx.start_job(
                    "import", inputs={"host": host.key, "package": package}
                )
                return ActionResult(message=f"Importing {package} on {host.name}…", job_id=job)
            if action == "install":
                return await self._ask_or_install(host, package, params)
        except (ApiError, ConnectionError, ValueError) as exc:
            return ActionResult(ok=False, message=str(exc))
        raise ValueError(f"Unknown action: {action}")

    async def _ask_or_install(
        self, host: ConvoyHost, package: str, params: dict[str, str]
    ) -> ActionResult:
        checks = [c for c in host.flight_checks if params.get(CHECK + c) == "true"]
        if params.get("confirmed") != "true":
            async with self._api() as api:
                found = await api.install(host, package, dry_run=True, flight_checks=checks)
            if not found.ok:
                return ActionResult(ok=False, message=" ".join(found.blockers))
            question = Question(
                text=f"Install {found.package} on {host.key} now? The host may restart.",
                note=" ".join(f"{w[:1].upper()}{w[1:]}." for w in found.warnings),
            )
            return ActionResult(message="", ask=question)
        job = await self.ctx.start_job(
            "install",
            inputs={
                "host": host.key,
                "package": package,
                "dry_run": False,
                "verify_first": params.get("verify_first") != "false",
                "flight_checks": ", ".join(checks),
            },
        )
        return ActionResult(message=f"Installing {package} on {host.name}…", job_id=job)


PLUGIN = ConvoyPlugin
