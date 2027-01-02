"""Convoy: patch Check Point management servers and firewalls from Majakka.

Convoy does the work and decides what is safe: which jobs may run together, and whether an install
may start. This plugin asks its API (api.py), shows what it says (pages.py), and waits for its jobs,
so that a workflow only goes on once the host is done. It never connects to a Check Point host.
Administrators can also set up Convoy itself here: see setup.py.
What starts a job goes through sending.py, so that it never starts twice.

It is a patch provider for the hosts in Majakka that Convoy has too (matching.py). Majakka can
update many hosts at once, but a package is only installed if someone chose it: see _deploy().
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from time import monotonic
from typing import Any

from majakka.core.models import (
    HealthStatus,
    Host,
    PatchOptions,
    PatchResult,
    PendingUpdate,
    ToastLevel,
)
from majakka.core.plugins import (
    ActionResult,
    ActionSpec,
    Button,
    Buttons,
    Capability,
    CertificateError,
    CertificateSource,
    DataPoint,
    DirectUpload,
    DrawerContent,
    DrawerSpec,
    FieldType,
    InputField,
    OSTypeSpec,
    PageSpec,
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
    UploadProblem,
    UploadTicket,
    pem,
)
from pydantic import ValidationError

from . import pages, setup
from .api import (
    Api,
    ApiError,
    ConvoyHost,
    Install,
    Job,
    Ticket,
    host_path,
    package_path,
    parse_url,
    upload_path,
)
from .matching import NAME, OS_TYPE, match, pairs
from .pages import CHECK, CHECKS, State
from .sending import OLD, UPLOAD, Requests, Sent, user_name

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
_LIVE = 3  # seconds between two looks of a page at jobs that run

_RECENT = timedelta(seconds=10)  # the refresh runs once for each host, and reads them all


def _package(help: str, *, required: bool) -> InputField:
    return InputField(
        name="package", label="Package", required=required, help=help, suggest=Suggest.PLUGIN
    )


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in text.split("-")[0].split(".")[:2] if x.isdecimal())


# For administrators, in setup.py.
SETUP_ACTIONS = (
    (
        "open",
        "Open an environment of Convoy",
        "Go to the setup of an environment.",
    ),
    (
        "said",
        "Show what Convoy said",
        "The warnings of Convoy about the last look at a server.",
    ),
    (
        "api_access",
        "Check the Management API",
        "Let Convoy look whether it can reach the Management API of the primary server.",
    ),
    (
        "repair_api",
        "Open the Management API",
        "Let others than the server itself use its Management API. Restarts that API.",
    ),
    (
        "save_environment",
        "Save an environment of Convoy",
        "Add an environment, or change its name, type or whether it stores credentials.",
    ),
    (
        "delete_environment",
        "Delete an environment of Convoy",
        "With its hosts and credential sets.",
    ),
    (
        "save_host",
        "Save a host in Convoy",
        "Add a management server or firewall to Convoy, or change one.",
    ),
    (
        "delete_host",
        "Remove a host from Convoy",
        "Nothing happens to the host itself.",
    ),
    (
        "host_key",
        "Accept a new host key",
        "Let Convoy accept the SSH key that a rebuilt host has.",
    ),
    (
        "guide_job",
        "Show the job of the setup",
        "Go to the job of the step that is going on.",
    ),
    (
        "guide_close",
        "Close the steps of the setup",
        "Nothing else happens.",
    ),
    (
        "sign_in_said",
        "Show why Convoy could not sign in",
        "To the hosts that were added.",
    ),
    (
        "sign_in_close",
        "Close the sign-ins of the setup",
        "Nothing else happens.",
    ),
    (
        "bootstrap_refused",
        "Bootstrap credentials on firewalls",
        "On those that were added and refused the login, through the Management API.",
    ),
    (
        "bootstrap_firewall",
        "Bootstrap credentials on a firewall",
        "Let Convoy make the account of its credential set, through the Management API.",
    ),
    (
        "save_credentials",
        "Save a credential set in Convoy",
        "Send credentials straight to Convoy, which encrypts them.",
    ),
    (
        "default_credentials",
        "Choose the credentials of new hosts",
        "Which credential set new hosts get.",
    ),
    (
        "delete_credentials",
        "Delete a credential set from Convoy",
        "What used it cannot be deployed to until it has another.",
    ),
    (
        "bootstrap",
        "Bootstrap a management server",
        "Let Convoy make the account that it will use, and store it as a credential set.",
    ),
    (
        "connect_primary",
        "Connect to a primary server",
        "Let Convoy make an API key on the primary management server.",
    ),
    (
        "connect_cloud",
        "Connect Smart-1 Cloud",
        "Let Convoy log in to a tenant, and store its API key.",
    ),
    (
        "discover",
        "Discover hosts",
        "Let Convoy ask the primary server for other servers, or for firewalls.",
    ),
    (
        "add_found",
        "Add the hosts that were found",
        "Add those that were chosen to Convoy.",
    ),
)


SETUP_DRAWERS = {
    "environment": ["save_environment", "delete_environment"],
    "host": ["save_host", "delete_host", "host_key", "bootstrap_firewall"],
    "credentials": ["save_credentials", "default_credentials", "delete_credentials"],
    "bootstrap": ["bootstrap"],
    "primary": ["connect_primary"],
    "smart1cloud": ["connect_cloud"],
    "discover": ["discover"],
    "found": ["add_found"],
}


class ConvoyPlugin(Plugin):
    manifest = PluginManifest(
        id="convoy",
        short_name="convoy",
        long_name="Convoy",
        # Convoy's logo, src/convoy/web/static/favicon.svg, as outlines: icons have no colours.
        icon='<path transform="scale(.75)" stroke-width="2.4" '
        'd="M16 1.5 27 5.5v8.2c0 8.1-4.7 13.9-11 16.8-6.3-2.9-11-8.7-11-16.8V5.5Z"/>'
        '<g transform="translate(6.75 6.75) scale(.4375)" stroke-width="3.4">'
        '<path d="M23 4v6h-6M1 20v-6h6"/>'
        '<path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></g>',
        version="0.6.0",
        description="Upload, import, install and uninstall hotfixes and upgrades on Check Point "
        "management servers and firewalls, through Convoy.",
        author="Convoy contributors",
        homepage="https://github.com/jburanen/convoy",
        source_url="https://github.com/jburanen/convoy/tree/main/integrations/majakka/majakka_convoy",
        tier=PluginTier.MODULAR,
        api_version="9.18",
        capabilities=[Capability.PATCHING],
        uses_hosts=True,
        # On its own: along with the hosts, only those that Majakka signs in to are read.
        refresh=RefreshSpec(action="list", schedule="*/30 * * * *"),
        enriches=[DataPoint.UPDATES],
        os_types=[
            OSTypeSpec(
                id=OS_TYPE,
                label="Check Point",
                description="A management server or firewall that is set up in Convoy. Majakka "
                "never signs in to it: Convoy does.",
                transport="api",
                fields=[
                    InputField(
                        name=NAME,
                        label="Name in Convoy",
                        placeholder="default/fw-01",
                        max_length=300,
                        help="The environment and the name. Only needed if Convoy has another "
                        "address for it, or several hosts with the same address.",
                    )
                ],
            )
        ],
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
                "only shows things. With Deploy, it can patch too. With Manage, administrators of "
                "Majakka can also set up Convoy here, with its hosts and credentials.",
            ),
            InputField(
                name="browser",
                label="Address for browsers",
                placeholder="https://convoy.example.lan",
                max_length=300,
                browser_address=True,
                help="Only needed to upload packages: they go from the browser straight to Convoy "
                "at this address, without a path. If you open Majakka over HTTPS, it has to be "
                "HTTPS too. Convoy needs the address of Majakka as CONVOY_MAJAKKA_URL.",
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
                name="Read the packages in Convoy",
                description="Read what Convoy knows about the hosts. It contacts none for this.",
                uses_hosts=True,
                workflow=True,
                reads_only=True,
                timeout_seconds=120,
            ),
            ActionSpec(
                short_name="check",
                name="Check a Check Point host",
                description="Let Convoy look at the version and the packages of the host now.",
                uses_hosts=True,
                workflow=True,
                reads_only=True,
                timeout_seconds=360,
            ),
            ActionSpec(
                short_name="import",
                name="Import a Check Point package",
                description="Let Convoy copy one of its packages to the host, ready to install, "
                "and wait until it is there. Nothing restarts.",
                uses_hosts=True,
                workflow=True,
                inputs=[_package("The name of its file in Convoy.", required=True)],
                timeout_seconds=6 * 3600,
            ),
            ActionSpec(
                short_name="import_cloud",
                name="Import a package from Check Point's cloud",
                description="Let the host get a package from Check Point's cloud, ready to "
                "install, and wait until it is there. Not for Spark firewalls. Nothing restarts.",
                uses_hosts=True,
                workflow=True,
                inputs=[
                    InputField(
                        name="package",
                        label="Package",
                        required=True,
                        max_length=300,
                        help="Its name, as Check Point has it.",
                    )
                ],
                timeout_seconds=6 * 3600,
            ),
            ActionSpec(
                short_name="apply",
                name="Install a Check Point package",
                description="Let Convoy install a package that is ready on the host, and wait "
                "until it is done. For a cluster, use a step for each member, the standby one "
                "first: the next step only starts if this one went well.",
                uses_hosts=True,
                workflow=True,
                patches=True,
                simulates_with="dry_run",
                restarts_with="allow_reboot",
                inputs=[
                    _package(
                        "As it is listed as ready, or the file that it was imported from. "
                        "If empty, nothing is installed, and the result names the packages that "
                        "are ready.",
                        required=False,
                    ),
                    InputField(
                        name="dry_run",
                        label="Only check whether it could be installed",
                        type=FieldType.BOOL,
                        default=True,
                    ),
                    InputField(
                        name="allow_reboot",
                        label="The host may restart",
                        type=FieldType.BOOL,
                        default=False,
                        help="Nothing is installed without this, as most packages need it.",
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
            # These two only start in a drawer, where someone confirms them: not in workflows.
            ActionSpec(
                short_name="uninstall",
                name="Uninstall a Check Point package",
                description="Let Convoy uninstall a package from the host, and wait until it is "
                "done. The host may restart.",
                uses_hosts=True,
                simulates_with="dry_run",
                restarts_with="allow_reboot",
                inputs=[
                    InputField(name="package", label="Package", required=True),
                    InputField(
                        name="dry_run",
                        label="Only check whether it could be uninstalled",
                        type=FieldType.BOOL,
                        default=True,
                    ),
                    InputField(
                        name="allow_reboot",
                        label="The host may restart",
                        type=FieldType.BOOL,
                        default=False,
                    ),
                ],
                timeout_seconds=12 * 3600,
            ),
            ActionSpec(
                short_name="agent",
                name="Update the Deployment Agent",
                description="Let Convoy update CPUSE's Deployment Agent on the host, and wait "
                "until it is done. The host does not restart.",
                uses_hosts=True,
                inputs=[
                    InputField(
                        name="package",
                        label="Package",
                        help="If empty, the newest from Check Point's cloud.",
                    )
                ],
                timeout_seconds=2 * 3600,
            ),
            ActionSpec(
                short_name="upload",
                name="Upload packages to Convoy",
                description="Send packages from the browser straight to Convoy.",
            ),
            ActionSpec(
                short_name="keep",
                name="Keep a package in Convoy",
                description="Keep a package until someone deletes it, or let Convoy delete it "
                "after its usual time.",
            ),
            ActionSpec(
                short_name="delete",
                name="Delete a package from Convoy",
                description="Delete a package that is stored in Convoy. Hosts keep theirs.",
            ),
            ActionSpec(
                short_name="cancel",
                name="Cancel a job of Convoy",
                description="Ask Convoy to stop a job at its next safe point.",
            ),
            *(
                ActionSpec(short_name=name, name=title, description=description)
                for name, title, description in SETUP_ACTIONS
            ),
        ],
        drawers=[
            DrawerSpec(id="import", title="Import on", actions=["import", "import_cloud"]),
            DrawerSpec(id="install", title="Install on", actions=["apply"]),
            DrawerSpec(id="uninstall", title="Uninstall from", actions=["uninstall"]),
            DrawerSpec(id="agent", title="Update the Deployment Agent on", actions=["agent"]),
            *(
                DrawerSpec(id=name, title=title, actions=SETUP_DRAWERS[name], admin_only=True)
                for name, title in setup.DRAWERS.items()
            ),
        ],
        pages=[
            PageSpec(id="packages", title="Packages in Convoy"),
            PageSpec(id="job", title="Deployment"),
            PageSpec(id="setup", title="Setup of Convoy"),
            PageSpec(id="environment", title="Environment", about="name"),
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
            PanelSpec(
                id="upload",
                title="Upload",
                description="Send packages from the browser straight to Convoy.",
                min_width=360,
                width=12,
                height=2,
                fit="height",
                actions=["upload"],
                kind="form",
                page="packages",
            ),
            PanelSpec(
                id="packages",
                title="Packages",
                description="The packages that are stored in Convoy, to keep or delete.",
                min_width=480,
                width=12,
                height=7,
                fit="window",
                refresh_seconds=30,
                actions=["keep", "delete"],
                kind="table",
                page="packages",
            ),
            PanelSpec(
                id="job",
                title="Deployment",
                description="One job of Convoy, with its log.",
                min_width=480,
                width=12,
                height=7,
                fit="window",
                refresh_seconds=15,
                kind="text",
                page="job",
            ),
            PanelSpec(
                id="environments",
                title="Environments",
                description="The environments of Convoy, for administrators.",
                min_width=360,
                width=12,
                height=3,
                fit="height",
                actions=["open"],
                admin_only=True,
                page="setup",
            ),
            PanelSpec(
                id="connect",
                title="Connect",
                description="What it takes until Convoy can patch the hosts.",
                min_width=360,
                width=12,
                height=3,
                fit="height",
                actions=[
                    "said",
                    "api_access",
                    "repair_api",
                    "guide_job",
                    "guide_close",
                    "sign_in_said",
                    "sign_in_close",
                    "bootstrap_refused",
                ],
                admin_only=True,
                page="environment",
            ),
            PanelSpec(
                id="setup",
                title="Hosts and credentials",
                description="The servers, firewalls and credential sets, for administrators.",
                min_width=360,
                width=12,
                height=7,
                fit="window",
                admin_only=True,
                page="environment",
            ),
        ],
    )

    def __init__(self, ctx: PluginContext) -> None:
        super().__init__(ctx)
        self._last: State | None = None
        self._error = ""  # why the last read failed
        self._reading = asyncio.Lock()
        self._requests = Requests(ctx.store)
        self._setup = setup.SetupPages(self, self._requests)

    # ------------------------------------------------------------------ lifecycle
    async def setup(self) -> None:
        if entry := await self.ctx.cache.get(_KEY):
            try:
                self._last = State.model_validate(entry.value)
            except ValidationError:  # from another version of the plugin
                await self.ctx.cache.delete(_KEY)
        await self._requests.clean_up()

    async def teardown(self) -> None:
        self._setup.stop()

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
        if field != "package":
            return []
        at = [state.host(key) for key in pairs(hosts, state.hosts)[0]]
        chosen = [h for h in at if h]
        if action == "apply":
            names = {n: f"Ready on {h.key}"[:200] for h in chosen for n in h.ready}
        else:
            fit = [p for p in state.packages if not chosen or any(map(p.suits, chosen))]
            names = {p.filename: "In Convoy" for p in fit}
        return [Suggestion(value=n, label=label) for n, label in names.items()]

    # ------------------------------------------------------------------ asking
    def user(self) -> str | None:
        return user_name(self.ctx.current_user())

    async def manages(self) -> bool:
        """Raises ApiError. Asks again after a no: the token may be a new one."""
        state = self._state()
        return bool(state and state.status.manages) or (await self._read_recent()).status.manages

    async def convoy_is(self, at_least: tuple[int, int]) -> bool:
        """Raises ApiError. Asks again after a no: Convoy may have been updated since."""
        state = self._state()
        if state and _version(state.status.version) >= at_least:
            return True
        return _version((await self._read()).status.version) >= at_least

    def _deploys(self) -> bool:
        state = self._state()
        return state is not None and state.status.deploys

    @asynccontextmanager
    async def api(self) -> AsyncIterator[Api]:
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
            yield Api(http, self._setting("url"), at.prefix)

    async def _read(self) -> State:
        url = self._setting("url")
        try:
            async with self.api() as api:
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
        for key, host in pairs(self.ctx.hosts(), hosts)[0].items():
            at = state.host(key)
            # Without a look at the host, Convoy does not know: that is not the same as none.
            known = at is not None and at.checked_at is not None
            await self.ctx.enrich(host, {DataPoint.UPDATES: len(at.ready)} if known and at else {})
        return state

    async def _read_recent(self) -> State:
        async with self._reading:
            state = self._state()
            if state and not self._error and datetime.now(UTC) - state.read_at < _RECENT:
                return state
            return await self._read()

    async def _read_again(self) -> None:
        """So that the panels and drawers have what an action changed. What the action did is
        done: that this fails is for the panels to say."""
        with suppress(ApiError, ConnectionError, ValueError):
            await self._read()

    async def read_soon(self) -> None:
        """The same while a user waits."""
        with suppress(TimeoutError):
            async with asyncio.timeout(5):
                await self._read_again()

    async def _find(self, api: Api, host: Host) -> ConvoyHost:
        """As Convoy has it now, not as it was last read."""
        at = match(host, await api.hosts())
        if at.problem:
            raise ApiError(f"Convoy cannot deploy to {at.key} from here: {at.problem}.")
        return at

    async def wait(self, api: Api, job: Job) -> Job:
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

    async def _run(
        self,
        api: Api,
        at: ConvoyHost,
        verb: str,
        body: dict[str, Any],
        done: str,
        *,
        host: Host | None = None,
        still: Sequence[str] = (),
    ) -> tuple[ActionResult, Job | Install]:
        """Start a job on a host, and wait for it. ``host``: it may restart, so ask again whether
        it may right before. ``still``: the packages that it would take away from a list, as that
        was before."""
        type_: Any = Install if verb in ("install", "uninstall") else Job
        package = str(body.get("package", ""))

        async def send() -> tuple[Sent[Any], Job]:
            sent: Sent[Any] = await self._requests.send(
                api,
                f"{host_path(at)}/{verb}",
                type_,
                body,
                user=self.user(),
                about=package,
                allowed=lambda: host is None or self.ctx.may_reboot(host),
            )
            job = sent.answer.job if isinstance(sent.answer, Install) else sent.answer
            if job is None:
                raise ApiError("Convoy did not start it.")
            return sent, job

        sent, job = await send()
        if sent.earlier and job.finished and datetime.now(UTC) - job.created_at > OLD:
            # Nobody asks for that one any more, and how it ended is known.
            await self._requests.forget(sent.key)
            sent, job = await send()
        before = sent.earlier and job.finished
        await self._requests.started(sent.key, job.id)
        job = await self.wait(api, job)
        await self._requests.forget(sent.key)
        result = await self._report(api, job, done)
        notes = []
        if before:
            notes.append(
                f"This is how an earlier request for the same ended, from "
                f"{job.created_at:%Y-%m-%d %H:%M} UTC. Nothing was started now."
            )
            if not result.ok or package in still:
                if result.ok:
                    notes.append(f"But {at.key} still has {package} as before.")
                notes.append("To try it again, start it once more.")
                result = result.model_copy(update={"ok": False})
        elif sent.earlier:
            notes.append("An earlier request for the same had already started this job.")
        if sent.earlier and sent.differs:
            notes.append("The options of that earlier request were used, and not those of now.")
        message = " ".join([result.message, *notes])
        return result.model_copy(update={"message": message}), sent.answer

    async def _report(self, api: Api, job: Job, done: str) -> ActionResult:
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

    # ------------------------------------------------------------------ patch provider
    async def supports(self, host: Host) -> bool:
        if host.os_type == OS_TYPE:
            return True  # also without a match, so that the user sees why
        state = self._state()
        return state is not None and bool(pairs([host], state.hosts)[0])

    async def check(self, host: Host) -> list[PendingUpdate]:
        at = await self._check(host)
        version = " ".join(filter(None, (at.version, at.jhf))) or None
        return [
            PendingUpdate(package=name, current_version=version, requires_reboot=True)
            for name in at.ready
        ]

    async def apply(self, host: Host, options: PatchOptions) -> PatchResult:
        """For updates of many hosts too, where nobody looked at this one."""
        if options.security_only:
            return PatchResult(
                host_id=host.id,
                success=True,
                output="Convoy does not know which packages are security updates, so none was "
                "installed.",
            )
        if options.packages and len(options.packages) != 1:
            error = "Choose one package: Convoy installs them one at a time."
            return PatchResult(host_id=host.id, success=False, error=error)
        try:
            result, package = await self._deploy(
                host,
                options.packages[0] if options.packages else "",
                dry_run=options.dry_run,
                allow_reboot=options.allow_reboot,
            )
        except (ApiError, ConnectionError, ValueError) as exc:
            return PatchResult(host_id=host.id, success=False, error=str(exc))
        installed = result.ok and bool(package) and not options.dry_run
        return PatchResult(
            host_id=host.id,
            success=result.ok,
            applied=[PendingUpdate(package=package)] if installed else [],
            output="\n".join(filter(None, (result.message, result.output))),
            error=None if result.ok else result.message,
        )

    # ------------------------------------------------------------------ actions
    async def run_action(
        self, action: str, host: Host | None, inputs: dict[str, Any]
    ) -> ActionResult:
        assert host is not None  # all actions that run as a job use hosts
        try:
            if action == "list":
                at = match(host, (await self._read_recent()).hosts)
                return ActionResult(message=_about(at))
            if action == "check":
                return ActionResult(message=_about(await self._check(host)))
            package = str(inputs.get("package") or "").strip()
            if action in ("import", "import_cloud"):
                if not package:
                    raise ApiError("Choose a package.")
                verb = "import" if action == "import" else "import-cloud"
                async with self.api() as api:
                    at = await self._find(api, host)
                    done = f"{package} is ready on {at.key}."
                    return (await self._run(api, at, verb, {"package": package}, done))[0]
            if action == "agent":
                verb = "agent-upgrade" if package else "agent-cloud-update"
                async with self.api() as api:
                    at = await self._find(api, host)
                    done = f"The Deployment Agent on {at.key} is updated."
                    body = {"package": package} if package else {}
                    return (await self._run(api, at, verb, body, done))[0]
            if action == "uninstall":
                if not package:
                    raise ApiError("Choose a package.")
                result, _ = await self._deploy(
                    host,
                    package,
                    dry_run=inputs.get("dry_run") is not False,
                    allow_reboot=inputs.get("allow_reboot") is True,
                    uninstall=True,
                )
                return result
            if action == "apply":
                text = str(inputs.get("flight_checks") or "")
                result, _ = await self._deploy(
                    host,
                    package,
                    # Only a clear no is a no: without an answer, nothing is installed.
                    dry_run=inputs.get("dry_run") is not False,
                    allow_reboot=inputs.get("allow_reboot") is True,
                    verify_first=inputs.get("verify_first") is not False,
                    checks=[c for x in text.split(",") if (c := x.strip())],
                )
                return result
        except (ApiError, ConnectionError, ValueError) as exc:
            return ActionResult(ok=False, message=str(exc))
        raise ValueError(f"Unknown action: {action}")

    async def _check(self, host: Host) -> ConvoyHost:
        async with self.api() as api:
            at = await api.refresh(await self._find(api, host), self.user())
        await self._read_again()
        return at

    async def _deploy(
        self,
        host: Host,
        package: str,
        *,
        dry_run: bool,
        allow_reboot: bool,
        verify_first: bool = True,
        checks: Sequence[str] = (),
        uninstall: bool = False,
    ) -> tuple[ActionResult, str]:
        """Also returns the package. Without one, nobody chose it, so nothing is installed, also if
        only one is ready: that could be a major upgrade. Raises ApiError."""
        verb, done = ("uninstall", "uninstalled") if uninstall else ("install", "installed")
        async with self.api() as api:
            at = await self._find(api, host)
            if not package:
                return _nothing_chosen(at, dry_run), ""
            if unknown := [c for c in checks if c not in at.flight_checks]:
                has = ", ".join(at.flight_checks) or "none"
                raise ApiError(f"{at.key} cannot compare {', '.join(unknown)}. It has: {has}.")
            body: dict[str, Any] = {"package": package}
            if not uninstall:
                body |= {"verify_first": verify_first, "flight_checks": list(checks)}
            if dry_run:
                found = await api.simulate(at, verb, body, self.user())
                return _simulated(at, package, found, done), package
            if not allow_reboot:
                raise ApiError(
                    f"{package} was not {done} on {at.key}: that may restart the host, which was "
                    "not allowed."
                )
            if not self.ctx.may_reboot(host):
                raise ApiError(f"{package} was not {done}: {host.name} may not restart now.")
            result, answer = await self._run(
                api,
                at,
                verb,
                body | {"dry_run": False},
                f"{package} is {done} on {at.key}.",
                host=host,
                still=at.installed if uninstall else at.ready,
            )
        assert isinstance(answer, Install)  # as _run() asked for
        notes = [f"Note: {w}" for w in answer.warnings]
        output = "\n".join([*notes, result.output]).strip()
        return result.model_copy(update={"output": output}), answer.package or package

    # ------------------------------------------------------------------ panels
    async def panel(self, panel_id: str) -> PanelContent:
        if not self._ready():
            return PanelContent(blocks=[Text(text=_SETUP)])
        if panel_id == "jobs":
            return await self._live(self._jobs_panel)
        if panel_id == "packages":
            return await self._live(self._packages_panel)
        if panel_id == "upload":
            form = pages.upload_form(self._setting("browser"), self._deploys())
            return PanelContent(blocks=[form])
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
        known, missing = pairs(self.ctx.hosts(), state.hosts)
        return PanelContent(blocks=[*pages.hosts(state, known, missing, again)])

    async def panel_view(self, panel_id: str, view: dict[str, str]) -> PanelContent:
        if panel_id == "job" and self._ready():
            return await self._live(lambda api: self._job_panel(api, view.get("id", "")))
        if panel_id in setup.PANELS and self._ready():
            return await self._live(lambda api: self._setup.panel(api, panel_id, view))
        return await self.panel(panel_id)

    async def _live(self, show: Callable[[Api], Awaitable[PanelContent]]) -> PanelContent:
        """Asks Convoy, for what changes all the time. That reads its database, and no host."""
        try:
            async with asyncio.timeout(8), self.api() as api:
                return await show(api)
        except (ApiError, ConnectionError, TimeoutError, ValueError) as exc:
            text = str(exc) or "Convoy did not answer in time."
            return PanelContent(blocks=[Text(text=text, status=HealthStatus.WARNING)])

    async def _jobs_panel(self, api: Api) -> PanelContent:
        """Those of Convoy itself, whoever started them: after a restart of Majakka, its own job
        has failed, while that of Convoy goes on."""
        latest, active = await asyncio.gather(api.jobs(_JOBS_SHOWN), api.active_jobs())
        jobs = {j.id: j for j in [*active, *latest]}  # a long one can be older than the latest
        ordered = sorted(jobs.values(), key=lambda j: j.created_at, reverse=True)
        return PanelContent(
            blocks=[pages.jobs_table(ordered, self._deploys())],
            reload_seconds=None if all(j.finished for j in ordered) else _LIVE,
        )

    async def _job_panel(self, api: Api, job_id: str) -> PanelContent:
        if not job_id:
            raise ValueError("Choose a deployment in the list.")
        job = await api.job(job_id)
        return PanelContent(
            title=pages.job_name(job),
            blocks=[*pages.job_blocks(job, await api.log(job.id))],
            reload_seconds=None if job.finished else _LIVE,
        )

    async def _packages_panel(self, api: Api) -> PanelContent:
        return PanelContent(blocks=[pages.packages_table(await api.packages(), self._deploys())])

    async def panel_action(
        self, panel_id: str, action: str, params: dict[str, str]
    ) -> ActionResult:
        try:
            if panel_id in setup.PANELS:
                return await self._setup.panel_action(action, params)
            if action == "list":
                # Without a job, as those need a host in Majakka: there may be none yet.
                state = await self._read()
                return ActionResult(message=f"Convoy has {len(state.hosts)} hosts.")
            if action == "check":
                host, mine = self._known(params)
                job = await self.ctx.start_job("check", [mine])
                return ActionResult(message=f"Checking {host.name}…", job_id=job)
            if action == "cancel":
                async with self.api() as api:
                    await api.cancel(params.get("job", ""), self.user())
                return ActionResult(message="Convoy stops the job at its next safe point.")
            if action in ("keep", "delete"):
                return await self._change_package(action, params)
            if action == "upload":  # without a file: those go to upload_ticket()
                return ActionResult(ok=False, message="Choose a file first.")
        except (ApiError, ConnectionError, ValueError) as exc:
            return ActionResult(ok=False, message=str(exc))
        raise ValueError(f"Unknown action: {action}")

    async def _change_package(self, action: str, params: Mapping[str, str]) -> ActionResult:
        name, keep = params.get("package", ""), params.get("keep") == "true"
        if not name:
            raise ValueError("Choose a package.")
        body = {"keep": keep} if action == "keep" else {}
        path = f"{package_path(name)}/{action}"
        async with self.api() as api:
            for _ in range(2):
                sent = await self._requests.send(
                    api, path, Job, body, user=self.user(), about=str(body), quick=True
                )
                await self._requests.forget(sent.key)  # these jobs are done at once
                if not sent.earlier:
                    break
                # That job may be from long ago, and someone may have changed the package since.
                # How it ended is known now, so this is a new request.
        job = sent.answer
        if job.status != "succeeded":
            return ActionResult(ok=False, message=f"{pages.job_name(job)}: {job.error or 'failed'}")
        await self.read_soon()
        if action == "delete":
            return ActionResult(message=f"Deleted {name} from Convoy.")
        kept = "keeps" if keep else "deletes"
        when = "until someone deletes it" if keep else "after its usual time"
        return ActionResult(message=f"Convoy {kept} {name} {when}.")

    # ------------------------------------------------------------------ uploads
    async def _upload(self, api: Api, upload: DirectUpload) -> Ticket:
        """A ticket, or the job if Convoy has the file. With the same id for both, so this also
        finds out which one it is."""
        sent = await self._requests.send(
            api,
            "/uploads",
            Ticket,
            {"filename": upload.name, "size": upload.size},
            user=self.user(),
            about=upload.name,
            key=UPLOAD + upload.id,
            quick=True,
        )
        return sent.answer

    async def upload_ticket(self, upload: DirectUpload) -> UploadTicket:
        if (upload.place, upload.action) != ("upload", "upload"):
            raise ValueError("Packages are uploaded on the page with the packages.")
        if not (browser := self._setting("browser")):
            raise ValueError(pages.NO_BROWSER)
        try:
            async with self.api() as api:
                made = await self._upload(api, upload)
            prefix = parse_url(self._setting("url")).prefix
        except ApiError as exc:
            raise ValueError(str(exc)) from exc
        if not made.ticket:
            raise ValueError("Convoy gave no ticket for the upload. Try again.")
        address = browser.rstrip("/") + upload_path(prefix, upload.name)
        return UploadTicket(address=address, ticket=f"Bearer {made.ticket}")

    async def upload_done(self, upload: DirectUpload) -> ActionResult:
        """Convoy takes the file first, and only then looks whether it can store it, so its answer
        to the browser does not say that it did."""
        try:
            async with self.api() as api:
                job = (await self._upload(api, upload)).job
        except (ApiError, ConnectionError, ValueError) as exc:
            message = f"Whether Convoy stored {upload.name} is not known. {exc}"
            return ActionResult(ok=False, message=message)
        await self._requests.forget(UPLOAD + upload.id)
        if job is None:
            return ActionResult(ok=False, message=f"{upload.name} did not arrive in Convoy.")
        if job.status != "succeeded":
            why = job.error or job.status.replace("_", " ")
            return ActionResult(ok=False, message=f"Convoy did not store {upload.name}: {why}")
        await self.read_soon()
        return ActionResult(message=f"Uploaded {upload.name} to Convoy.")

    async def upload_failed(self, upload: DirectUpload, problem: UploadProblem) -> None:
        """Convoy removes what it has of the file. But if only its answer was lost, it has it."""
        if problem in (UploadProblem.REFUSED, UploadProblem.UNREACHABLE):
            with suppress(ApiError, ConnectionError, ValueError):
                async with self.api() as api:
                    job = (await self._upload(api, upload)).job
                if job and job.status == "succeeded":
                    self.ctx.toast(
                        f"Convoy did store {upload.name}: only its answer was lost.",
                        level=ToastLevel.SUCCESS,
                    )
        await self._requests.forget(UPLOAD + upload.id)

    def _known(self, view: dict[str, str]) -> tuple[ConvoyHost, Host]:
        state = self._state()
        host = state.host(view.get("host", "")) if state else None
        if state is None or host is None:
            raise ValueError("Convoy has no such host. Read it again.")
        mine = pairs(self.ctx.hosts(), state.hosts)[0].get(host.key)
        if mine is None:
            raise ValueError(f"{host.key} is not a host in Majakka that this plugin uses.")
        return host, mine

    # ------------------------------------------------------------------ drawers
    async def drawer_view(self, drawer_id: str, view: dict[str, str]) -> DrawerContent:
        if drawer_id in setup.DRAWERS:
            try:
                async with asyncio.timeout(8), self.api() as api:
                    return await self._setup.drawer(api, drawer_id, view)
            except (ApiError, ConnectionError, TimeoutError) as exc:
                raise ValueError(str(exc) or "Convoy did not answer in time.") from exc
        (host, _), state = self._known(view), self._state()
        assert state is not None  # _known() found the host in it
        if drawer_id == "import":
            return pages.import_drawer(state, host)
        if drawer_id == "uninstall":
            return pages.uninstall_drawer(host)
        if drawer_id == "agent":
            return pages.agent_drawer(state, host)
        return pages.install_drawer(host)

    async def drawer_action(
        self, drawer_id: str, action: str, params: dict[str, str]
    ) -> ActionResult:
        try:
            if drawer_id in setup.DRAWERS:
                return await self._setup.drawer_action(action, params)
            (host, mine), package = self._known(params), params.get("package", "")
            if action == "import":
                job = await self.ctx.start_job("import", [mine], {"package": package})
                return ActionResult(message=f"Importing {package} on {host.name}…", job_id=job)
            if action == "import_cloud":
                package = params.get("cloud_package", "").strip()
                if not package:
                    errors = {"cloud_package": "Enter the name of the package."}
                    return ActionResult(ok=False, message="", errors=errors)
                job = await self.ctx.start_job("import_cloud", [mine], {"package": package})
                return ActionResult(message=f"Importing {package} on {host.name}…", job_id=job)
            if action == "agent":
                package = pages.agent_package(params.get("source", ""))
                job = await self.ctx.start_job(
                    "agent", [mine], {"package": package} if package else {}
                )
                message = f"Updating the Deployment Agent on {host.name}…"
                return ActionResult(message=message, job_id=job)
            if action == "uninstall":
                if params.get("host_name", "").strip() != host.name:
                    errors = {"host_name": f"Enter {host.name}, the name of the host."}
                    return ActionResult(ok=False, message="", errors=errors)
                return await self._ask_or_uninstall(host, mine, package, params)
            if action == "apply":
                return await self._ask_or_install(host, mine, package, params)
        except (ApiError, ConnectionError, ValueError) as exc:
            return ActionResult(ok=False, message=str(exc))
        raise ValueError(f"Unknown action: {action}")

    async def _ask_or_install(
        self, host: ConvoyHost, mine: Host, package: str, params: dict[str, str]
    ) -> ActionResult:
        checks = [c for c in host.flight_checks if params.get(CHECK + c) == "true"]
        if not package:
            raise ValueError("Choose a package.")
        if params.get("confirmed") != "true":
            body = {"package": package, "flight_checks": checks}
            return await self._ask(host, "install", body)
        job = await self.ctx.start_job(
            "apply",
            [mine],
            {
                "package": package,
                "dry_run": False,
                "allow_reboot": True,  # as the question said
                "verify_first": params.get("verify_first") != "false",
                "flight_checks": ", ".join(checks),
            },
        )
        return ActionResult(message=f"Installing {package} on {host.name}…", job_id=job)

    async def _ask_or_uninstall(
        self, host: ConvoyHost, mine: Host, package: str, params: dict[str, str]
    ) -> ActionResult:
        if not package:
            raise ValueError("Choose a package.")
        if params.get("confirmed") != "true":
            return await self._ask(host, "uninstall", {"package": package})
        job = await self.ctx.start_job(
            "uninstall", [mine], {"package": package, "dry_run": False, "allow_reboot": True}
        )
        return ActionResult(message=f"Uninstalling {package} from {host.name}…", job_id=job)

    async def _ask(self, host: ConvoyHost, verb: str, body: dict[str, Any]) -> ActionResult:
        """What Convoy has to say about it, before anything that may restart the host."""
        async with self.api() as api:
            found = await api.simulate(host, verb, body, self.user())
        if not found.ok:
            return ActionResult(ok=False, message=" ".join(map(_sentence, found.blockers)))
        what = f"{verb.capitalize()} {found.package or body['package']}"
        where = f"{'from' if verb == 'uninstall' else 'on'} {host.key}"
        question = Question(
            text=f"{what} {where} now? The host may restart.",
            note=" ".join(map(_sentence, found.warnings)),
        )
        return ActionResult(message="", ask=question)


def _nothing_chosen(at: ConvoyHost, dry_run: bool) -> ActionResult:
    if not at.ready:
        message = f"No package is ready to install on {at.key}."
        return ActionResult(message=message, changed=False)
    return ActionResult(
        ok=dry_run,  # otherwise it would look as if the host were up to date
        message=f"Nothing was installed on {at.key}, as no package was chosen. Ready to install: "
        f"{', '.join(at.ready)}.",
        changed=False,
    )


def _sentence(text: str) -> str:
    return f"{text[:1].upper()}{text[1:].rstrip('.')}."


def _about(at: ConvoyHost) -> str:
    version = " ".join(filter(None, (at.version, at.jhf))) or "version not known"
    return f"{at.key}: {version}. Ready to install: {', '.join(at.ready) or 'nothing'}."


def _simulated(at: ConvoyHost, package: str, found: Install, done: str) -> ActionResult:
    output = "\n".join([*found.blockers, *(f"Note: {w}" for w in found.warnings)])
    if not found.ok:
        message = f"{package} cannot be {done} on {at.key}: {' '.join(found.blockers[:1])}"
        return ActionResult(ok=False, message=message, output=output)
    message = f"{found.package or package} can be {done} on {at.key}. Nothing was changed."
    return ActionResult(message=message, output=output, changed=False)


PLUGIN = ConvoyPlugin
