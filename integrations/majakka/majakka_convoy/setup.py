"""Setting up Convoy from Majakka: environments, hosts, credentials and connections.

Only for administrators of Majakka, which checks that (admin_only), and with an API token that has
the scope Manage, which Convoy checks. What is read goes on the page and nowhere else: not in the
cache. Secrets go from the drawer straight to Convoy. They are never saved here, also not with the
request that they belong to (sending.py), and never in the inputs of a job or in a message.

Each change has the revision that the drawer was opened with. Convoy refuses it if someone changed
the same thing since.
"""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine, Mapping
from contextlib import AbstractAsyncContextManager, suppress
from dataclasses import dataclass, field
from time import monotonic
from typing import Any, Protocol
from urllib.parse import urlencode
from uuid import uuid4

from majakka.core.plugins import (
    ActionResult,
    Button,
    Buttons,
    Choice,
    DrawerContent,
    FieldType,
    InputField,
    PanelContent,
    PluginContext,
    Question,
    Text,
)

from . import setup_pages as pages
from .api import Api, ApiError, Job, setup_path
from .guide import Guide, SignIn, guide_blocks, refused_login, sign_in_blocks
from .sending import Requests, Sent
from .setup_pages import (
    ApiAccess,
    CredentialSet,
    Discovery,
    Domains,
    Environment,
    Found,
    Setup,
    environment_href,
)

DRAWERS = {
    "environment": "Environment",
    "host": "Host in Convoy",
    "credentials": "Credential set",
    "bootstrap": "Bootstrap a management server of",
    "primary": "Connect to the primary server of",
    "smart1cloud": "Connect Smart-1 Cloud for",
    "discover": "Discover in",
    "found": "Found in",
}
PANELS = ("environments", "connect", "setup")
_LOOK = 2  # seconds between two looks of the page while Convoy asks a server
_ADDING = 18.0  # seconds to add hosts that were found: Majakka gives a button 30
_AT_ONCE = 50  # of those, in a drawer
_KEEP = 20  # environments to remember what was found in
_ASKING = 600.0  # seconds for Convoy to ask a server
_DOMAINS = 5.0  # seconds for a drawer to wait for the domains: Majakka gives it 10 to open
_SIGN_INS = 4  # at once
_ACCOUNTS = (1, 13)  # the version of Convoy that stores, generates and takes over accounts
_CHECK = 18.0  # seconds to look for an account on a server, while a user waits
_CHECK_ALL = 8.0  # and on all that were found, as adding them comes after that
_CHECKS = 8  # at once


@dataclass
class Look:
    """Convoy asking a server, which can take longer than a button or a page may. It changes
    nothing, so it is only kept in memory."""

    kind: str  # firewalls, servers or api
    run: str = field(default_factory=lambda: uuid4().hex)
    busy: bool = True
    error: str = ""
    warnings: list[str] = field(default_factory=list)
    found: list[Found] = field(default_factory=list)
    # Of those found, where the user was warned that the account is there, or may be.
    claims: set[str] = field(default_factory=set)
    access: ApiAccess | None = None


@dataclass
class DomainList:
    """The domains of a Multi-Domain server, to choose from. Only kept in memory."""

    names: list[str] = field(default_factory=list)
    problem: str = ""
    task: asyncio.Task[None] | None = None


class Owner(Protocol):
    """What this needs of the plugin."""

    ctx: PluginContext

    async def manages(self) -> bool: ...
    async def convoy_is(self, at_least: tuple[int, int]) -> bool: ...
    async def wait(self, api: Api, job: Job) -> Job: ...
    def user(self) -> str | None: ...
    def api(self) -> AbstractAsyncContextManager[Api]: ...
    async def read_soon(self) -> None: ...


class SetupPages:
    def __init__(self, plugin: Owner, requests: Requests) -> None:
        self._plugin = plugin
        self._requests = requests
        self._looks: dict[str, Look] = {}
        self._domains: dict[str, DomainList] = {}
        self._guides: dict[str, Guide] = {}
        self._sign_ins: dict[str, SignIn] = {}
        self._tasks: set[asyncio.Task[None]] = set()

    def stop(self) -> None:
        for task in self._tasks:
            task.cancel()

    async def _check(self) -> None:
        if not await self._plugin.manages():
            raise ValueError(pages.NO_SCOPE)

    # ------------------------------------------------------------------ panels
    async def panel(self, api: Api, panel_id: str, view: Mapping[str, str]) -> PanelContent:
        if not await self._plugin.manages():
            return PanelContent(blocks=[Text(text=pages.NO_SCOPE)])
        if panel_id == "environments":
            found = await api.get(setup_path(), list[Environment])
            return PanelContent(blocks=[*pages.environments_panel(found)])
        name = view.get("name", "")
        if not name:
            raise ValueError("Choose an environment on the page with the setup.")
        setup = await api.get(setup_path(name), Setup)
        if panel_id == "setup":
            return PanelContent(blocks=[*pages.setup_panel(setup)])
        guide = await self._follow(api, name)
        if guide and not guide.fits(setup):
            # Or it was done after the setup was read: then this is the new one.
            setup = await api.get(setup_path(name), Setup)
            if not guide.fits(setup):
                self._forget(name)
                guide = None
        look, tried = self._looks.get(name), self._sign_ins.get(name)
        busy = (guide and not guide.status) or (look and look.busy) or (tried and tried.busy)
        return PanelContent(
            blocks=[
                *pages.environment_panel(setup),
                *(guide_blocks(setup, guide) if guide else []),
                *_look_blocks(setup, look),
                *(sign_in_blocks(setup, tried) if tried else []),
            ],
            reload_seconds=_LOOK if busy else None,
        )

    def _forget(self, name: str) -> None:
        """What is known of an environment that is gone, or has another name."""
        for known in (self._guides, self._sign_ins, self._looks, self._domains):
            known.pop(name, None)

    async def _follow(self, api: Api, name: str) -> Guide | None:
        """Where the setup is now. Connected: Convoy's pages check the Management API then."""
        guide = self._guides.get(name)
        if guide is None or guide.status:
            return guide
        try:
            job = await api.job(guide.job)
        except ApiError as exc:
            if exc.status != 404:
                raise
            self._guides.pop(name, None)
            return None
        if job.finished and not guide.status:  # another look at the page may have been first
            guide.status = job.status
            if guide.step == "primary" and job.status == "succeeded":
                with suppress(ValueError):  # it is being asked something
                    self._start(name, Look("api"))
                self._spawn(self._plugin.read_soon())
        return guide

    async def panel_action(self, action: str, params: Mapping[str, str]) -> ActionResult:
        await self._check()
        name = params.get("env", "")
        if action == "open":
            return ActionResult(message="", href=environment_href(name))
        if action == "said":
            look = self._looks.get(name)
            said = _said(look) if look else []
            text = " ".join(said)[:2000] or "That is gone: ask the server again."
            return ActionResult(message=text, persistent=True, changed=False)
        if action == "guide_job":
            if guide := self._guides.get(name):
                return ActionResult(message="", href=_job_href(guide.job))
            raise ValueError("That is gone: look at the deployments.")
        if action == "guide_close":
            self._guides.pop(name, None)
            return ActionResult(message="", changed=False)
        if action == "sign_in_close":
            self._sign_ins.pop(name, None)
            return ActionResult(message="", changed=False)
        if action == "sign_in_said":
            tried = self._sign_ins.get(name)
            why = [f"{host}: {text}" for host, text in tried.failed.items()] if tried else []
            text = " ".join(why)[:2000] or "That is gone: check the host in the list of hosts."
            return ActionResult(message=text, persistent=True, changed=False)
        if action == "bootstrap_refused":
            return self._bootstrap_refused(name, params)
        if action == "api_access":
            self._start(name, Look("api"))
            return ActionResult(message="Convoy asks the server…", changed=False)
        if action == "repair_api":
            return await self._job(
                setup_path(name, "api-access", "repair"), {"confirmed": True}, name
            )
        raise ValueError(f"Unknown action: {action}")

    # ------------------------------------------------------------------ asking a server
    def _start(self, name: str, look: Look, domain: str = "") -> None:
        now = self._looks.get(name)
        if now and now.busy:
            raise ValueError("Convoy is still asking the server. Wait for that first.")
        self._looks.pop(name, None)  # so that the oldest is first
        self._looks[name] = look
        while len(self._looks) > _KEEP:
            del self._looks[next(iter(self._looks))]
        self._spawn(self._ask(name, look, domain, self._plugin.user()))

    def _spawn(self, work: Coroutine[Any, Any, None]) -> asyncio.Task[None]:
        task = asyncio.create_task(work)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def _known_domains(self, name: str) -> DomainList:
        """Asks for them each time, as Convoy's own pages do. A server may need longer than a
        drawer may: then this is what is known, and the answer is there the next time."""
        known = self._domains.pop(name, None) or DomainList()
        self._domains[name] = known  # the last one: the oldest is first
        while len(self._domains) > _KEEP:
            del self._domains[next(iter(self._domains))]
        if known.task is None or known.task.done():
            known.task = self._spawn(self._ask_domains(name, known))
        await asyncio.wait([known.task], timeout=_DOMAINS)
        return known

    async def _ask_domains(self, name: str, known: DomainList) -> None:
        try:
            async with self._plugin.api() as api:
                got = await api.get(setup_path(name, "domains"), Domains, timeout=_ASKING)
            known.names, known.problem = got.domains, " ".join(got.warnings)
            if not got.domains and not got.warnings:
                known.problem = "The primary server has no domains."
        except (ApiError, ConnectionError, TimeoutError, ValueError) as exc:
            known.problem = str(exc) or "Convoy did not answer in time."

    async def _ask(self, name: str, look: Look, domain: str, user: str | None) -> None:
        try:
            async with self._plugin.api() as api:
                if look.kind == "api":
                    path = setup_path(name, "api-access")
                    look.access = await api.get(path, ApiAccess, timeout=_ASKING)
                    return
                verb = "discover-firewalls" if look.kind == "firewalls" else "discover"
                body = {"domain": domain} if domain else {}
                path = setup_path(name, verb)
                got = await api.change(path, Discovery, body, user, timeout=_ASKING)
                look.warnings = got.warnings
                look.found = [f for f in got.found if not f.already_there]
        except (ApiError, ConnectionError, TimeoutError, ValueError) as exc:
            look.error = str(exc) or "Convoy did not answer in time."
        finally:
            look.busy = False

    # ------------------------------------------------------------------ drawers
    async def drawer(self, api: Api, drawer_id: str, view: Mapping[str, str]) -> DrawerContent:
        await self._check()
        name = view.get("env", "")
        if drawer_id == "environment" and not name:
            return pages.environment_drawer(None)
        setup = await api.get(setup_path(name), Setup)
        if drawer_id == "environment":
            return pages.environment_drawer(setup.environment)
        if drawer_id == "host":
            kind, host = _kind(view), view.get("host", "")
            return pages.host_drawer(setup, kind, setup.host(kind, host) if host else None)
        if drawer_id == "credentials":
            chosen = view.get("set", "")
            return pages.credentials_drawer(setup, setup.credentials(chosen) if chosen else None)
        if drawer_id == "bootstrap":
            old = not await self._plugin.convoy_is(_ACCOUNTS)
            return pages.bootstrap_drawer(setup, old=old)
        if drawer_id == "primary":
            guide = self._guides.get(name)
            if guide is None or not guide.made:
                guide = Guide("", "")
            return pages.primary_drawer(
                setup, guide.server, guide.address, guide.port, guide.credential_set
            )
        if drawer_id == "smart1cloud":
            return pages.smart1cloud_drawer(setup)
        if drawer_id == "discover":
            domains, note = [], ""
            if setup.environment.type == "mds":
                known = await self._known_domains(name)
                domains, note = known.names, known.problem
                if not domains and known.task and not known.task.done():
                    note = (
                        "Convoy is still asking the primary server for its domains. Open this "
                        "again in a moment."
                    )
            return pages.discover_drawer(setup, domains, view.get("what", ""), note)
        look = self._looks.get(name)
        if look is None or not look.found:
            raise ValueError("Nothing was found yet, or Majakka restarted since. Look again.")
        left = setup.left(look.found)
        if not left:
            raise ValueError("All that was found is in Convoy now.")
        first = dict([*left.items()][:_AT_ONCE])
        return pages.found_drawer(setup, look.kind, look.run, first, len(left) > _AT_ONCE)

    async def drawer_action(self, action: str, params: Mapping[str, str]) -> ActionResult:
        await self._check()
        name = params.get("env", "")
        match action:
            case "save_environment":
                return await self._save_environment(name, params)
            case "delete_environment":
                await self._change(setup_path(name, "delete"), {"revision": _revision(params)})
                self._forget(name)
                await self._plugin.read_soon()
                return ActionResult(message=f"Deleted {name} from Convoy.", href=pages.SETUP_PAGE)
            case "save_host":
                return await self._save_host(name, params)
            case "delete_host":
                host = params.get("host", "")
                path = setup_path(name, _kind(params), host, "delete")
                done = f"Removed {host} from Convoy."
                return await self._save(path, {"revision": _revision(params)}, done)
            case "host_key":
                return await self._accept_host_key(name, params)
            case "bootstrap_firewall":
                return await self._bootstrap_firewall(name, params)
            case "save_credentials":
                return await self._save_credentials(name, params)
            case "default_credentials":
                chosen = params.get("set", "")
                path = setup_path(name, "credential-sets", chosen, "default")
                await self._change(path, {"revision": _revision(params)})
                return ActionResult(message=f"New hosts get {chosen}.")
            case "delete_credentials":
                chosen = params.get("set", "")
                path = setup_path(name, "credential-sets", chosen, "delete")
                done = f"Deleted {chosen} from Convoy."
                return await self._save(path, {"revision": _revision(params)}, done)
            case "bootstrap":
                return await self._bootstrap(name, params)
            case "connect_primary":
                return await self._connect_primary(name, params)
            case "connect_cloud":
                body = {
                    "maas_prefix": _given(params, "maas_prefix"),
                    "tenant_uuid": _given(params, "tenant_uuid"),
                    "revision": params.get("revision") or None,
                }
                secret = {"api_key": params.get("api_key", "").strip()}
                done = "Smart-1 Cloud is connected."
                return await self._save(setup_path(name, "smart1cloud"), body, done, secret)
            case "discover":
                kind = "servers" if params.get("what") == "servers" else "firewalls"
                domain = params.get("domain", "").strip() if kind == "firewalls" else ""
                if kind == "firewalls" and "domain" in params and not domain:
                    errors = {"domain": "Choose the domain to look in."}
                    return ActionResult(ok=False, message="", errors=errors)
                self._start(name, Look(kind), domain)
                return ActionResult(message="Convoy asks the server…", changed=False)
            case "add_found":
                return await self._add_found(name, params)
        raise ValueError(f"Unknown action: {action}")

    # ------------------------------------------------------------------ changes
    async def _change(self, path: str, body: dict[str, Any], type_: Any = dict[str, Any]) -> Any:
        """What is no job in Convoy. Doing it twice does no harm: the revision is another then."""
        async with self._plugin.api() as api:
            try:
                return await api.change(path, type_, body, self._plugin.user(), timeout=20)
            except ConnectionError as exc:
                raise ApiError(
                    f"{exc} Convoy may have done it all the same: reload the page to see."
                ) from exc

    async def _save(
        self,
        path: str,
        body: dict[str, Any],
        done: str,
        secret: dict[str, str] | None = None,
        *,
        read: bool = True,
    ) -> ActionResult:
        """A job that Convoy does at once, so its answer says how it ended."""
        async with self._plugin.api() as api:
            for _ in range(2):
                sent = await self._requests.send(
                    api,
                    path,
                    Job,
                    body,
                    user=self._plugin.user(),
                    about=f"{body.get('name', '')}:{body.get('revision') or ''}",
                    quick=True,
                    secret=secret,
                )
                await self._requests.forget(sent.key)
                if not sent.earlier or sent.answer.status == "succeeded":
                    break
                # An earlier attempt, of which the answer was lost, had failed. This is another.
        job = sent.answer
        if job.status != "succeeded":
            why = job.error or job.status.replace("_", " ")
            return ActionResult(ok=False, message=f"Convoy refused it: {why}")
        if read:
            await self._plugin.read_soon()
        if sent.earlier:
            done = (
                "Your earlier attempt, which got no answer, was saved after all. What you entered "
                "now was not sent: reload the page, and change it again if something is different."
            )
            return ActionResult(message=done, persistent=True)
        return ActionResult(message=done)

    async def _begin(
        self,
        path: str,
        body: dict[str, Any],
        about: str,
        secret: dict[str, str] | None = None,
    ) -> Sent[Job]:
        """A job that takes a while."""
        async with self._plugin.api() as api:
            sent = await self._requests.send(
                api,
                path,
                Job,
                body,
                user=self._plugin.user(),
                about=about,
                quick=True,
                secret=secret,
            )
        await self._requests.forget(sent.key)
        return sent

    async def _job(self, path: str, body: dict[str, Any], about: str) -> ActionResult:
        """The page for it shows how it goes, also after a restart of Majakka."""
        sent = await self._begin(path, body, about)
        message = _EARLIER if sent.earlier else "Convoy started it."
        return ActionResult(message=message, href=_job_href(sent.answer.id))

    def _guide(self, name: str, guide: Guide, earlier: bool) -> ActionResult:
        """The page of the environment shows how it goes, and what comes next."""
        self._guides.pop(name, None)  # so that the oldest is first
        self._guides[name] = guide
        while len(self._guides) > _KEEP:
            del self._guides[next(iter(self._guides))]
        message = "Convoy started it. This page shows what comes next."
        return ActionResult(message=_EARLIER if earlier else message)

    async def _save_environment(self, name: str, params: Mapping[str, str]) -> ActionResult:
        new, type_ = _given(params, "name"), params.get("type", "")
        store = params.get("store") == "true"
        if type_ not in pages.TYPES:
            raise ValueError("Choose the kind of management.")
        if not name:
            body = {"name": new, "type": type_, "store_credentials": store}
            made = await self._change(setup_path(), body, Environment)
            await self._plugin.read_soon()
            return ActionResult(message=f"Added {made.name}.", href=environment_href(made.name))
        async with self._plugin.api() as api:
            now = (await api.get(setup_path(name), Setup)).environment
        revision = _revision(params)
        if now.store_credentials and not store and params.get("confirmed") != "true":
            question = Question(
                text=f"Stop storing credentials for {name}?",
                note="Convoy deletes all its credential sets. Nothing can be deployed to its hosts "
                "from Majakka then.",
            )
            return ActionResult(message="", ask=question)
        # Each has the revision that the one before led to. The name is last, as it is the address.
        steps: list[tuple[str, dict[str, Any], str]] = []
        if type_ != now.type:
            steps.append(("type", {"type": type_}, "the type"))
        if store != now.store_credentials:
            steps.append(("credential-storage", {"enabled": store}, "storing credentials"))
        if new != now.name:
            steps.append(("rename", {"name": new}, "the name"))
        done: list[str] = []
        for verb, body, what in steps:
            path = setup_path(name, verb)
            try:
                now = await self._change(path, body | {"revision": revision}, Environment)
            except (ApiError, ConnectionError) as exc:
                if not done:
                    raise
                raise ApiError(f"Only {' and '.join(done)} changed. {exc}") from exc
            revision = now.revision
            done.append(what)
            if verb == "rename":
                self._forget(name)
        if not done:
            return ActionResult(message="Nothing was different.", changed=False)
        await self._plugin.read_soon()
        return ActionResult(message=f"Saved {now.name}.", href=environment_href(now.name))

    async def _save_host(self, name: str, params: Mapping[str, str]) -> ActionResult:
        kind = _kind(params)
        host = params.get("host") or _given(params, "name")
        body: dict[str, Any] = {
            "name": host,
            "address": _given(params, "address"),
            "role": params.get("role", ""),
            "ssh_port": _port(params),
            "notes": params.get("notes", "").strip() or None,
            # An existing one always has a revision, so without it this can only add.
            "revision": params.get("revision") or None,
        }
        if "credential_set" in params:
            body["credential_set"] = params["credential_set"] or None
        if user := params.get("ssh_user", "").strip():
            body["ssh_user"] = user
        if kind == "firewalls":
            body["tags"] = [t for x in params.get("tags", "").split(",") if (t := x.strip())]
            for key in ("cluster_name", "mds_domain"):
                if key in params:
                    body[key] = params[key].strip() or None
        return await self._save(setup_path(name, kind), body, f"Saved {host} in Convoy.")

    async def _accept_host_key(self, name: str, params: Mapping[str, str]) -> ActionResult:
        host = params.get("host", "")
        if params.get("confirmed") != "true":
            question = Question(
                text=f"Accept another SSH host key from {host}?",
                note="Only if you know that it was rebuilt or reinstalled. Otherwise something "
                "else may be answering at its address, and Convoy would send it the passwords.",
            )
            return ActionResult(message="", ask=question)
        path = setup_path(name, "hosts", host, "accept-host-key")
        await self._change(path, {"revision": _revision(params), "confirmed": True})
        return ActionResult(
            message=f"Convoy accepts the key that {host} shows the next time it connects."
        )

    async def _bootstrap_firewall(self, name: str, params: Mapping[str, str]) -> ActionResult:
        host = params.get("host", "")
        if params.get("confirmed") != "true":
            question = Question(
                text=f"Bootstrap credentials on {host}?",
                note=_THROUGH_MANAGEMENT,
            )
            return ActionResult(message="", ask=question)
        path = setup_path(name, "firewalls", host, "bootstrap")
        return await self._job(path, {"confirmed": True}, host)

    async def _save_credentials(self, name: str, params: Mapping[str, str]) -> ActionResult:
        chosen = params.get("set") or _given(params, "name")
        secret = {
            k: v for k in ("ssh_password", "expert_password", "api_key") if (v := params.get(k, ""))
        }
        key = params.get("ssh_private_key", "")
        if key.strip():
            try:
                secret["ssh_private_key"] = _private_key(key)
            except ValueError as exc:
                return ActionResult(ok=False, message="", errors={"ssh_private_key": str(exc)})
            if "ssh_password" in secret:
                errors = {"ssh_private_key": "Enter a password or a key, not both."}
                return ActionResult(ok=False, message="", errors=errors)
        body = {
            "name": chosen,
            "ssh_username": params.get("ssh_username", "").strip() or None,
            "default_if_none": True,
            "revision": params.get("revision") or None,
        }
        path = setup_path(name, "credential-sets")
        return await self._save(path, body, f"Saved {chosen} in Convoy.", secret)

    async def _bootstrap(self, name: str, params: Mapping[str, str]) -> ActionResult:
        body: dict[str, Any] = {
            "address": _given(params, "address"),
            "ssh_port": _port(params),
            "login_username": _given(params, "login_username"),
            "account_username": _given(params, "account_username"),
        }
        secret = {"login_password": params.get("login_password", "")}
        password = params.get("account_password", "")
        if password:
            secret["account_password"] = password
            if len(password) < 8:
                errors = {"account_password": "Enter at least 8 characters."}
                return ActionResult(ok=False, message="", errors=errors)
        path = setup_path(name, "bootstrap-server")
        login = params.get("credential_name", "").strip() or body["account_username"]
        # Not which set is overwritten: the same again after a lost answer is the same request.
        about = str(body | {"credential_set": login})
        async with self._plugin.api() as api:
            setup = await api.get(setup_path(name), Setup)
            pending = await self._requests.pending(api, path, about)
        stores = setup.environment.store_credentials
        there = None
        if not stores and not password:
            errors = {"account_password": "Convoy only generates one if it can store it."}
            return ActionResult(ok=False, message="", errors=errors)
        if stores:
            secret["expert_password"] = params.get("expert_password", "")
            if not secret["expert_password"]:
                errors = {"expert_password": "Convoy cannot store the account without it."}
                return ActionResult(ok=False, message="", errors=errors)
            body["credential_set"] = login
            there = _same_login(setup, body["account_username"], login)
        # An earlier attempt may have stored it, and made the account: it goes out as it was.
        if not pending:
            if params.get("confirmed") != "true":
                exists = await self._has_account(name, body, secret["login_password"])
                if there or exists is not False:
                    user, address = body["account_username"], body["address"]
                    question = _before_bootstrap(setup, there, login, exists, user, address)
                    return ActionResult(message="", ask=question)
            if _CLAIM in params and params[_CLAIM] != "true":
                return ActionResult(ok=False, message=_NOT_TAKEN)
            body["claim"] = params.get(_CLAIM) == "true"
            if there:
                chosen = params.get("chosen", "")
                if chosen == _NEW:
                    body["credential_set"] = login = _unused(setup, login)
                elif chosen == _OVER + there.revision:
                    body["credential_set"] = login = there.name
                    body["credential_revision"] = there.revision
                else:
                    raise ValueError("The credential set was changed meanwhile. Try again.")
        sent = await self._begin(path, body, about, secret)
        guide = Guide(
            "bootstrap",
            sent.answer.id,
            server=params.get("server", "").strip(),
            address=body["address"],
            port=body["ssh_port"],
            # After a lost answer it is the one of then, which may have got another name.
            credential_set=login if stores and not sent.earlier else "",
        )
        return self._guide(name, guide, sent.earlier)

    async def _has_account(
        self, name: str, of: Mapping[str, Any], password: str, timeout: float = _CHECK
    ) -> bool | None:
        """Whether the account is on the server already. None: nobody knows. Changes nothing.
        Raises ApiError, such as if the server refuses the login."""
        keys = ("address", "ssh_port", "login_username", "account_username")
        body = {k: of[k] for k in keys if k in of}
        if "account_username" not in of:
            body["credential_set"] = of["credential_set"]
        path = setup_path(name, "bootstrap-server", "check")
        async with self._plugin.api() as api:
            try:
                async with asyncio.timeout(timeout):
                    said = await api.change(
                        path,
                        dict[str, Any],
                        body | {"login_password": password},
                        self._plugin.user(),
                        timeout=timeout,
                    )
            except (ConnectionError, TimeoutError):
                return None
        return None if said.get("exists") is None else bool(said["exists"])

    async def _have_account(
        self, name: str, found: list[Found], login: str, password: str, credential_set: str
    ) -> list[str]:
        """Those that have it, or may have it."""
        at_once = asyncio.Semaphore(_CHECKS)
        until = monotonic() + _CHECK_ALL

        async def one(f: Found) -> bool:
            of = {"address": f.address, "login_username": login, "credential_set": credential_set}
            async with at_once:
                try:
                    left = max(until - monotonic(), 0.01)
                    return await self._has_account(name, of, password, left) is not False
                except ApiError:  # its job says what is wrong, and changes nothing
                    return False

        has = await asyncio.gather(*(one(f) for f in found))
        return [f.name for f, there in zip(found, has, strict=True) if there]

    async def _connect_primary(self, name: str, params: Mapping[str, str]) -> ActionResult:
        server, address = _given(params, "name"), _given(params, "address")
        async with self._plugin.api() as api:
            setup = await api.get(setup_path(name), Setup)
        there = next((h for h in setup.servers if h.name == server), None)
        revision = params.get("revision") if server == params.get("seen") else None
        if there and not revision:
            raise ValueError(f"{server} is another server in Convoy. Remove it there first.")
        moves = there is not None and there.address != address
        if params.get("confirmed") != "true":
            note = "It makes an administrator for the Management API and publishes that."
            if moves and there:
                note += (
                    f" {server} now has the address {there.address}: Convoy will use the new one, "
                    "and send the credentials there."
                )
            question = Question(text=f"Let Convoy connect to {server} at {address}?", note=note)
            return ActionResult(message="", ask=question)
        body = {
            "name": server,
            "address": address,
            "ssh_port": _port(params),
            "credential_set": params.get("credential_set", ""),
            "confirm_address_change": moves,
            "revision": revision or None,
        }
        sent = await self._begin(setup_path(name, "connect-primary"), body, str(body))
        return self._guide(name, Guide("primary", sent.answer.id), sent.earlier)

    async def _add_found(self, name: str, params: Mapping[str, str]) -> ActionResult:
        look = self._looks.get(name)
        if look is None or look.run != params.get("run"):
            raise ValueError("Something else was looked for since. Open the list again.")
        chosen = {
            n: role for n in range(len(look.found)) if (role := params.get(f"{pages.PICK}{n}", ""))
        }
        if not chosen:
            raise ValueError("Choose a role for at least one.")
        login = params.get("login_username", "").strip()
        password = params.get("login_password", "")
        if look.kind != "servers":
            login = password = ""
        if bool(login) != bool(password):
            field_ = "login_password" if login else "login_username"
            errors = {field_: "Enter both, or neither to only add them."}
            return ActionResult(ok=False, message="", errors=errors)
        if login and not params.get("credential_set"):
            errors = {"credential_set": "Choose which account Convoy makes on them."}
            return ActionResult(ok=False, message="", errors=errors)
        if login and not await self._plugin.convoy_is(_ACCOUNTS):
            raise ValueError("Bootstrapping them here needs Convoy 1.13.0 or later.")
        if login and params.get("confirmed") != "true":
            there = await self._have_account(
                name, [look.found[n] for n in chosen], login, password, params["credential_set"]
            )
            look.claims = set(there)
            if there:
                question = Question(
                    text=f"Take over the account of {params['credential_set']} on "
                    f"{', '.join(there)}?",
                    note=f"It is there already, or Convoy cannot tell. {_RESET}",
                    options=[_take_over("Take it over and reset its password")],
                )
                return ActionResult(message="", ask=question)
        elif login and look.claims and params.get(_CLAIM) != "true":
            return ActionResult(ok=False, message=_NOT_TAKEN)
        until = monotonic() + _ADDING
        added, failed = list[str](), list[str]()
        jobs: dict[str, Job] = {}
        for n, role in chosen.items():
            f = look.found[n]
            if monotonic() > until:
                failed.append("the rest: that took too long, so open the list again")
                break
            body: dict[str, Any] = {"name": f.name, "address": f.address, "role": role}
            if "credential_set" in params:
                body["credential_set"] = params["credential_set"] or None
            if look.kind == "firewalls":
                body |= {"cluster_name": f.cluster_name, "mds_domain": f.mds_domain}
            # Without a revision: never over one that is there by now.
            try:
                if login:
                    jobs[f.name] = await self._bootstrap_found(
                        name, f, login, password, params["credential_set"], f.name in look.claims
                    )
            except (ApiError, ConnectionError) as exc:
                failed.append(f"the account on {f.name}: {exc}")  # added all the same, as in Convoy
            try:
                result = await self._save(setup_path(name, look.kind), body, "", read=False)
            except (ApiError, ConnectionError) as exc:
                failed.append(f"{f.name}: {exc}")
                continue
            if result.ok:
                added.append(f.name)
            else:
                failed.append(f"{f.name}: {result.message}")
        with suppress(ApiError, ConnectionError):
            await self._plugin.read_soon()
        if added and params.get("credential_set"):
            sparks = {look.found[n].name for n, role in chosen.items() if role == "spark_firewall"}
            can = set(added) - sparks if look.kind == "firewalls" else set[str]()
            self._try(name, added, can, jobs)
        message = f"Added {len(added)} to Convoy."
        if failed:
            return ActionResult(ok=False, message=f"{message} Not done: {'; '.join(failed)}")
        return ActionResult(message=message)

    async def _bootstrap_found(
        self,
        name: str,
        found: Found,
        login: str,
        password: str,
        credential_set: str,
        claim: bool,
    ) -> Job:
        """With the account that Convoy has stored, so its password does not come along."""
        body = {
            "address": found.address,
            "login_username": login,
            "credential_set": credential_set,
            "claim": claim,
        }
        path = setup_path(name, "bootstrap-server")
        sent = await self._begin(path, body, str(body), {"login_password": password})
        return sent.answer

    # ------------------------------------------------------------------ signing in
    def _try(self, name: str, hosts: list[str], can: set[str], jobs: dict[str, Job]) -> None:
        """Let Convoy sign in to ``hosts``, after the job of each. ``can``: those that can get
        their account through the management."""
        self._sign_ins.pop(name, None)
        self._sign_ins[name] = tried = SignIn(hosts)
        while len(self._sign_ins) > _KEEP:
            del self._sign_ins[next(iter(self._sign_ins))]
        self._spawn(self._sign_in(name, tried, can, jobs, self._plugin.user()))

    async def _sign_in(
        self, name: str, tried: SignIn, can: set[str], jobs: dict[str, Job], user: str | None
    ) -> None:
        at_once = asyncio.Semaphore(_SIGN_INS)

        async def one(api: Api, host: str) -> None:
            async with at_once:
                try:
                    if host in jobs:
                        _succeeded(await self._plugin.wait(api, jobs[host]))
                    await api.sign_in(name, host, user)
                except (ApiError, ConnectionError, TimeoutError) as exc:
                    why = str(exc) or "Convoy did not answer in time."
                    tried.failed[host] = why
                    if host in can and refused_login(why):
                        tried.refused.append(host)

        try:
            async with self._plugin.api() as api:
                await asyncio.gather(*(one(api, h) for h in tried.hosts))
            await self._plugin.read_soon()
        except (ApiError, ConnectionError, ValueError) as exc:
            tried.failed |= {h: str(exc) for h in tried.hosts if h not in tried.failed}
        finally:
            tried.busy = False

    def _bootstrap_refused(self, name: str, params: Mapping[str, str]) -> ActionResult:
        tried = self._sign_ins.get(name)
        if tried is None or tried.busy or not tried.refused:
            raise ValueError("There is nothing to bootstrap any more. Reload the page.")
        hosts = sorted(tried.refused)
        if params.get("confirmed") != "true":
            question = Question(
                text=f"Bootstrap credentials on {', '.join(hosts)}?", note=_THROUGH_MANAGEMENT
            )
            return ActionResult(message="", ask=question)
        if params.get("hosts", "") != ",".join(hosts):
            raise ValueError("Others are on the list by now. Reload the page.")
        tried.busy = True
        self._spawn(self._bootstrap_all(name, hosts, tried, self._plugin.user()))
        return ActionResult(message="Convoy makes the accounts, one firewall after another.")

    async def _bootstrap_all(
        self, name: str, hosts: list[str], tried: SignIn, user: str | None
    ) -> None:
        try:
            async with self._plugin.api() as api:
                for host in hosts:
                    path = setup_path(name, "firewalls", host, "bootstrap")
                    try:
                        sent = await self._requests.send(
                            api, path, Job, {"confirmed": True}, user=user, about=host
                        )
                        job = await self._plugin.wait(api, sent.answer)
                        await self._requests.forget(sent.key)
                        _succeeded(job)
                        await api.sign_in(name, host, user)
                    except (ApiError, ConnectionError, TimeoutError) as exc:
                        tried.failed[host] = str(exc) or "Convoy did not answer in time."
                        continue
                    tried.failed.pop(host, None)
                    tried.refused.remove(host)
            await self._plugin.read_soon()
        except (ApiError, ConnectionError, ValueError) as exc:
            tried.failed |= {h: str(exc) for h in tried.refused}
        finally:
            tried.busy = False


_EARLIER = "This is the job of your earlier attempt, which got no answer."
_THROUGH_MANAGEMENT = (
    "Convoy makes the account of its credential set through the Management API, which needs no "
    "login on the firewall. If the account is there already, it gets this password."
)
_NEW, _OVER = "new", "over:"  # before the revision of the set to overwrite
_CLAIM = "claim"
_RESET = (
    "Convoy resets its password and gives it the admin role. Whoever or whatever uses it now "
    "cannot sign in with the old password any more."
)
_NOT_TAKEN = "Nothing was changed. Enter another username to keep the account as it is."


def _job_href(job_id: str) -> str:
    return f"/plugins/convoy/pages/job?{urlencode({'id': job_id})}"


def _succeeded(job: Job) -> None:
    if job.status != "succeeded":
        raise ApiError(f"Bootstrapping failed: {job.error or job.status.replace('_', ' ')}")


def _same_login(setup: Setup, username: str, name: str) -> CredentialSet | None:
    sets = setup.credential_sets
    return next((c for c in sets if c.name == name), None) or next(
        (c for c in sets if c.ssh_username == username), None
    )


def _unused(setup: Setup, name: str) -> str:
    taken, free, n = {c.name for c in setup.credential_sets}, name, 1
    while free in taken:
        n += 1
        free = f"{name}-{n}"
    return free


def _take_over(label: str) -> InputField:
    return InputField(name=_CLAIM, label=label, type=FieldType.BOOL, default=True)


def _before_bootstrap(
    setup: Setup,
    there: CredentialSet | None,
    name: str,
    exists: bool | None,
    user: str,
    address: str,
) -> Question:
    """``there``: a credential set for it. ``exists``: the account on the server."""
    stored = _overwrite(setup, there, name) if there else None
    if exists is False and stored:
        return stored
    what = "already exists" if exists else "may already exist, as Convoy cannot tell,"
    text = f"The account {user} {what} on {address}. Take it over?"
    if stored:
        text = f"{text} {stored.text}"
    return Question(
        text=text,
        note=" ".join(filter(None, [_RESET, stored and stored.note])),
        options=[_take_over(f"Take over {user} and reset its password")],
        choices=stored.choices if stored else [],
    )


def _overwrite(setup: Setup, there: CredentialSet, name: str) -> Question:
    note = ""
    if there.used_by:
        note = (
            f"{there.name} is used by {', '.join(there.used_by)}. If you overwrite it, Convoy "
            "signs in to them with the new password too, so bootstrap those again."
        )
    return Question(
        text=f"Convoy already has the credential set {there.name}, with the user "
        f"{there.ssh_username or 'none'}. Where should it store this account?",
        note=note,
        choices=[
            Choice(value=_NEW, label=f"As a new one, {_unused(setup, name)}"),
            Choice(value=_OVER + there.revision, label=f"Overwrite {there.name}"),
        ],
    )


def _look_blocks(setup: Setup, look: Look | None) -> list[Text | Buttons]:
    """Everyone sees the texts, so they name nothing. What Convoy warns of can have names in it,
    so that is on a button, which shows it."""
    if look is None:
        return []
    if look.busy:
        return [Text(text="Convoy asks the server…")]
    name, left = setup.environment.name, setup.left(look.found)
    at = {"env": name}
    if look.error:
        return [pages.warning("Convoy could not ask the server."), _says(name, look)]
    blocks: list[Text | Buttons] = []
    if look.kind == "api":
        access = look.access or ApiAccess()
        if access.error:
            return [pages.warning("Convoy could not check it."), _says(name, look)]
        if access.only_local:
            confirm = (
                "Let other computers use the Management API too? This restarts the API on the "
                "server, which interrupts others who use it, such as SmartConsole extensions."
            )
            fix = Button(action="repair_api", label="Allow others", params=at, confirm=confirm)
            text = "The Management API only answers the server itself, so Convoy cannot use it."
            return [pages.warning(text), Buttons(items=[fix])]
        if access.started is False:
            return [pages.warning("The Management API is not running on the server.")]
        return [Text(text="The Management API can be reached.")]
    if look.warnings:
        blocks += [pages.warning("Convoy has something to say about it."), _says(name, look)]
    if left:
        label = f"Choose from {len(left)} found"
        blocks.append(Buttons(items=[Button(drawer="found", label=label, primary=True, params=at)]))
    elif not look.warnings:
        blocks.append(Text(text="Nothing was found that Convoy does not have."))
    return blocks


def _said(look: Look) -> list[str]:
    return [x for x in (look.error, look.access and look.access.error, *look.warnings) if x]


def _says(name: str, look: Look) -> Buttons:
    said = _said(look)
    label = "Show what Convoy said" + (f" ({len(said)})" if len(said) > 1 else "")
    return Buttons(items=[Button(action="said", label=label, params={"env": name})])


def _given(params: Mapping[str, str], name: str) -> str:
    value = params.get(name, "").strip()
    if not value:
        raise ValueError("Fill in every field that is needed.")
    return value


def _revision(params: Mapping[str, str]) -> str:
    if not (revision := params.get("revision", "")):
        raise ValueError("Reload the page and try again.")
    return revision


def _port(params: Mapping[str, str]) -> int:
    value = params.get("ssh_port", "").strip() or "22"
    if not value.isdecimal() or not 1 <= int(value) <= 65535:
        raise ValueError("The port is a number from 1 to 65535.")
    return int(value)


def _kind(params: Mapping[str, str]) -> str:
    kind = params.get("kind", "")
    if kind not in ("servers", "firewalls"):
        raise ValueError("Reload the page and try again.")
    return kind


def _private_key(text: str) -> str:
    """As Convoy reads it. The message never has any of it."""
    lines = [line.strip() for line in text.strip().splitlines()]
    begins, ends = lines[0], lines[-1]
    if not (
        begins.startswith("-----BEGIN ")
        and begins.endswith("PRIVATE KEY-----")
        and ends == begins.replace("BEGIN", "END", 1)
    ):
        raise ValueError(
            "This is not a whole private key: it starts with a line with BEGIN … PRIVATE KEY, and "
            "ends with one with END."
        )
    return "\n".join(lines) + "\n"
