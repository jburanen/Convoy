"""The plugin against a Convoy that answers as the real one does.

Needs Majakka (Python 3.12), not Convoy itself. Run `pytest` in integrations/majakka with the
environment that Majakka and its dev tools are installed in.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import majakka_convoy
import pytest
from majakka.core.models import Connection, Host, PatchOptions
from majakka.core.plugins import (
    DataPoint,
    DirectUpload,
    PluginContext,
    PluginManifest,
    UploadProblem,
)
from majakka.core.plugins.cache import MemoryCache
from majakka_convoy import ConvoyPlugin, sending
from majakka_convoy.api import ApiError, ConvoyHost, parse_url
from majakka_convoy.matching import match, pairs

FW = {
    "environment": "HQ",
    "name": "fw-01",
    "address": "192.0.2.20",
    "kind": "firewall",
    "version": "R82",
    "jhf": "Take 10",
    "cluster": "edge",
    "cluster_role": "STANDBY",
    "checked_at": "2026-01-10T12:00:00+00:00",
    "ready": ["jhf.tgz"],
    "installed": ["old.tgz"],
    "flight_checks": ["fw_stat", "routes"],
    "problem": None,
}
CLOSED = FW | {
    "name": "fw-02",
    "address": "192.0.2.21",
    "problem": "does not store credentials",
    "ready": [],
}
PACKAGES = [
    {"filename": "jhf.tgz", "kind": "archive"},
    {"filename": "spark.img", "kind": "spark_image"},
    {"filename": "agent.tgz", "kind": "deployment_agent"},
]


def host(name: str = "fw-01", address: str = "192.0.2.20", **more: Any) -> Host:
    values = {"os_type": "check_point", "connection": Connection(address=address)} | more
    return Host(id=name, name=name, **values)


MINE = host()
ON_FW = "/api/v1/environments/HQ/hosts/fw-01"


def job(status: str = "running", **more: Any) -> dict[str, Any]:
    return {
        "id": "j1",
        "kind": "cpuse.install",
        "environment": "HQ",
        "host": "fw-01",
        "package": "jhf.tgz",
        "status": status,
        "finished": status not in ("pending", "running"),
        "created_at": "2026-01-10T12:00:00+00:00",
    } | more


@dataclass
class Answer:
    status: int
    body: Any

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def text(self) -> str:
        return json.dumps(self.body)

    def json(self) -> Any:
        return self.body


@dataclass
class Convoy:
    """``says``: by method and path, one answer or several in turn; an exception is raised."""

    says: dict[str, Any] = field(default_factory=dict)
    asked: list[tuple[str, Any]] = field(default_factory=list)
    opened: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.says = {
            "GET /api/v1/status": {"version": "1.9.0", "token": "majakka", "scope": "deploy"},
            "GET /api/v1/hosts": [FW, CLOSED],
            "GET /api/v1/packages": PACKAGES,
            "GET /api/v1/jobs/j1/events": [{"level": "info", "message": "a line"}],
        } | self.says

    @asynccontextmanager
    async def open_server_api(self, address: str, **more: Any) -> AsyncIterator[Convoy]:
        self.opened.append({"address": address, **more})
        yield self

    async def request(self, method: str, path: str, **more: Any) -> Answer:
        self.asked.append((f"{method} {path}", more.get("json")))
        said = self.says[f"{method} {path}"]
        if callable(said):
            said = said(more["json"])
        if isinstance(said, list) and said and isinstance(said[0], Answer | Exception):
            said = said.pop(0) if len(said) > 1 else said[0]
        if isinstance(said, Exception):
            raise said
        return said if isinstance(said, Answer) else Answer(200, said)

    def sent(self, what: str) -> list[Any]:
        """Without the id of each request."""
        found = [body for asked, body in self.asked if asked == what]
        return [{k: v for k, v in (b or {}).items() if k != "request_id"} for b in found]

    def ids(self) -> list[str]:
        return [body["request_id"] for _, body in self.asked if body and "request_id" in body]


class Starts:
    """What Convoy does with a request id: one job for each, whatever gets lost."""

    def __init__(self, answer: Callable[[dict[str, Any]], Any], *lost: str) -> None:
        self.answer = answer
        self.lost = list(lost)  # of each request: "answer", "request" or "" (none)
        self.jobs: dict[str, dict[str, Any]] = {}

    def __call__(self, body: dict[str, Any]) -> Any:
        lost = self.lost.pop(0) if self.lost else ""
        if lost != "request":
            self.jobs.setdefault(
                body["request_id"], job(id=f"j{len(self.jobs) + 1}", status="running")
            )
        if lost:
            return ConnectionError("no answer")
        return Answer(202, self.answer(self.jobs[body["request_id"]]))


def installs(*lost: str) -> Starts:
    return Starts(lambda j: {"ok": True, "package": "jhf.tgz", "job": j}, *lost)


Make = Callable[..., tuple[ConvoyPlugin, Convoy]]


@pytest.fixture
def make(monkeypatch: pytest.MonkeyPatch) -> Make:
    monkeypatch.setattr(majakka_convoy, "_POLL", 0)
    monkeypatch.setattr(sending, "_AGAIN", 0)
    monkeypatch.setattr(sending, "_PATIENCE", 0.05)
    monkeypatch.setattr(sending, "_QUICK_PATIENCE", 0.05)

    def _make(
        says: dict[str, Any] | None = None,
        hosts: list[Host] | None = None,
        store: MemoryCache | None = None,
        user: str = "alice",
        **settings: Any,
    ) -> tuple[ConvoyPlugin, Convoy]:
        convoy = Convoy(says or {})
        token = MagicMock()
        token.reveal.return_value = "convoy_x"
        values = {"url": "https://convoy.example.lan:8080"} | settings
        ctx = PluginContext(
            "convoy",
            {},
            secrets=MagicMock(),
            events=AsyncMock(),
            transports=convoy,  # type: ignore[arg-type]
            logger=MagicMock(),
            settings=lambda: values,
            secret=lambda name: token,
            start_job=AsyncMock(return_value="m1"),
            hosts=lambda: [MINE] if hosts is None else hosts,
            enrich=AsyncMock(),
            may_reboot=MagicMock(return_value=True),
            store=store or MemoryCache(),
            current_user=lambda: user,
            toast=MagicMock(),
        )
        return ConvoyPlugin(ctx), convoy

    return _make


def test_manifest_file_is_up_to_date() -> None:
    file = Path(majakka_convoy.__file__).with_name("manifest.json")
    assert PluginManifest.model_validate_json(file.read_text("utf-8")) == ConvoyPlugin.manifest


# ------------------------------------------------------------------ connecting
def test_addresses() -> None:
    assert parse_url("https://c.example.lan/convoy/") == ("c.example.lan", 443, "/convoy", True)
    assert parse_url("http://c.example.lan:8080") == ("c.example.lan", 8080, "", False)
    for wrong in ("c.example.lan", "ftp://c", "https://u:p@c", "https://c?x=1", "https://c:x"):
        with pytest.raises(ApiError):
            parse_url(wrong)


async def test_token_is_not_sent_over_http_unless_allowed(make: Make) -> None:
    plugin, convoy = make(url="http://convoy.example.lan")
    result = await plugin.run_action("list", MINE, {})
    assert not result.ok and "unprotected" in result.message
    assert convoy.opened == []
    plugin, convoy = make(url="http://convoy.example.lan", plain=True)
    assert (await plugin.run_action("list", MINE, {})).ok
    assert convoy.opened[0]["tls"] is False
    assert convoy.opened[0]["headers"] == {"Authorization": "Bearer convoy_x"}


async def test_refused_token_is_explained_and_shown(make: Make) -> None:
    plugin, _ = make({"GET /api/v1/status": Answer(401, {"detail": "no"})})
    result = await plugin.run_action("list", MINE, {})
    assert not result.ok and "API token" in result.message
    assert "API token" in str(await plugin.panel("overview"))


# ------------------------------------------------------------------ installing
async def test_install_only_checks_by_default(make: Make) -> None:
    said = {"ok": True, "package": "jhf.tgz", "warnings": ["it is the active member"]}
    plugin, convoy = make({f"POST {ON_FW}/install": said})
    result = await plugin.run_action("apply", MINE, {"package": "jhf.tgz"})
    assert result.ok and "Nothing was changed" in result.message
    assert "active member" in result.output
    assert [b["dry_run"] for b in convoy.sent(f"POST {ON_FW}/install")] == [True]


INSTALL = {"package": "jhf.tgz", "dry_run": False, "allow_reboot": True}


async def install(make: Make, *looks: Any) -> tuple[Any, Convoy]:
    says = {
        f"POST {ON_FW}/install": Answer(202, {"ok": True, "package": "jhf.tgz", "job": job()}),
        "GET /api/v1/jobs/j1": [x if isinstance(x, Exception) else Answer(200, x) for x in looks],
    }
    plugin, convoy = make(says)
    return await plugin.run_action("apply", MINE, INSTALL | {"flight_checks": "routes"}), convoy


async def test_install_waits_for_the_job(make: Make) -> None:
    result, convoy = await install(make, job(), job("succeeded"))
    assert result.ok and result.output == "a line"
    (sent,) = convoy.sent(f"POST {ON_FW}/install")
    assert sent == {
        "package": "jhf.tgz",
        "dry_run": False,
        "verify_first": True,
        "flight_checks": ["routes"],
        "user": "alice",
    }


@pytest.mark.parametrize(
    "status", ["succeeded_warn", "failed", "cancelled", "interrupted", "timed_out", "new_one"]
)
async def test_anything_but_success_stops_the_workflow(make: Make, status: str) -> None:
    result, _ = await install(make, job(status, error="look at it"))
    assert not result.ok and "look at it" in result.message


async def test_pages_have_what_an_action_changed(make: Make) -> None:
    empty = FW | {"ready": []}
    says = {
        "GET /api/v1/hosts": [Answer(200, [empty]), Answer(200, [empty]), Answer(200, [FW])],
        f"POST {ON_FW}/import": Answer(202, job()),
        "GET /api/v1/jobs/j1": job("succeeded"),
    }
    plugin, _ = make(says)
    await plugin.run_action("list", MINE, {})
    view = {"host": "HQ/fw-01"}
    assert (await plugin.drawer_view("install", view)).save is None
    assert (await plugin.run_action("import", MINE, {"package": "jhf.tgz"})).ok
    assert (await plugin.drawer_view("install", view)).save is not None


async def test_silence_while_waiting_is_no_failure(make: Make) -> None:
    result, _ = await install(make, ConnectionError("no answer"), job("succeeded"))
    assert result.ok


async def test_long_silence_says_that_the_job_may_still_run(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(majakka_convoy, "_PATIENCE", -1)
    result, _ = await install(make, ConnectionError("no answer"))
    assert not result.ok and "j1 may still be running" in result.message


async def test_what_convoy_refuses_is_passed_on(make: Make) -> None:
    refused = Answer(409, {"detail": "cluster peer fw-02 is DOWN"})
    plugin, _ = make({f"POST {ON_FW}/install": refused})
    result = await plugin.run_action("apply", MINE, INSTALL)
    assert not result.ok and "fw-02 is DOWN" in result.message


async def test_hosts_that_do_not_fit_and_unknown_checks_send_nothing(make: Make) -> None:
    plugin, convoy = make()
    for at in (host(address="192.0.2.99"), host(address="192.0.2.21")):  # CLOSED is the second
        assert not (await plugin.run_action("apply", at, INSTALL)).ok
    wrong = INSTALL | {"flight_checks": "mdsstat"}
    assert not (await plugin.run_action("apply", MINE, wrong)).ok
    assert not [a for a, _ in convoy.asked if a.startswith("POST")]


# ------------------------------------------------------------------ hosts
def test_match() -> None:
    fw = ConvoyHost.model_validate(FW)
    other = fw.model_copy(update={"environment": "Lab"})
    assert match(host(), [fw]) is fw
    assert match(host(address="2001:DB8::1"), [fw.model_copy(update={"address": "2001:db8:0::1"})])
    with pytest.raises(ApiError, match="no host with the address"):
        match(host(name="fw-01", address="192.0.2.9"), [fw])  # the name is not enough
    with pytest.raises(ApiError, match="HQ/fw-01, Lab/fw-01"):
        match(host(), [fw, other])
    named = host(settings={"convoy_name": "Lab/fw-01"})
    assert match(named, [fw, other]) is other
    with pytest.raises(ApiError, match="settings"):  # not by its address instead
        match(named, [fw])
    found, problems = pairs([host(), host("twin")], [fw])
    assert found["HQ/fw-01"].name == "fw-01" and "same host" in problems[0]


async def test_supports(make: Make) -> None:
    plugin, _ = make()
    gaia = host(os_type="linux")
    assert await plugin.supports(host(address="192.0.2.99"))  # check() says what is wrong
    assert not await plugin.supports(gaia)  # nothing is known yet
    await plugin.run_action("list", MINE, {})
    assert await plugin.supports(gaia)
    assert not await plugin.supports(host(os_type="linux", address="192.0.2.99"))


# ------------------------------------------------------------------ patch provider
async def test_check_has_what_is_ready(make: Make) -> None:
    plugin, _ = make({f"POST {ON_FW}/refresh": FW})
    (update,) = await plugin.check(MINE)
    assert (update.package, update.current_version) == ("jhf.tgz", "R82 Take 10")
    plugin.ctx.enrich.assert_awaited_with(MINE, {DataPoint.UPDATES: 1})  # type: ignore[attr-defined]
    with pytest.raises(ApiError):
        await plugin.check(host(address="192.0.2.99"))


REBOOT = PatchOptions(allow_reboot=True)
GOOD = {"ok": True, "package": "jhf.tgz"}


def deploying(found: dict[str, Any], **at: Any) -> dict[str, Any]:
    """A dry run that says ``found``, and then an install that works."""
    return {
        "GET /api/v1/hosts": [Answer(200, [FW | at])],
        f"POST {ON_FW}/install": [Answer(200, found), Answer(202, GOOD | {"job": job()})],
        "GET /api/v1/jobs/j1": job("succeeded"),
    }


def started(convoy: Convoy) -> bool:
    return any(not b["dry_run"] for b in convoy.sent(f"POST {ON_FW}/install"))


@pytest.mark.parametrize("ready", [["jhf.tgz"], ["jhf.tgz", "R82.10.tgz"]])
@pytest.mark.parametrize("packages", [None, []])
async def test_update_of_many_hosts_installs_nothing_that_nobody_chose(
    make: Make, ready: list[str], packages: list[str] | None
) -> None:
    """Also if exactly one package is ready: it could be a major upgrade."""
    two = FW | {"name": "fw-03", "address": "192.0.2.22"}
    says = deploying(GOOD) | {"GET /api/v1/hosts": [FW | {"ready": ready}, two | {"ready": ready}]}
    mine = [MINE, host("fw-03", "192.0.2.22")]
    plugin, convoy = make(says, hosts=mine)
    options = PatchOptions(allow_reboot=True, packages=packages)
    for result in await asyncio.gather(*(plugin.apply(h, options) for h in mine)):
        assert not result.success and not result.applied
        assert f"Ready to install: {', '.join(ready)}." in (result.error or "")
    assert not [a for a, _ in convoy.asked if a.startswith("POST")]


async def test_step_without_a_package_installs_nothing(make: Make) -> None:
    plugin, convoy = make(deploying(GOOD))
    inputs = {"dry_run": False, "allow_reboot": True}
    result = await plugin.run_action("apply", MINE, inputs)
    assert not result.ok and "jhf.tgz" in result.message
    assert not [a for a, _ in convoy.asked if a.startswith("POST")]


async def test_apply_needs_leave_to_restart(make: Make) -> None:
    plugin, convoy = make(deploying(GOOD))
    named = PatchOptions(packages=["jhf.tgz"])
    result = await plugin.apply(MINE, named)
    assert not result.success and "not allowed" in (result.error or "")
    plugin.ctx.may_reboot.return_value = False  # type: ignore[attr-defined]
    result = await plugin.apply(MINE, named.model_copy(update={"allow_reboot": True}))
    assert not result.success and "may not restart now" in (result.error or "")
    assert not started(convoy)


async def test_apply_of_a_chosen_package_passes_on_the_warnings(make: Make) -> None:
    says = {f"POST {ON_FW}/install": GOOD | {"warnings": ["it is active"], "job": job()}}
    plugin, _ = make(says | {"GET /api/v1/jobs/j1": job("succeeded")})
    options = PatchOptions(allow_reboot=True, packages=["jhf.tgz"])
    result = await plugin.apply(MINE, options)
    assert result.success and "it is active" in result.output
    two = options.model_copy(update={"packages": ["a", "b"]})
    assert not (await plugin.apply(MINE, two)).success


async def test_apply_changes_nothing(make: Make) -> None:
    plugin, convoy = make(deploying(GOOD))
    for options in (
        PatchOptions(dry_run=True),
        PatchOptions(security_only=True, allow_reboot=True),
    ):
        result = await plugin.apply(MINE, options)
        assert result.success and not result.applied
    assert not started(convoy)
    plugin, convoy = make(deploying(GOOD, ready=[]))
    assert (await plugin.apply(MINE, REBOOT)).success
    assert not convoy.sent(f"POST {ON_FW}/install")


async def test_refresh_of_many_hosts_reads_once(make: Make) -> None:
    plugin, convoy = make()
    for _ in range(3):
        assert (await plugin.run_action("list", MINE, {})).ok
    assert len(convoy.sent("GET /api/v1/hosts")) == 1


# ------------------------------------------------------------------ pages
async def test_panels(make: Make) -> None:
    plugin, _ = make({"GET /api/v1/jobs": [job(), job("failed", id="j2", error="why")]})
    await plugin.run_action("list", MINE, {})
    hint, table = (await plugin.panel("hosts")).blocks
    assert "add it to Majakka" in str(hint)  # fw-02
    open_, closed = table.rows  # type: ignore[union-attr]
    assert [b.label for b in open_[-5:]] == [
        "Check fw-01 again",
        "Import on fw-01",
        "Install on fw-01",
        "Uninstall from fw-01",
        "Update the Deployment Agent on fw-01",
    ]
    assert list(closed[-5:]) == [""] * 5
    (table,) = (await plugin.panel("jobs")).blocks
    running, failed = table.rows  # type: ignore[union-attr]
    assert running[-1].params == {"job": "j1"} and failed[-1] == ""
    assert (await plugin.panel("overview")).title_hint == "Convoy 1.9.0"


async def test_token_that_only_reads_has_no_buttons(make: Make) -> None:
    status = {"version": "1.9.0", "token": "x", "scope": "read"}
    plugin, _ = make({"GET /api/v1/status": status, "GET /api/v1/jobs": [job()]})
    await plugin.run_action("list", MINE, {})
    hosts = (await plugin.panel("hosts")).blocks[-1]
    assert list(hosts.rows[0][-5:]) == [""] * 5  # type: ignore[union-attr]
    (jobs,) = (await plugin.panel("jobs")).blocks
    assert jobs.rows[0][-1] == ""  # type: ignore[union-attr]


async def test_install_drawer_asks_with_the_warnings_first(make: Make) -> None:
    said = {"ok": True, "package": "jhf.tgz", "warnings": ["fw-01 is active"]}
    plugin, convoy = make({f"POST {ON_FW}/install": said})
    await plugin.run_action("list", MINE, {})
    content = await plugin.drawer_view("install", {"host": "HQ/fw-01"})
    assert content.save is not None
    params = {**content.save.params, "package": "jhf.tgz", "verify_first": "true"}
    params |= {"check_fw_stat": "true", "check_routes": "false"}
    asked = await plugin.drawer_action("install", "apply", params)
    assert asked.ask is not None and asked.ask.note == "Fw-01 is active."
    start = plugin.ctx.start_job
    start.assert_not_awaited()  # type: ignore[attr-defined]
    done = await plugin.drawer_action("install", "apply", params | {"confirmed": "true"})
    assert done.job_id == "m1"
    start.assert_awaited_once_with(  # type: ignore[attr-defined]
        "apply",
        [MINE],
        {
            "package": "jhf.tgz",
            "dry_run": False,
            "allow_reboot": True,
            "verify_first": True,
            "flight_checks": "fw_stat",
        },
    )
    assert [b["dry_run"] for b in convoy.sent(f"POST {ON_FW}/install")] == [True]


async def test_import_drawer_offers_what_suits_the_host(make: Make) -> None:
    plugin, _ = make()
    await plugin.run_action("list", MINE, {})
    content = await plugin.drawer_view("import", {"host": "HQ/fw-01"})
    assert "jhf.tgz" in str(content) and "spark.img" not in str(content)
    with pytest.raises(ValueError, match="no such host"):
        await plugin.drawer_view("import", {"host": "HQ/nope"})


# ------------------------------------------------------------------ never twice
LOG = {f"GET /api/v1/jobs/j{n}/events": [] for n in (1, 2)}


async def test_lost_answer_is_asked_for_again_with_the_same_id(make: Make) -> None:
    starts = installs("answer", "answer")
    says = {f"POST {ON_FW}/install": starts, "GET /api/v1/jobs/j1": job("succeeded")}
    plugin, convoy = make(says)
    assert (await plugin.run_action("apply", MINE, INSTALL)).ok
    assert len(convoy.ids()) == 3 and len(set(convoy.ids())) == 1 and len(starts.jobs) == 1
    assert await plugin.ctx.store.keys() == []  # the next one is a new request


async def test_id_is_saved_before_the_request_is_sent(make: Make) -> None:
    store, saved = MemoryCache(), []

    def look(body: dict[str, Any]) -> Any:
        saved.extend(e.value["id"] for e in store._entries.values())
        assert saved == [body["request_id"]]
        return Answer(202, GOOD | {"job": job("succeeded")})

    plugin, _ = make({f"POST {ON_FW}/install": look}, store=store)
    assert (await plugin.run_action("apply", MINE, INSTALL)).ok and saved


@pytest.mark.parametrize("lost", ["answer", "request"])
async def test_starting_it_again_after_no_answer_has_the_same_id(
    make: Make, monkeypatch: pytest.MonkeyPatch, lost: str
) -> None:
    monkeypatch.setattr(sending, "_PATIENCE", -1)
    starts = installs(lost)
    says = {f"POST {ON_FW}/install": starts, "GET /api/v1/jobs/j1": job("succeeded")}
    plugin, convoy = make(says)
    first = await plugin.run_action("apply", MINE, INSTALL)
    assert not first.ok and "cannot run twice" in first.message
    other = INSTALL | {"verify_first": False}  # other options do not make it another install
    second = await plugin.run_action("apply", MINE, other)
    assert second.ok and "options of that earlier request" in second.message
    assert len(set(convoy.ids())) == 1 and len(starts.jobs) == 1
    assert [b["verify_first"] for b in convoy.sent(f"POST {ON_FW}/install")] == [True, True]


async def test_no_second_request_once_the_host_may_not_restart(make: Make) -> None:
    plugin, convoy = make({f"POST {ON_FW}/install": ConnectionError("no answer")})
    plugin.ctx.may_reboot.side_effect = [True, False]  # type: ignore[attr-defined]
    result = await plugin.run_action("apply", MINE, INSTALL)
    assert not result.ok and "may not restart any more" in result.message
    assert len(convoy.ids()) == 1


async def test_answer_of_a_proxy_is_no_answer_of_convoy(make: Make) -> None:
    answers = [Answer(502, None), Answer(404, None), Answer(202, GOOD | {"job": job("succeeded")})]
    plugin, convoy = make({f"POST {ON_FW}/install": answers})
    assert (await plugin.run_action("apply", MINE, INSTALL)).ok
    assert len(convoy.ids()) == 3 and len(set(convoy.ids())) == 1


async def test_refused_token_after_a_lost_answer_keeps_the_id(make: Make) -> None:
    answers = [ConnectionError("no answer"), Answer(401, {"detail": "no"})]
    plugin, convoy = make({f"POST {ON_FW}/install": answers})
    assert "may have started" in (await plugin.run_action("apply", MINE, INSTALL)).message
    await plugin.run_action("apply", MINE, INSTALL)
    assert len(set(convoy.ids())) == 1


async def test_refused_request_needs_a_new_id(make: Make) -> None:
    plugin, convoy = make({f"POST {ON_FW}/install": Answer(409, {"detail": "busy"})})
    for _ in range(2):
        assert "busy" in (await plugin.run_action("apply", MINE, INSTALL)).message
    assert len(set(convoy.ids())) == 2


async def test_majakka_restarts_during_an_install(make: Make) -> None:
    store, starts, now = MemoryCache(), installs(), {"status": "running"}
    says = {
        f"POST {ON_FW}/install": starts,
        "GET /api/v1/jobs/j1": lambda _: job(now["status"]),
        "GET /api/v1/jobs": lambda _: [job(now["status"])],
    }
    before, _ = make(says, store=store)
    running = asyncio.create_task(before.run_action("apply", MINE, INSTALL))
    while not any("job" in e.value for e in store._entries.values()):
        await asyncio.sleep(0)
    running.cancel()  # as Majakka stops
    with pytest.raises(asyncio.CancelledError):
        await running

    after, convoy = make(says, store=store)
    await after.setup()
    panel = await after.panel("jobs")
    assert panel.blocks[0].rows[0][4].text == "Running" and panel.reload_seconds  # type: ignore[union-attr]
    now["status"] = "succeeded"
    panel = await after.panel("jobs")
    assert panel.blocks[0].rows[0][4].text == "Succeeded"  # type: ignore[union-attr]
    assert panel.reload_seconds is None
    now["status"] = "running"
    again = asyncio.create_task(after.run_action("apply", MINE, INSTALL))
    for _ in range(20):
        await asyncio.sleep(0)
    now["status"] = "succeeded"
    result = await again
    assert result.ok and "had already started" in result.message
    assert len(starts.jobs) == 1 and len(convoy.ids()) == 1


async def unfollowed(make: Make, ended: dict[str, Any], **at: Any) -> tuple[Any, Convoy]:
    """Start an install again whose first answer was lost, after it ended."""
    store = MemoryCache()
    lost, _ = make({f"POST {ON_FW}/install": ConnectionError("no answer")}, store=store)
    await lost.run_action("apply", MINE, INSTALL)
    fresh = job("succeeded", id="j2")
    answers = [Answer(202, GOOD | {"job": j}) for j in (ended, fresh)]
    says = {f"POST {ON_FW}/install": answers, "GET /api/v1/hosts": [Answer(200, [FW | at])]}
    plugin, convoy = make(says | LOG, store=store)
    return await plugin.run_action("apply", MINE, INSTALL), convoy


async def test_outcome_of_an_earlier_request_is_told_as_such(make: Make) -> None:
    now = {"created_at": datetime.now(UTC).isoformat()}
    result, convoy = await unfollowed(make, job("succeeded", **now), ready=[])
    assert result.ok and "Nothing was started now" in result.message
    result, _ = await unfollowed(make, job("succeeded", **now))
    assert not result.ok and "still has jhf.tgz" in result.message
    result, convoy = await unfollowed(make, job("failed", error="no space", **now))
    assert not result.ok and "no space" in result.message and len(convoy.ids()) == 1


async def test_what_ended_long_ago_is_started_as_a_new_request(make: Make) -> None:
    result, convoy = await unfollowed(make, job("succeeded"))
    assert result.ok and "earlier" not in result.message
    assert len(set(convoy.ids())) == 2


# ------------------------------------------------------------------ who asked
async def test_long_user_name_is_cut_for_every_change(make: Make) -> None:
    done = job("succeeded")
    says = {
        f"POST {ON_FW}/install": Answer(202, GOOD | {"job": done}),
        f"POST {ON_FW}/uninstall": Answer(202, GOOD | {"job": done}),
        f"POST {ON_FW}/import": Answer(202, done),
        f"POST {ON_FW}/import-cloud": Answer(202, done),
        f"POST {ON_FW}/agent-upgrade": Answer(202, done),
        f"POST {ON_FW}/agent-cloud-update": Answer(202, done),
        f"POST {ON_FW}/refresh": FW,
        "POST /api/v1/packages/jhf.tgz/keep": done,
        "POST /api/v1/packages/jhf.tgz/delete": done,
        "POST /api/v1/jobs/j1/cancel": done,
        "POST /api/v1/uploads": {"ticket": "t", "job": None},
    }
    plugin, convoy = make(says, user="ä" * 65, browser="https://convoy.example.lan")
    package = {"package": "jhf.tgz"}
    for action, inputs in (
        ("check", {}),
        ("import", package),
        ("import_cloud", package),
        ("agent", {}),
        ("agent", package),
        ("apply", INSTALL),
        ("uninstall", INSTALL),
    ):
        assert (await plugin.run_action(action, MINE, inputs)).ok, action
    for action, params in (
        ("keep", package | {"keep": "true"}),
        ("delete", package),
        ("cancel", {"job": "j1"}),
    ):
        assert (await plugin.panel_action("packages", action, params)).ok, action
    await plugin.upload_ticket(FILE)
    posts = {a: b for a, b in convoy.asked if a.startswith("POST")}
    assert posts.keys() == {k for k in says}
    assert {b["user"] for b in posts.values()} == {"ä" * 64}
    without = {a for a, b in posts.items() if "request_id" not in b}
    assert without == {f"POST {ON_FW}/refresh", "POST /api/v1/jobs/j1/cancel"}


def test_user_name() -> None:
    assert sending.user_name(" a\nb ") == "a b"
    assert sending.user_name("x" * 63 + " y") == "x" * 63
    assert sending.user_name("\n") is None


# ------------------------------------------------------------------ the other actions
@pytest.mark.parametrize(
    ("action", "inputs", "path", "body"),
    [
        ("import", {"package": "jhf.tgz"}, "import", {"package": "jhf.tgz"}),
        ("import_cloud", {"package": "JHF_T10"}, "import-cloud", {"package": "JHF_T10"}),
        ("agent", {"package": "agent.tgz"}, "agent-upgrade", {"package": "agent.tgz"}),
        ("agent", {}, "agent-cloud-update", {}),
    ],
)
async def test_actions_that_restart_nothing(
    make: Make, action: str, inputs: dict[str, Any], path: str, body: dict[str, Any]
) -> None:
    starts = Starts(lambda j: j, "answer")
    plugin, convoy = make({f"POST {ON_FW}/{path}": starts, "GET /api/v1/jobs/j1": job("succeeded")})
    assert (await plugin.run_action(action, MINE, inputs)).ok
    assert convoy.sent(f"POST {ON_FW}/{path}") == [body | {"user": "alice"}] * 2
    assert len(starts.jobs) == 1


async def test_uninstall_is_a_dry_run_and_needs_leave_to_restart(make: Make) -> None:
    path = f"POST {ON_FW}/uninstall"
    plugin, convoy = make(
        {path: [Answer(200, GOOD), Answer(202, GOOD | {"job": job("succeeded")})]}
    )
    old = {"package": "old.tgz"}
    result = await plugin.run_action("uninstall", MINE, old)
    assert result.ok and "Nothing was changed" in result.message
    assert not (await plugin.run_action("uninstall", MINE, old | {"dry_run": False})).ok
    real = old | {"dry_run": False, "allow_reboot": True}
    result = await plugin.run_action("uninstall", MINE, real)
    assert [b["dry_run"] for b in convoy.sent(path)] == [True, False]
    assert not (await plugin.run_action("uninstall", MINE, {})).ok


async def test_uninstall_drawer_wants_the_name_and_asks_with_the_warnings(make: Make) -> None:
    said = GOOD | {"package": "old.tgz", "warnings": ["fw-01 is active"]}
    plugin, convoy = make({f"POST {ON_FW}/uninstall": said})
    await plugin.run_action("list", MINE, {})
    content = await plugin.drawer_view("uninstall", {"host": "HQ/fw-01"})
    assert content.save is not None
    params = {**content.save.params, "package": "old.tgz", "host_name": "fw-02"}
    for confirmed in ({}, {"confirmed": "true"}):
        result = await plugin.drawer_action("uninstall", "uninstall", params | confirmed)
        assert not result.ok and "host_name" in result.errors
    params["host_name"] = "fw-01"
    asked = await plugin.drawer_action("uninstall", "uninstall", params)
    assert asked.ask is not None and asked.ask.note == "Fw-01 is active."
    start = plugin.ctx.start_job
    start.assert_not_awaited()  # type: ignore[attr-defined]
    await plugin.drawer_action("uninstall", "uninstall", params | {"confirmed": "true"})
    start.assert_awaited_once_with(  # type: ignore[attr-defined]
        "uninstall", [MINE], {"package": "old.tgz", "dry_run": False, "allow_reboot": True}
    )
    assert [b["dry_run"] for b in convoy.sent(f"POST {ON_FW}/uninstall")] == [True]


async def test_drawers_for_the_cloud_and_the_agent(make: Make) -> None:
    plugin, _ = make()
    await plugin.run_action("list", MINE, {})
    at, start = {"host": "HQ/fw-01"}, plugin.ctx.start_job
    content = await plugin.drawer_view("import", at)
    assert [b.action for b in content.more] == ["import_cloud"]
    assert not (await plugin.drawer_action("import", "import_cloud", at)).ok
    await plugin.drawer_action("import", "import_cloud", at | {"cloud_package": "JHF_T10"})
    start.assert_awaited_with("import_cloud", [MINE], {"package": "JHF_T10"})  # type: ignore[attr-defined]
    assert "agent.tgz" in str(await plugin.drawer_view("agent", at))
    await plugin.drawer_action("agent", "agent", at | {"source": "cloud"})
    start.assert_awaited_with("agent", [MINE], {})  # type: ignore[attr-defined]
    await plugin.drawer_action("agent", "agent", at | {"source": "file:agent.tgz"})
    start.assert_awaited_with("agent", [MINE], {"package": "agent.tgz"})  # type: ignore[attr-defined]
    assert not (await plugin.drawer_action("agent", "agent", at)).ok


async def test_what_may_restart_or_has_no_dry_run_is_in_no_workflow() -> None:
    steps = {a.short_name for a in ConvoyPlugin.manifest.actions if a.workflow}
    assert steps == {"list", "check", "import", "import_cloud", "apply"}


# ------------------------------------------------------------------ jobs of Convoy
async def test_jobs_are_live_while_any_runs_and_have_their_log(make: Make) -> None:
    upload = job("succeeded", id="j2", kind="pkgs.upload", environment=None, host=None)
    plugin, _ = make({"GET /api/v1/jobs": [job(), upload], "GET /api/v1/jobs/j1": job()})
    panel = await plugin.panel("jobs")
    assert panel.reload_seconds
    assert "/plugins/convoy/pages/job?id=j1" in str(panel)
    page = await plugin.panel_view("job", {"id": "j1"})
    assert page.reload_seconds and "a line" in str(page)
    assert "Choose a deployment" in str(await plugin.panel_view("job", {}))


# ------------------------------------------------------------------ packages and uploads
FILE = DirectUpload("u1", "upload", "upload", {}, "a b.tgz", 5 * 1024**3)
STORED = job("succeeded", kind="pkgs.upload", environment=None, host=None, package="a b.tgz")
BROWSER = "https://convoy-for-browsers.example.lan"


async def test_package_page(make: Make) -> None:
    kept = {"filename": "jhf.tgz", "kind": "archive", "size": 2 * 1024**3, "kept": True}
    plugin, _ = make({"GET /api/v1/packages": [kept]})
    await plugin.run_action("list", MINE, {})
    row = (await plugin.panel("packages")).blocks[0].rows[0]  # type: ignore[union-attr]
    assert row[4] == "2.0 GB" and row[-2].on and row[-2].params["keep"] == "false"
    assert row[-1].confirm
    assert "Address for browsers" in str(await plugin.panel("upload"))
    plugin, _ = make(browser=BROWSER)
    await plugin.run_action("list", MINE, {})
    assert (await plugin.panel("upload")).blocks[0].fields[0].direct  # type: ignore[union-attr]


async def test_keep_and_delete(make: Make) -> None:
    path = "/api/v1/packages/jhf.tgz"
    done, failed = job("succeeded", host=None), job("failed", host=None, error="in use")
    plugin, convoy = make(
        {
            f"POST {path}/keep": [ConnectionError("x"), Answer(200, done)],
            f"POST {path}/delete": failed,
        }
    )
    params = {"package": "jhf.tgz"}
    assert (await plugin.panel_action("packages", "keep", params | {"keep": "true"})).ok
    assert convoy.sent(f"POST {path}/keep") == [{"keep": True, "user": "alice"}] * 2
    assert len(set(convoy.ids())) == 1
    result = await plugin.panel_action("packages", "delete", params)
    assert not result.ok and "in use" in result.message


async def test_upload_needs_the_address_for_browsers(make: Make) -> None:
    plugin, convoy = make()
    with pytest.raises(ValueError, match="Address for browsers"):
        await plugin.upload_ticket(FILE)
    assert convoy.asked == []


async def test_upload(make: Make) -> None:
    answers = [{"ticket": "one"}, {"ticket": None, "job": STORED}]
    plugin, convoy = make(
        {"POST /api/v1/uploads": [Answer(200, a) for a in answers]}, browser=BROWSER
    )
    ticket = await plugin.upload_ticket(FILE)
    assert ticket.address == f"{BROWSER}/api/v1/uploads/a%20b.tgz"
    assert ticket.ticket == "Bearer one" and "convoy_x" not in ticket.ticket
    result = await plugin.upload_done(FILE)
    assert result.ok and len(set(convoy.ids())) == 1
    sent = {"filename": "a b.tgz", "size": FILE.size, "user": "alice"}
    assert convoy.sent("POST /api/v1/uploads") == [sent, sent]
    assert await plugin.ctx.store.keys() == []


@pytest.mark.parametrize(
    ("then", "why"),
    [
        (
            Answer(200, {"job": STORED | {"status": "failed", "error": "has other content"}}),
            "did not store a b.tgz: has other content",
        ),
        (Answer(200, {"ticket": "two"}), "did not arrive"),
        (ConnectionError("no answer"), "is not known"),
    ],
)
async def test_upload_is_only_done_if_convoy_says_so(make: Make, then: Any, why: str) -> None:
    """Convoy answers the browser with 200 in the first case too."""
    says = {"POST /api/v1/uploads": [Answer(200, {"ticket": "one"}), then]}
    plugin, _ = make(says, browser=BROWSER)
    await plugin.upload_ticket(FILE)
    result = await plugin.upload_done(FILE)
    assert not result.ok and why in result.message


async def test_upload_whose_answer_was_lost(make: Make) -> None:
    answers = [Answer(200, {"ticket": "one"}), Answer(200, {"job": STORED})]
    plugin, _ = make({"POST /api/v1/uploads": answers}, browser=BROWSER)
    await plugin.upload_ticket(FILE)
    await plugin.upload_failed(FILE, UploadProblem.UNREACHABLE)
    plugin.ctx.toast.assert_called_once()  # type: ignore[attr-defined]
    assert await plugin.ctx.store.keys() == []


async def test_refused_upload_passes_on_why(make: Make) -> None:
    plugin, _ = make(
        {"POST /api/v1/uploads": Answer(507, {"detail": "not enough free space"})}, browser=BROWSER
    )
    with pytest.raises(ValueError, match="not enough free space"):
        await plugin.upload_ticket(FILE)
