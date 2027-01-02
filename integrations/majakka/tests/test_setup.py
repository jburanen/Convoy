"""Setting up Convoy from Majakka: for administrators alone, and no secret stays anywhere."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import Any

import pytest
from majakka.core.plugins import Button, DrawerContent, Fields, PanelContent, Text
from majakka.core.plugins.cache import MemoryCache
from majakka_convoy import ConvoyPlugin, setup
from majakka_convoy.setup_pages import NO_SCOPE
from test_plugin import Answer, Convoy, Make, job, make

__all__ = ["make"]  # a fixture

BASE = "/api/v1/setup/environments"
HQ = f"{BASE}/HQ"
CHECK = f"POST {HQ}/bootstrap-server/check"
STATUS = {"version": "1.13.0", "token": "majakka", "scope": "manage"}
ENV = {"name": "HQ", "type": "sms", "store_credentials": True, "revision": "r-env"}
SERVER = {
    "name": "mgmt-01",
    "address": "192.0.2.10",
    "role": "primary_sms",
    "ssh_user": "admin",
    "ssh_port": 22,
    "notes": None,
    "credential_set": "main",
    "revision": "r-server",
}
FIREWALL = SERVER | {
    "name": "fw-01",
    "address": "192.0.2.20",
    "role": "firewall",
    "cluster_name": "edge",
    "mds_domain": None,
    "tags": ["lab"],
    "revision": "r-fw",
}
SET = {
    "name": "main",
    "ssh_username": "svc-convoy",
    "ssh_auth": "password",
    "has_expert_password": True,
    "has_api_key": False,
    "default": True,
    "used_by": ["mgmt-01", "fw-01"],
    "revision": "r-set",
}
ALL = {
    "environment": ENV,
    "servers": [SERVER],
    "firewalls": [FIREWALL],
    "credential_sets": [SET],
    "smart1cloud": None,
}
DONE = job("succeeded", kind="prov.edit", package=None)
KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nbWFya2VyLWtleQ==\n-----END OPENSSH PRIVATE KEY-----\n"
Ready = tuple[ConvoyPlugin, Convoy]


async def ready(make: Make, says: dict[str, Any] | None = None, **more: Any) -> Ready:
    """With a token that has the scope Manage, unless ``says`` has another status."""
    answers = {"GET /api/v1/status": STATUS, f"GET {BASE}": [ENV], f"GET {HQ}": ALL}
    answers[CHECK] = {"exists": False}
    plugin, convoy = make(answers | (says or {}), **more)
    await plugin.panel_action("overview", "list", {})
    convoy.asked.clear()
    return plugin, convoy


async def settle(plugin: ConvoyPlugin) -> None:
    await asyncio.gather(*plugin._setup._tasks)


def texts(content: PanelContent) -> str:
    """What a user who is no administrator sees of it: no buttons."""
    flat = [x for b in content.blocks for x in getattr(b, "blocks", [b])]
    return " ".join(b.text for b in flat if isinstance(b, Text))


def buttons(content: PanelContent) -> dict[str, Button]:
    return {b.label: b for b in content.buttons()}


def fields(content: DrawerContent) -> dict[str, Any]:
    groups = [g for column in content.columns for g in column]
    return {f.name: f for g in groups for p in g.parts if isinstance(p, Fields) for f in p.fields}


# ------------------------------------------------------------------ who may
def test_only_for_administrators() -> None:
    manifest = ConvoyPlugin.manifest
    panels = {p.id: p for p in manifest.panels}
    drawers = {d.id: d for d in manifest.drawers}
    assert all(panels[p].admin_only for p in setup.PANELS)
    assert all(drawers[d].admin_only for d in setup.DRAWERS)
    # And no action of the setup is in something that others can use, or runs as a job.
    mine = {a for p in setup.PANELS for a in panels[p].actions}
    mine |= {a for d in setup.DRAWERS for a in drawers[d].actions}
    others = [*manifest.panels, *manifest.drawers]
    for other in (x for x in others if not x.admin_only):
        assert not mine & set(other.actions), other.id
    assert not [a for a in manifest.actions if a.short_name in mine and (a.uses_hosts or a.inputs)]


@pytest.mark.parametrize("scope", ["read", "deploy"])
async def test_other_tokens_get_nothing(make: Make, scope: str) -> None:
    plugin, convoy = await ready(make, {"GET /api/v1/status": STATUS | {"scope": scope}})
    for panel in setup.PANELS:
        content = await plugin.panel_view(panel, {"name": "HQ"})
        assert texts(content) == NO_SCOPE and not content.buttons()
        for action in next(p for p in plugin.manifest.panels if p.id == panel).actions:
            assert not (await plugin.panel_action(panel, action, {"env": "HQ"})).ok
    for drawer in setup.DRAWERS:
        with pytest.raises(ValueError, match="Manage"):
            await plugin.drawer_view(drawer, {"env": "HQ"})
        for action in next(d for d in plugin.manifest.drawers if d.id == drawer).actions:
            assert not (await plugin.drawer_action(drawer, action, {"env": "HQ"})).ok
    assert convoy.asked == []
    assert "Setup" not in str(await plugin.panel("overview"))


async def test_a_new_token_counts_at_once(make: Make) -> None:
    """Also if Convoy was never read, as right after the plugin was set up."""
    plugin, _ = make({"GET /api/v1/status": STATUS, f"GET {BASE}": [ENV]})
    assert buttons(await plugin.panel_view("environments", {}))
    plugin, convoy = await ready(make, {"GET /api/v1/status": STATUS | {"scope": "deploy"}})
    convoy.says["GET /api/v1/status"] = STATUS
    assert plugin._last
    plugin._last = plugin._last.model_copy(update={"read_at": datetime(2026, 1, 1, tzinfo=UTC)})
    assert buttons(await plugin.panel_view("environments", {}))


async def test_a_manage_token_can_deploy_too(make: Make) -> None:
    plugin, _ = await ready(make)
    assert "/pages/setup" in str(await plugin.panel("overview"))
    assert plugin._deploys()


async def test_texts_name_nothing(make: Make) -> None:
    """Majakka hides the buttons from others, but not the text."""
    plugin, _ = await ready(make)
    for panel in setup.PANELS:
        content = await plugin.panel_view(panel, {"name": "HQ"})
        for name in ("HQ", "mgmt-01", "fw-01", "192.0.2", "main", "svc-convoy"):
            assert name not in texts(content)
    shown = " ".join(buttons(await plugin.panel_view("setup", {"name": "HQ"})))
    for name in ("mgmt-01", "fw-01", "192.0.2.20", "svc-convoy", "used by 2 hosts"):
        assert name in shown


async def test_without_stored_credentials(make: Make) -> None:
    env = ENV | {"store_credentials": False}
    plugin, _ = await ready(make, {f"GET {HQ}": ALL | {"environment": env, "credential_sets": []}})
    content = await plugin.panel_view("setup", {"name": "HQ"})
    assert "only be deployed to from Convoy's own UI" in texts(content)
    assert not [b for b in content.buttons() if b.drawer == "credentials"]
    host = await plugin.drawer_view("host", {"env": "HQ", "kind": "servers", "host": "mgmt-01"})
    assert "credential_set" not in fields(host)
    primary = await plugin.drawer_view("primary", {"env": "HQ"})
    assert primary.save is None


# ------------------------------------------------------------------ changes
AT = {"env": "HQ"}
ON_FW = AT | {"kind": "firewalls", "host": "fw-01", "revision": "r-fw"}
ON_SET = AT | {"set": "main", "revision": "r-set"}
HOST = {"address": "192.0.2.20", "role": "firewall", "ssh_port": "22", "notes": ""}
CASES: dict[str, tuple[str, str, dict[str, str], str, dict[str, Any]]] = {
    "add environment": (
        "environment",
        "save_environment",
        {"name": "Lab", "type": "mds", "store": "true"},
        "",
        {"name": "Lab", "type": "mds", "store_credentials": True},
    ),
    "delete environment": (
        "environment",
        "delete_environment",
        AT | {"revision": "r-env"},
        "/HQ/delete",
        {"revision": "r-env"},
    ),
    "add firewall": (
        "host",
        "save_host",
        AT | HOST | {"kind": "firewalls", "name": "fw-02", "tags": "a, b", "credential_set": ""},
        "/HQ/firewalls",
        {
            "name": "fw-02",
            "address": "192.0.2.20",
            "role": "firewall",
            "ssh_port": 22,
            "notes": None,
            "credential_set": None,
            "tags": ["a", "b"],
            "revision": None,
        },
    ),
    "change server": (
        "host",
        "save_host",
        AT
        | HOST
        | {"kind": "servers", "host": "mgmt-01", "revision": "r-server", "role": "log_server"},
        "/HQ/servers",
        {
            "name": "mgmt-01",
            "address": "192.0.2.20",
            "role": "log_server",
            "ssh_port": 22,
            "notes": None,
            "revision": "r-server",
        },
    ),
    "remove firewall": (
        "host",
        "delete_host",
        ON_FW,
        "/HQ/firewalls/fw-01/delete",
        {"revision": "r-fw"},
    ),
    "host key": (
        "host",
        "host_key",
        ON_FW | {"confirmed": "true"},
        "/HQ/hosts/fw-01/accept-host-key",
        {"revision": "r-fw", "confirmed": True},
    ),
    "account on firewall": (
        "host",
        "bootstrap_firewall",
        ON_FW | {"confirmed": "true"},
        "/HQ/firewalls/fw-01/bootstrap",
        {"confirmed": True},
    ),
    "credentials": (
        "credentials",
        "save_credentials",
        ON_SET | {"ssh_username": "svc", "ssh_password": "marker-1", "expert_password": ""},
        "/HQ/credential-sets",
        {
            "name": "main",
            "ssh_username": "svc",
            "ssh_password": "marker-1",
            "default_if_none": True,
            "revision": "r-set",
        },
    ),
    "default credentials": (
        "credentials",
        "default_credentials",
        ON_SET,
        "/HQ/credential-sets/main/default",
        {"revision": "r-set"},
    ),
    "delete credentials": (
        "credentials",
        "delete_credentials",
        ON_SET,
        "/HQ/credential-sets/main/delete",
        {"revision": "r-set"},
    ),
    "account on server": (
        "bootstrap",
        "bootstrap",
        AT
        | {
            "address": "192.0.2.10",
            "ssh_port": "22",
            "login_username": "admin",
            "login_password": "marker-2",
            "account_username": "svc",
            "account_password": "marker-3",
            "expert_password": "marker-5",
        },
        "/HQ/bootstrap-server",
        {
            "address": "192.0.2.10",
            "ssh_port": 22,
            "login_username": "admin",
            "login_password": "marker-2",
            "account_username": "svc",
            "account_password": "marker-3",
            "expert_password": "marker-5",
            "credential_set": "svc",
            "claim": False,
        },
    ),
    "primary": (
        "primary",
        "connect_primary",
        AT
        | {
            "name": "mgmt-01",
            "address": "192.0.2.10",
            "ssh_port": "22",
            "credential_set": "main",
            "seen": "mgmt-01",
            "revision": "r-server",
            "confirmed": "true",
        },
        "/HQ/connect-primary",
        {
            "name": "mgmt-01",
            "address": "192.0.2.10",
            "ssh_port": 22,
            "credential_set": "main",
            "confirm_address_change": False,
            "revision": "r-server",
        },
    ),
    "smart-1 cloud": (
        "smart1cloud",
        "connect_cloud",
        AT | {"maas_prefix": "lab", "tenant_uuid": "t-1", "api_key": "marker-4", "revision": ""},
        "/HQ/smart1cloud",
        {"maas_prefix": "lab", "tenant_uuid": "t-1", "api_key": "marker-4", "revision": None},
    ),
}
NO_JOB = ("add environment", "delete environment", "host key", "default credentials")


@pytest.mark.parametrize("case", CASES)
async def test_each_change(make: Make, case: str) -> None:
    drawer, action, params, path, body = CASES[case]
    said = ENV | {"name": "Lab"} if case == "add environment" else {"ok": True}
    answer = said if case in NO_JOB else DONE
    plugin, convoy = await ready(make, {f"POST {BASE}{path}": answer}, user="a" * 80)
    result = await plugin.drawer_action(drawer, action, params)
    assert result.ok, result.message
    assert convoy.sent(f"POST {BASE}{path}") == [body | {"user": "a" * 64}]
    assert len(convoy.ids()) == (0 if case in NO_JOB else 1)
    plugin.ctx.start_job.assert_not_awaited()  # type: ignore[attr-defined]


@pytest.mark.parametrize("case", CASES)
async def test_changed_elsewhere_is_refused(make: Make, case: str) -> None:
    drawer, action, params, path, _ = CASES[case]
    why = Answer(409, {"detail": "it was changed since you opened it"})
    plugin, convoy = await ready(make, {f"POST {BASE}{path}": why})
    result = await plugin.drawer_action(drawer, action, params)
    assert not result.ok and "changed since you opened it" in result.message
    assert len(convoy.sent(f"POST {BASE}{path}")) == 1


async def test_a_job_that_failed_is_no_success(make: Make) -> None:
    """Convoy answers 200 even then."""
    failed = job("failed", error="no such role")
    plugin, _ = await ready(make, {f"POST {HQ}/servers": failed})
    result = await plugin.drawer_action(*CASES["change server"][:3])
    assert not result.ok and "no such role" in result.message


async def test_an_environment_changes_step_by_step(make: Make) -> None:
    """Each with the revision that the one before led to."""
    plugin, convoy = await ready(
        make,
        {
            f"POST {HQ}/type": ENV | {"revision": "r-2"},
            f"POST {HQ}/rename": ENV | {"name": "Main", "revision": "r-3"},
        },
    )
    params = AT | {"revision": "r-env", "name": "Main", "type": "mds", "store": "true"}
    result = await plugin.drawer_action("environment", "save_environment", params)
    assert result.ok and result.href and "Main" in result.href
    assert convoy.sent(f"POST {HQ}/type")[0]["revision"] == "r-env"
    assert convoy.sent(f"POST {HQ}/rename")[0]["revision"] == "r-2"


async def test_what_cannot_be_undone_asks_first(make: Make) -> None:
    plugin, convoy = await ready(make)
    off = AT | {"revision": "r-env", "name": "HQ", "type": "sms", "store": "false"}
    asks = [
        ("environment", "save_environment", off),
        ("host", "host_key", ON_FW),
        ("host", "bootstrap_firewall", ON_FW),
    ]
    primary = {k: v for k, v in CASES["primary"][2].items() if k != "confirmed"}
    asks.append(("primary", "connect_primary", primary | {"address": "192.0.2.99"}))
    for drawer, action, params in asks:
        result = await plugin.drawer_action(drawer, action, params)
        assert result.ask, action
    assert result.ask and "192.0.2.10" in result.ask.note  # the address that it replaces
    assert not [a for a, _ in convoy.asked if a.startswith("POST")]
    for drawer in (
        await plugin.drawer_view("environment", AT),
        await plugin.drawer_view("host", ON_FW),
    ):
        assert drawer.delete and drawer.delete.confirm


async def test_primary_never_replaces_another_server(make: Make) -> None:
    plugin, convoy = await ready(make)
    params = CASES["primary"][2] | {"seen": "", "revision": ""}
    result = await plugin.drawer_action("primary", "connect_primary", params)
    assert not result.ok and "another server" in result.message
    assert not [a for a, _ in convoy.asked if a.startswith("POST")]


# ------------------------------------------------------------------ secrets
SECRET = [c for c in CASES if "marker" in str(CASES[c][2])]


@pytest.mark.parametrize("case", SECRET)
@pytest.mark.parametrize("end", ["ok", "failed", "lost", "refused"])
async def test_secrets_stay_nowhere(make: Make, case: str, end: str) -> None:
    drawer, action, params, path, _ = CASES[case]
    answer: Any = {
        "ok": DONE,
        "failed": job("failed", error="no"),
        "lost": ConnectionError("no answer"),
        "refused": Answer(422, {"detail": [{"loc": ["body"], "msg": "too short"}]}),
    }[end]
    store = MemoryCache()
    plugin, convoy = await ready(make, {f"POST {BASE}{path}": answer}, store=store)
    result = await plugin.drawer_action(drawer, action, params)
    assert "marker" in str(convoy.asked)  # it did go to Convoy
    kept = [(await store.get(k)).value for k in await store.keys()]  # type: ignore[union-attr]
    assert bool(kept) == (end == "lost")  # the id stays, for the next attempt
    cached = [await plugin.ctx.cache.get(k) for k in await plugin.ctx.cache.keys()]
    ctx = plugin.ctx
    logged = [ctx.logger.mock_calls, ctx.toast.mock_calls, ctx.start_job.mock_calls]  # type: ignore[attr-defined]
    assert "marker" not in f"{kept}{cached}{logged}{result!r}{plugin._last!r}"


async def test_lost_answer_keeps_its_id(make: Make) -> None:
    """Also after a restart of Majakka, and the secrets that were entered again go along."""
    drawer, action, params, path, _ = CASES["account on server"]
    store = MemoryCache()
    lost = {f"POST {BASE}{path}": ConnectionError("no answer")}
    plugin, before = await ready(make, lost, store=store)
    assert not (await plugin.drawer_action(drawer, action, params)).ok
    plugin, after = await ready(make, {f"POST {BASE}{path}": job()}, store=store)
    result = await plugin.drawer_action(drawer, action, params)
    assert result.ok and "earlier attempt" in result.message
    assert len({*before.ids(), *after.ids()}) == 1
    assert after.sent(f"POST {BASE}{path}")[0]["login_password"] == "marker-2"


async def test_an_earlier_save_that_failed_is_done_again(make: Make) -> None:
    drawer, action, params, path, _ = CASES["credentials"]
    store = MemoryCache()
    plugin, _ = await ready(make, {f"POST {BASE}{path}": ConnectionError("no answer")}, store=store)
    await plugin.drawer_action(drawer, action, params)
    answers = [Answer(200, job("failed", error="old")), Answer(200, DONE)]
    plugin, convoy = await ready(make, {f"POST {BASE}{path}": answers}, store=store)
    result = await plugin.drawer_action(drawer, action, params)
    assert result.ok and result.message == "Saved main in Convoy."
    assert len(set(convoy.ids())) == 2


async def test_ssh_keys(make: Make) -> None:
    plugin, convoy = await ready(make, {f"POST {HQ}/credential-sets": DONE})
    shown = fields(await plugin.drawer_view("credentials", ON_SET))
    assert shown["ssh_private_key"].type == "secret_text"
    assert [n for n, f in shown.items() if f.is_secret and f.default] == []
    pasted = "\n " + KEY.replace("\n", "\r\n") + " "
    entered = ON_SET | {"ssh_private_key": pasted}
    assert (await plugin.drawer_action("credentials", "save_credentials", entered)).ok
    assert convoy.sent(f"POST {HQ}/credential-sets")[0]["ssh_private_key"] == KEY
    for wrong in (
        ON_SET | {"ssh_private_key": "marker-key"},
        ON_SET | {"ssh_private_key": KEY[:-10]},
        entered | {"ssh_password": "marker-1"},
    ):
        result = await plugin.drawer_action("credentials", "save_credentials", wrong)
        assert "ssh_private_key" in result.errors and "marker" not in repr(result)
    assert len(convoy.sent(f"POST {HQ}/credential-sets")) == 1


# ------------------------------------------------------------------ asking a server
FOUND = {
    "name": "fw-02",
    "address": "192.0.2.21",
    "role": "cluster_member",
    "already_there": False,
    "needs_review": False,
    "note": None,
    "cluster_name": "edge",
    "mds_domain": None,
}


async def test_discovery(make: Make) -> None:
    unsure = FOUND | {"name": "fw-03", "needs_review": True, "note": "It may be a Spark."}
    there = FOUND | {"name": "fw-01", "already_there": True}
    found = {"found": [there, FOUND, unsure], "warnings": ["one of them has no address"]}
    plugin, convoy = await ready(
        make, {f"POST {HQ}/discover-firewalls": found, f"POST {HQ}/firewalls": DONE}
    )
    assert (await plugin.drawer_action("discover", "discover", AT | {"what": "firewalls"})).ok
    assert (await plugin.panel_view("connect", {"name": "HQ"})).reload_seconds
    await settle(plugin)
    panel = await plugin.panel_view("connect", {"name": "HQ"})
    assert panel.reload_seconds is None and "no address" not in texts(panel)
    said = await plugin.panel_action("connect", "said", AT)
    assert "no address" in said.message
    drawer = await plugin.drawer_view("found", AT)
    shown = fields(drawer)
    assert (shown["pick_0"].default, shown["pick_1"].default) == ("cluster_member", "")
    assert "pick_2" not in shown  # Convoy has the other one
    assert drawer.save
    chosen = drawer.save.params | {"pick_0": "cluster_member", "pick_1": "", "credential_set": ""}
    result = await plugin.drawer_action("found", "add_found", chosen)
    assert result.ok and "Added 1" in result.message
    (sent,) = convoy.sent(f"POST {HQ}/firewalls")
    assert (sent["name"], sent["cluster_name"], sent["credential_set"]) == ("fw-02", "edge", None)
    assert "revision" not in sent  # so never over one that is there
    everything = ALL | {
        "firewalls": [FIREWALL, *({**FIREWALL, "name": n} for n in ("fw-02", "fw-03"))]
    }
    convoy.says[f"GET {HQ}"] = everything
    assert not [
        b
        for b in (await plugin.panel_view("connect", {"name": "HQ"})).buttons()
        if b.drawer == "found"
    ]


async def test_discovery_of_a_domain(make: Make) -> None:
    mds = ALL | {"environment": ENV | {"type": "mds"}}
    plugin, convoy = await ready(
        make,
        {
            f"GET {HQ}": mds,
            f"GET {HQ}/domains": {"domains": ["Lab"], "warnings": []},
            f"POST {HQ}/discover-firewalls": {"found": [FOUND], "warnings": []},
        },
    )
    domain = fields(await plugin.drawer_view("discover", AT))["domain"]
    assert list(domain.choices) == ["", "Lab"] and domain.when == {"what": "firewalls"}
    empty = AT | {"what": "firewalls", "domain": ""}
    result = await plugin.drawer_action("discover", "discover", empty)
    assert list(result.errors) == ["domain"]
    assert not convoy.sent(f"POST {HQ}/discover-firewalls")
    convoy.says[f"POST {HQ}/discover"] = {"found": [], "warnings": []}
    await plugin.drawer_action("discover", "discover", AT | {"what": "servers", "domain": "Lab"})
    await settle(plugin)
    assert convoy.sent(f"POST {HQ}/discover") == [{"user": "alice"}]
    await plugin.drawer_action("discover", "discover", AT | {"what": "firewalls", "domain": "Lab"})
    await settle(plugin)
    assert convoy.sent(f"POST {HQ}/discover-firewalls")[0]["domain"] == "Lab"
    assert "pick_0" in fields(await plugin.drawer_view("found", AT))


def warned(content: DrawerContent) -> str:
    return " ".join(p.text for p in content.parts if isinstance(p, Text))


async def test_domains_that_cannot_be_listed(make: Make) -> None:
    mds = ALL | {"environment": ENV | {"type": "mds"}}
    path = f"GET {HQ}/domains"
    plugin, convoy = await ready(
        make, {f"GET {HQ}": mds, path: {"domains": [], "warnings": ["refused the login"]}}
    )
    shown = await plugin.drawer_view("discover", AT)
    assert "refused the login" in warned(shown) and list(fields(shown)["domain"].choices) == [""]
    convoy.says[path] = ConnectionError("no answer")
    assert "no answer" in warned(await plugin.drawer_view("discover", AT))
    convoy.says[path] = {"domains": ["Lab"], "warnings": []}
    shown = await plugin.drawer_view("discover", AT)
    assert not warned(shown) and "Lab" in fields(shown)["domain"].choices


async def test_a_slow_server_does_not_keep_the_drawer_shut(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("majakka_convoy.setup._DOMAINS", 0.01)
    mds = ALL | {"environment": ENV | {"type": "mds"}}
    path = f"GET {HQ}/domains"
    plugin, convoy = await ready(
        make, {f"GET {HQ}": mds, path: {"domains": ["Lab"], "warnings": []}}
    )
    answers, request = asyncio.Event(), convoy.request

    async def slow(method: str, path: str, **more: Any) -> Answer:
        if path.endswith("/domains"):
            await answers.wait()
        return await request(method, path, **more)

    monkeypatch.setattr(convoy, "request", slow)
    for _ in range(2):
        assert "still asking" in warned(await plugin.drawer_view("discover", AT))
    answers.set()
    await settle(plugin)
    assert len(convoy.sent(path)) == 1  # opening it again did not ask again
    shown = await plugin.drawer_view("discover", AT)
    assert "Lab" in fields(shown)["domain"].choices and not warned(shown)


async def test_only_multi_domain_has_domains(make: Make) -> None:
    plugin, convoy = await ready(make)
    assert "domain" not in fields(await plugin.drawer_view("discover", AT))
    assert not convoy.sent(f"GET {HQ}/domains")


async def test_a_look_that_fails(make: Make) -> None:
    why = Answer(502, {"detail": "192.0.2.10 refused the login"})
    plugin, _ = await ready(make, {f"POST {HQ}/discover": why})
    await plugin.drawer_action("discover", "discover", AT | {"what": "servers"})
    await settle(plugin)
    panel = await plugin.panel_view("connect", {"name": "HQ"})
    assert "could not ask" in texts(panel) and "192.0.2" not in texts(panel)
    assert "refused the login" in (await plugin.panel_action("connect", "said", AT)).message


async def test_management_api(make: Make) -> None:
    closed = {"started": True, "only_local": True, "error": None}
    plugin, convoy = await ready(
        make,
        {f"GET {HQ}/api-access": closed, f"POST {HQ}/api-access/repair": Answer(202, job())},
    )
    await plugin.panel_action("connect", "api_access", AT)
    await settle(plugin)
    shown = buttons(await plugin.panel_view("connect", {"name": "HQ"}))
    assert "restarts" in shown["Allow others"].confirm
    result = await plugin.panel_action("connect", "repair_api", AT)
    assert result.ok and result.href and "id=j1" in result.href
    assert convoy.sent(f"POST {HQ}/api-access/repair") == [{"confirmed": True, "user": "alice"}]


async def test_names_with_odd_characters_stay_one_part_of_the_path(make: Make) -> None:
    path = f"{HQ}/firewalls/..%2F..%2Fpackages/delete"
    plugin, convoy = await ready(make, {f"POST {path}": DONE})
    await plugin.drawer_action("host", "delete_host", ON_FW | {"host": "../../packages"})
    assert json.dumps(convoy.asked).count(path) == 1


# ------------------------------------------------------------------ the steps of Convoy's own pages
BOOTSTRAP = CASES["account on server"][2]
NEW = ALL | {"servers": [], "firewalls": [], "credential_sets": []}
STORED = SET | {"name": "svc", "ssh_username": "svc", "used_by": []}


async def connect(plugin: ConvoyPlugin) -> PanelContent:
    return await plugin.panel_view("connect", {"name": "HQ"})


async def test_from_bootstrap_to_discovery(make: Make) -> None:
    """Each step leads to the next, with what was entered before."""
    plugin, convoy = await ready(
        make,
        {
            f"GET {HQ}": NEW,
            f"POST {HQ}/bootstrap-server": Answer(202, job(kind="prov.bootstrap")),
            f"POST {HQ}/connect-primary": Answer(202, job(id="j2", kind="prov.connect")),
            "GET /api/v1/jobs/j1": job(),
            "GET /api/v1/jobs/j2": job("succeeded", id="j2"),
            f"GET {HQ}/api-access": {"started": True, "only_local": False, "error": None},
        },
    )
    asked = fields(await plugin.drawer_view("bootstrap", AT))
    assert asked["expert_password"].required and not asked["server"].required
    entered = BOOTSTRAP | {"server": "mgmt-01", "ssh_port": "2222"}
    result = await plugin.drawer_action("bootstrap", "bootstrap", entered)
    assert result.ok and result.href is None
    panel = await connect(plugin)
    assert panel.reload_seconds and "making its account" in texts(panel)

    convoy.says["GET /api/v1/jobs/j1"] = job("succeeded")
    convoy.says[f"GET {HQ}"] = NEW | {"credential_sets": [STORED]}
    panel = await connect(plugin)
    assert panel.reload_seconds is None and "Next: connect" in texts(panel)
    nexts = [b for b in panel.buttons() if b.primary]
    assert [b.drawer for b in nexts] == ["primary"]
    shown = fields(await plugin.drawer_view("primary", nexts[0].params))
    values = [shown[n].default for n in ("name", "address", "ssh_port", "credential_set")]
    assert values == ["mgmt-01", "192.0.2.10", 2222, "svc"]

    params = CASES["primary"][2] | {"seen": "", "revision": "", "credential_set": "svc"}
    assert (await plugin.drawer_action("primary", "connect_primary", params)).ok
    convoy.says[f"GET {HQ}"] = ALL | {"credential_sets": [SET | {"has_api_key": True}]}
    panel = await connect(plugin)
    await settle(plugin)
    assert f"GET {HQ}/api-access" in [a for a, _ in convoy.asked]  # as Convoy's own pages do
    panel = await connect(plugin)
    assert "Next: discover" in texts(panel) and "can be reached" in texts(panel)
    (servers,) = [b for b in panel.buttons() if b.label == "Discover servers"]
    assert fields(await plugin.drawer_view("discover", servers.params))["what"].default == "servers"
    for name in ("mgmt-01", "192.0.2", "svc", "HQ"):
        assert name not in texts(panel)
    assert (await plugin.panel_action("connect", "guide_job", AT)).href == (
        "/plugins/convoy/pages/job?id=j2"
    )
    await plugin.panel_action("connect", "guide_close", AT)
    assert "Next" not in texts(await connect(plugin))


@pytest.mark.parametrize("how", ["here", "elsewhere"])
async def test_the_steps_of_a_deleted_environment_are_gone(make: Make, how: str) -> None:
    """Another one by that name starts from the beginning."""
    plugin, convoy = await ready(
        make,
        {
            f"GET {HQ}": NEW | {"credential_sets": [STORED]},
            f"POST {HQ}/bootstrap-server": Answer(202, job()),
            "GET /api/v1/jobs/j1": job("succeeded"),
            f"POST {HQ}/delete": {"ok": True},
        },
    )
    yes = BOOTSTRAP | {"confirmed": "true", "chosen": "over:r-set"}
    assert (await plugin.drawer_action("bootstrap", "bootstrap", yes)).ok
    assert "Next" in texts(await connect(plugin))
    if how == "here":
        await plugin.drawer_action("environment", "delete_environment", AT | {"revision": "r"})
        assert not plugin._setup._guides
    convoy.says[f"GET {HQ}"] = NEW
    assert "Next" not in texts(await connect(plugin)) and not plugin._setup._guides


async def test_a_bootstrap_that_fails_goes_no_further(make: Make) -> None:
    plugin, _ = await ready(
        make,
        {
            f"GET {HQ}": NEW,
            f"POST {HQ}/bootstrap-server": Answer(202, job()),
            "GET /api/v1/jobs/j1": job("failed", error="192.0.2.10 refused the login"),
        },
    )
    await plugin.drawer_action("bootstrap", "bootstrap", BOOTSTRAP)
    panel = await connect(plugin)
    assert "could not make its account" in texts(panel) and "192.0.2" not in texts(panel)
    assert not [b for b in panel.buttons() if b.primary]


async def test_a_stored_login_is_not_replaced_unasked(make: Make) -> None:
    there = ALL | {"credential_sets": [SET | {"ssh_username": "svc"}]}
    path = f"POST {HQ}/bootstrap-server"
    plugin, convoy = await ready(make, {f"GET {HQ}": there, path: Answer(202, job())})
    named = BOOTSTRAP | {"credential_name": "main"}
    result = await plugin.drawer_action("bootstrap", "bootstrap", named)
    assert result.ask and "fw-01" in result.ask.note and not convoy.sent(path)
    new, over = [c.value for c in result.ask.choices]
    yes = named | {"confirmed": "true"}
    assert not (await plugin.drawer_action("bootstrap", "bootstrap", yes | {"chosen": "x"})).ok
    await plugin.drawer_action("bootstrap", "bootstrap", yes | {"chosen": new})
    await plugin.drawer_action("bootstrap", "bootstrap", yes | {"chosen": over})
    first, second = convoy.sent(path)
    assert first["credential_set"] == "main-2" and "credential_revision" not in first
    assert (second["credential_set"], second["credential_revision"]) == ("main", "r-set")
    # Changed by someone else while the question was open.
    convoy.says[f"GET {HQ}"] = ALL | {"credential_sets": [SET | {"revision": "r-9"}]}
    result = await plugin.drawer_action("bootstrap", "bootstrap", yes | {"chosen": over})
    assert not result.ok and len(convoy.sent(path)) == 2


async def test_after_a_lost_answer_its_own_set_is_no_question(make: Make) -> None:
    """Convoy stored it with the request that got no answer: this is that one again."""
    store, path = MemoryCache(), f"POST {HQ}/bootstrap-server"
    plugin, before = await ready(
        make, {f"GET {HQ}": NEW, path: ConnectionError("no answer")}, store=store
    )
    assert not (await plugin.drawer_action("bootstrap", "bootstrap", BOOTSTRAP)).ok
    stored = NEW | {"credential_sets": [STORED]}
    plugin, after = await ready(make, {f"GET {HQ}": stored, path: job()}, store=store)
    result = await plugin.drawer_action("bootstrap", "bootstrap", BOOTSTRAP)
    assert result.ask is None and "earlier attempt" in result.message
    assert len({*before.ids(), *after.ids()}) == 1


async def test_bootstrap_needs_what_a_credential_set_needs(make: Make) -> None:
    plugin, convoy = await ready(make)
    for name, value in (("account_password", "short"), ("expert_password", "")):
        result = await plugin.drawer_action("bootstrap", "bootstrap", BOOTSTRAP | {name: value})
        assert list(result.errors) == [name]
    convoy.says["GET /api/v1/status"] = STATUS | {"version": "1.12.0"}
    await plugin.panel_action("overview", "list", {})
    assert (await plugin.drawer_view("bootstrap", AT)).save is None
    convoy.says["GET /api/v1/status"] = STATUS  # updated since
    assert (await plugin.drawer_view("bootstrap", AT)).save


async def test_bootstrap_where_nothing_is_stored(make: Make) -> None:
    env = {"environment": ENV | {"store_credentials": False}}
    path = f"POST {HQ}/bootstrap-server"
    plugin, convoy = await ready(make, {f"GET {HQ}": NEW | env, path: Answer(202, job())})
    shown = fields(await plugin.drawer_view("bootstrap", AT))
    assert "expert_password" not in shown and shown["account_password"].required
    empty = BOOTSTRAP | {"account_password": ""}
    result = await plugin.drawer_action("bootstrap", "bootstrap", empty)
    assert list(result.errors) == ["account_password"] and not convoy.sent(path)
    assert (await plugin.drawer_action("bootstrap", "bootstrap", BOOTSTRAP)).ok
    (sent,) = convoy.sent(path)
    assert "expert_password" not in sent and "credential_set" not in sent


LOG = FOUND | {"name": "log-01", "address": "192.0.2.11", "role": "log_server"}


async def found(plugin: ConvoyPlugin, what: str) -> dict[str, str]:
    await plugin.drawer_action("discover", "discover", AT | {"what": what})
    await settle(plugin)
    drawer = await plugin.drawer_view("found", AT)
    assert drawer.save and fields(drawer)["credential_set"].default == "main"  # of the primary
    assert ("login_password" in fields(drawer)) == (what == "servers")
    return drawer.save.params | {"pick_0": "", "pick_1": "", "credential_set": "main"}


async def test_servers_are_bootstrapped_with_the_stored_account(make: Make) -> None:
    other = LOG | {"name": "log-02", "address": "192.0.2.12"}
    refresh = "POST /api/v1/environments/HQ/hosts/log-01/refresh"
    plugin, convoy = await ready(
        make,
        {
            f"POST {HQ}/discover": {"found": [LOG, other], "warnings": []},
            f"POST {HQ}/bootstrap-server": Answer(202, job()),
            f"POST {HQ}/servers": DONE,
            "GET /api/v1/jobs/j1": job("succeeded"),
            refresh: {},
        },
    )
    chosen = await found(plugin, "servers") | {"pick_0": "log_server"}
    half = await plugin.drawer_action("found", "add_found", chosen | {"login_username": "admin"})
    assert list(half.errors) == ["login_password"]
    login = {"login_username": "admin", "login_password": "marker-6"}
    nobody = await plugin.drawer_action(
        "found", "add_found", chosen | login | {"credential_set": ""}
    )
    assert list(nobody.errors) == ["credential_set"]
    assert not convoy.sent(f"POST {HQ}/servers")

    result = await plugin.drawer_action("found", "add_found", chosen | login)
    assert result.ok and "marker" not in repr(result)
    await settle(plugin)
    assert convoy.sent(f"POST {HQ}/bootstrap-server") == [
        login | {"address": "192.0.2.11", "credential_set": "main", "claim": False, "user": "alice"}
    ]
    order = [a for a, _ in convoy.asked]
    assert order.index("GET /api/v1/jobs/j1") < order.index(refresh)  # once the account is there
    assert "sign in to 1 of the 1" in texts(await connect(plugin))
    kept = [(await plugin.ctx.store.get(k)) for k in await plugin.ctx.store.keys()]
    assert "marker" not in f"{kept}{vars(plugin._setup)}"


async def test_firewalls_that_refuse_the_login_are_bootstrapped(make: Make) -> None:
    def at(name: str) -> str:
        return f"POST /api/v1/environments/HQ/hosts/{name}/refresh"

    spark = FOUND | {"name": "spark-01", "role": "spark_firewall"}
    moved = FOUND | {"name": "fw-03"}
    no = Answer(502, {"detail": "fw-02: Authentication failed."})
    plugin, convoy = await ready(
        make,
        {
            f"POST {HQ}/discover-firewalls": {"found": [FOUND, spark, moved], "warnings": []},
            f"POST {HQ}/firewalls": DONE,
            f"POST {HQ}/firewalls/fw-02/bootstrap": Answer(202, job()),
            "GET /api/v1/jobs/j1": job("succeeded"),
            at("fw-02"): [no, Answer(200, {})],
            at("spark-01"): no,
            at("fw-03"): Answer(502, {"detail": "the host key of fw-03 has changed, auth unsafe"}),
        },
    )
    picks = {"pick_0": "cluster_member", "pick_1": "spark_firewall", "pick_2": "firewall"}
    assert (
        await plugin.drawer_action("found", "add_found", await found(plugin, "firewalls") | picks)
    ).ok
    await settle(plugin)
    panel = await connect(plugin)
    assert "sign in to 0 of the 3" in texts(panel) and "fw-0" not in texts(panel)
    assert "has changed" in (await plugin.panel_action("connect", "sign_in_said", AT)).message
    button = buttons(panel)["Bootstrap credentials on 1"]  # no Spark, and not with another key
    question = await plugin.panel_action("connect", "bootstrap_refused", button.params)
    assert question.ask and "fw-02" in question.ask.text
    yes = button.params | {"confirmed": "true"}
    other = await plugin.panel_action("connect", "bootstrap_refused", yes | {"hosts": "fw-09"})
    assert not other.ok and not convoy.sent(f"POST {HQ}/firewalls/fw-02/bootstrap")
    assert (await plugin.panel_action("connect", "bootstrap_refused", yes)).ok
    await settle(plugin)
    assert len(convoy.sent(f"POST {HQ}/firewalls/fw-02/bootstrap")) == 1
    panel = await connect(plugin)
    assert "sign in to 1 of the 3" in texts(panel)
    assert not [b for b in panel.buttons() if b.action == "bootstrap_refused"]


# ------------------------------------------------------------------ the account
async def test_convoy_generates_the_password(make: Make) -> None:
    path = f"POST {HQ}/bootstrap-server"
    plugin, convoy = await ready(make, {f"GET {HQ}": NEW, path: Answer(202, job())})
    shown = fields(await plugin.drawer_view("bootstrap", AT))["account_password"]
    assert not shown.required and "generates" in shown.help
    empty = BOOTSTRAP | {"account_password": ""}
    assert (await plugin.drawer_action("bootstrap", "bootstrap", empty)).ok
    (sent,) = convoy.sent(path)
    assert "account_password" not in sent and sent["expert_password"]


@pytest.mark.parametrize("exists", [True, None, "no answer"])
async def test_an_account_that_exists_is_only_taken_over_after_a_warning(
    make: Make, exists: Any
) -> None:
    path = f"POST {HQ}/bootstrap-server"
    said = ConnectionError("no answer") if exists == "no answer" else {"exists": exists}
    plugin, convoy = await ready(make, {f"GET {HQ}": NEW, CHECK: said, path: Answer(202, job())})
    result = await plugin.drawer_action("bootstrap", "bootstrap", BOOTSTRAP)
    assert result.ask and "old password" in result.ask.note and not result.ask.choices
    assert ("already exists" in result.ask.text) == (exists is True)
    assert not convoy.sent(path) and "marker" not in repr(result)
    assert "account_password" not in convoy.sent(CHECK)[0]
    (option,) = result.ask.options
    yes = BOOTSTRAP | {"confirmed": "true"}
    no = await plugin.drawer_action("bootstrap", "bootstrap", yes | {option.name: "false"})
    assert not no.ok and "Nothing was changed" in no.message and not convoy.sent(path)
    assert (await plugin.drawer_action("bootstrap", "bootstrap", yes | {option.name: "true"})).ok
    (sent,) = convoy.sent(path)
    assert sent["claim"] is True
    assert len(convoy.sent(CHECK)) == 1  # not asked again


async def test_both_questions_are_one(make: Make) -> None:
    there = ALL | {"credential_sets": [SET | {"ssh_username": "svc"}]}
    path = f"POST {HQ}/bootstrap-server"
    plugin, convoy = await ready(
        make, {f"GET {HQ}": there, CHECK: {"exists": True}, path: Answer(202, job())}
    )
    ask = (await plugin.drawer_action("bootstrap", "bootstrap", BOOTSTRAP)).ask
    assert ask and ask.options and len(ask.choices) == 2 and "fw-01" in ask.note
    yes = BOOTSTRAP | {"confirmed": "true", "claim": "true", "chosen": "new"}
    assert (await plugin.drawer_action("bootstrap", "bootstrap", yes)).ok
    (sent,) = convoy.sent(path)
    assert sent["claim"] and sent["credential_set"] == "svc"


async def test_a_login_that_is_refused_stops_before_anything(make: Make) -> None:
    why = Answer(502, {"detail": "Authentication failed"})
    plugin, convoy = await ready(make, {f"GET {HQ}": NEW, CHECK: why})
    result = await plugin.drawer_action("bootstrap", "bootstrap", BOOTSTRAP)
    assert not result.ok and "Authentication failed" in result.message
    assert not convoy.sent(f"POST {HQ}/bootstrap-server")


async def test_found_servers_are_only_taken_over_after_a_warning(make: Make) -> None:
    other = LOG | {"name": "log-02", "address": "192.0.2.12"}
    path = f"POST {HQ}/bootstrap-server"
    plugin, convoy = await ready(
        make,
        {
            f"POST {HQ}/discover": {"found": [LOG, other], "warnings": []},
            CHECK: lambda body: {"exists": body["address"] == "192.0.2.12"},
            path: Answer(202, job()),
            f"POST {HQ}/servers": DONE,
            "GET /api/v1/jobs/j1": job("succeeded"),
            "POST /api/v1/environments/HQ/hosts/log-01/refresh": {},
            "POST /api/v1/environments/HQ/hosts/log-02/refresh": {},
        },
    )
    chosen = await found(plugin, "servers") | {"pick_0": "log_server", "pick_1": "log_server"}
    chosen |= {"login_username": "admin", "login_password": "marker-6"}
    ask = (await plugin.drawer_action("found", "add_found", chosen)).ask
    assert ask and "log-02" in ask.text and "log-01" not in ask.text
    yes = chosen | {"confirmed": "true"}
    assert not (await plugin.drawer_action("found", "add_found", yes | {"claim": "false"})).ok
    assert not convoy.sent(path) and not convoy.sent(f"POST {HQ}/servers")
    assert (await plugin.drawer_action("found", "add_found", yes | {"claim": "true"})).ok
    await settle(plugin)
    assert {b["address"]: b["claim"] for b in convoy.sent(path)} == {
        "192.0.2.11": False,
        "192.0.2.12": True,
    }
