"""The plugin against a Convoy that answers as the real one does.

Needs Majakka (Python 3.12), not Convoy itself. Run `pytest` in integrations/majakka with the
environment that Majakka and its dev tools are installed in.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import majakka_convoy
import pytest
from majakka.core.plugins import PluginContext, PluginManifest
from majakka_convoy import ConvoyPlugin
from majakka_convoy.api import ApiError, parse_url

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
    "flight_checks": ["fw_stat", "routes"],
    "problem": None,
}
CLOSED = FW | {"name": "fw-02", "problem": "does not store credentials", "ready": []}
PACKAGES = [
    {"filename": "jhf.tgz", "kind": "archive"},
    {"filename": "spark.img", "kind": "spark_image"},
]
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
            "GET /api/v1/status": {"version": "1.8.0", "token": "majakka", "scope": "deploy"},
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
        if isinstance(said, list) and said and isinstance(said[0], Answer | Exception):
            said = said.pop(0) if len(said) > 1 else said[0]
        if isinstance(said, Exception):
            raise said
        return said if isinstance(said, Answer) else Answer(200, said)

    def sent(self, what: str) -> list[Any]:
        return [body for asked, body in self.asked if asked == what]


Make = Callable[..., tuple[ConvoyPlugin, Convoy]]


@pytest.fixture
def make(monkeypatch: pytest.MonkeyPatch) -> Make:
    monkeypatch.setattr(majakka_convoy, "_POLL", 0)

    def _make(says: dict[str, Any] | None = None, **settings: Any) -> tuple[ConvoyPlugin, Convoy]:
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
    result = await plugin.run_action("list", None, {})
    assert not result.ok and "unprotected" in result.message
    assert convoy.opened == []
    plugin, convoy = make(url="http://convoy.example.lan", plain=True)
    assert (await plugin.run_action("list", None, {})).ok
    assert convoy.opened[0]["tls"] is False
    assert convoy.opened[0]["headers"] == {"Authorization": "Bearer convoy_x"}


async def test_refused_token_is_explained_and_shown(make: Make) -> None:
    plugin, _ = make({"GET /api/v1/status": Answer(401, {"detail": "no"})})
    result = await plugin.run_action("list", None, {})
    assert not result.ok and "API token" in result.message
    assert "API token" in str(await plugin.panel("overview"))


# ------------------------------------------------------------------ installing
async def test_install_only_checks_by_default(make: Make) -> None:
    said = {"ok": True, "package": "jhf.tgz", "warnings": ["it is the active member"]}
    plugin, convoy = make({f"POST {ON_FW}/install": said})
    result = await plugin.run_action("install", None, {"host": "HQ/fw-01", "package": "jhf.tgz"})
    assert result.ok and "Nothing was changed" in result.message
    assert "active member" in result.output
    assert [b["dry_run"] for b in convoy.sent(f"POST {ON_FW}/install")] == [True]


INSTALL = {"host": "HQ/fw-01", "package": "jhf.tgz", "dry_run": False}


async def install(make: Make, *looks: Any) -> tuple[Any, Convoy]:
    says = {
        f"POST {ON_FW}/install": Answer(202, {"ok": True, "package": "jhf.tgz", "job": job()}),
        "GET /api/v1/jobs/j1": [x if isinstance(x, Exception) else Answer(200, x) for x in looks],
    }
    plugin, convoy = make(says)
    return await plugin.run_action("install", None, INSTALL | {"flight_checks": "routes"}), convoy


async def test_install_waits_for_the_job(make: Make) -> None:
    result, convoy = await install(make, job(), job("succeeded"))
    assert result.ok and result.output == "a line"
    (sent,) = convoy.sent(f"POST {ON_FW}/install")
    assert sent == {
        "package": "jhf.tgz",
        "dry_run": False,
        "verify_first": True,
        "flight_checks": ["routes"],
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
    await plugin.run_action("list", None, {})
    view = {"host": "HQ/fw-01"}
    assert (await plugin.drawer_view("install", view)).save is None
    assert (await plugin.run_action("import", None, view | {"package": "jhf.tgz"})).ok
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


async def test_install_without_an_answer_is_not_sent_again(make: Make) -> None:
    plugin, convoy = make({f"POST {ON_FW}/install": ConnectionError("no answer")})
    result = await plugin.run_action("install", None, INSTALL)
    assert not result.ok and "may have started" in result.message
    assert len(convoy.sent(f"POST {ON_FW}/install")) == 1


async def test_what_convoy_refuses_is_passed_on(make: Make) -> None:
    refused = Answer(409, {"detail": "cluster peer fw-02 is DOWN"})
    plugin, _ = make({f"POST {ON_FW}/install": refused})
    result = await plugin.run_action("install", None, INSTALL)
    assert not result.ok and "fw-02 is DOWN" in result.message


async def test_unknown_host_and_check_send_nothing(make: Make) -> None:
    plugin, convoy = make()
    for wrong in ({"host": "fw-01"}, {"flight_checks": "mdsstat"}):
        assert not (await plugin.run_action("install", None, INSTALL | wrong)).ok
    assert not [a for a, _ in convoy.asked if a.startswith("POST")]


# ------------------------------------------------------------------ pages
async def test_panels(make: Make) -> None:
    plugin, _ = make({"GET /api/v1/jobs": [job(), job("failed", id="j2", error="why")]})
    await plugin.run_action("list", None, {})
    (table,) = (await plugin.panel("hosts")).blocks
    open_, closed = table.rows  # type: ignore[union-attr]
    assert [b.label for b in open_[-3:]] == [
        "Check fw-01 again",
        "Import on fw-01",
        "Install on fw-01",
    ]
    assert list(closed[-3:]) == ["", "", ""]
    (table,) = (await plugin.panel("jobs")).blocks
    running, failed = table.rows  # type: ignore[union-attr]
    assert running[-1].params == {"job": "j1"} and failed[-1] == ""
    assert (await plugin.panel("overview")).title_hint == "Convoy 1.8.0"


async def test_token_that_only_reads_has_no_buttons(make: Make) -> None:
    status = {"version": "1.8.0", "token": "x", "scope": "read"}
    plugin, _ = make({"GET /api/v1/status": status, "GET /api/v1/jobs": [job()]})
    await plugin.run_action("list", None, {})
    (hosts,) = (await plugin.panel("hosts")).blocks
    assert list(hosts.rows[0][-3:]) == ["", "", ""]  # type: ignore[union-attr]
    (jobs,) = (await plugin.panel("jobs")).blocks
    assert jobs.rows[0][-1] == ""  # type: ignore[union-attr]


async def test_install_drawer_asks_with_the_warnings_first(make: Make) -> None:
    said = {"ok": True, "package": "jhf.tgz", "warnings": ["fw-01 is active"]}
    plugin, convoy = make({f"POST {ON_FW}/install": said})
    await plugin.run_action("list", None, {})
    content = await plugin.drawer_view("install", {"host": "HQ/fw-01"})
    assert content.save is not None
    params = {**content.save.params, "package": "jhf.tgz", "verify_first": "true"}
    params |= {"check_fw_stat": "true", "check_routes": "false"}
    asked = await plugin.drawer_action("install", "install", params)
    assert asked.ask is not None and asked.ask.note == "Fw-01 is active."
    start = plugin.ctx.start_job
    start.assert_not_awaited()  # type: ignore[attr-defined]
    done = await plugin.drawer_action("install", "install", params | {"confirmed": "true"})
    assert done.job_id == "m1"
    start.assert_awaited_once_with(  # type: ignore[attr-defined]
        "install",
        inputs={
            "host": "HQ/fw-01",
            "package": "jhf.tgz",
            "dry_run": False,
            "verify_first": True,
            "flight_checks": "fw_stat",
        },
    )
    assert [b["dry_run"] for b in convoy.sent(f"POST {ON_FW}/install")] == [True]


async def test_import_drawer_offers_what_suits_the_host(make: Make) -> None:
    plugin, _ = make()
    await plugin.run_action("list", None, {})
    content = await plugin.drawer_view("import", {"host": "HQ/fw-01"})
    assert "jhf.tgz" in str(content) and "spark.img" not in str(content)
    with pytest.raises(ValueError, match="no such host"):
        await plugin.drawer_view("import", {"host": "HQ/nope"})
