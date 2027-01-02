"""The automation API: who gets in, and that it deploys as the UI would."""

from __future__ import annotations

import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from convoy.errors import RepeatedRequestError
from convoy.services.automation import match_ready
from convoy.store import (
    FirewallRow,
    JobRecord,
    JobStatus,
    RequestKey,
    ServerStateRow,
    Store,
    utcnow,
)
from convoy.web.app import create_app

from .fakes import FakeTransport
from .test_web_api import (
    _config,
    _enable_storage,
    _put_set,
    _upload_package,
    client,
    transport,
)

__all__ = ["client", "transport"]  # fixtures

READY = "Check_Point_R81_20_JUMBO_HF_MAIN_Bundle_T89_FULL.tgz"
FW = "/api/v1/environments/default/hosts/fw-01"


def _make_token(c: TestClient, scope: str, **extra: object) -> dict[str, str]:
    resp = c.post("/api/tokens", json={"name": f"test {scope}", "scope": scope, **extra})
    assert resp.status_code == 201, resp.text
    return {"Authorization": f"Bearer {resp.json()['token']}"}


def _store(c: TestClient) -> Store:
    store: Store = c.app.state.store  # type: ignore[attr-defined]
    return store


@pytest.fixture
def deploy(client: TestClient) -> dict[str, str]:
    """A deploy token, with a firewall that has a login."""
    store = _store(client)
    store.upsert_firewall(
        FirewallRow(environment="default", name="fw-01", address="192.0.2.20", role="firewall")
    )
    client.app.state.env_manager.rebuild()  # type: ignore[attr-defined]
    _enable_storage(client, "default")
    _put_set(client)
    resp = client.post("/api/env/default/firewalls/fw-01/credential", json={"set": "primary"})
    assert resp.status_code == 200, resp.text
    return _make_token(client, "deploy")


@pytest.fixture
def checked(client: TestClient, deploy: dict[str, str]) -> dict[str, str]:
    """And whose state is known, with a package to install."""
    _store(client).upsert_server_state(
        ServerStateRow(
            environment="default", host="fw-01", checked_at=utcnow(), installable=[READY]
        )
    )
    return deploy


def _wait(c: TestClient, headers: dict[str, str], job_id: str) -> dict:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        job: dict = c.get(f"/api/v1/jobs/{job_id}", headers=headers).json()
        if job["finished"]:
            return job
        time.sleep(0.05)
    raise AssertionError("the job did not finish")


# -- tokens ------------------------------------------------------------------------


def test_token_is_shown_once_and_stored_as_a_hash(client: TestClient) -> None:
    made = client.post("/api/tokens", json={"name": "majakka", "scope": "read"}).json()
    assert made["token"].startswith("convoy_")
    listed = client.get("/api/tokens").json()
    assert [t["name"] for t in listed] == ["majakka"]
    assert "token" not in listed[0] and "token_hash" not in listed[0]
    assert listed[0]["created_by"] == "operator"
    assert made["token"].encode() not in _store(client).path.read_bytes()


def test_token_names_are_checked_and_unique(client: TestClient) -> None:
    assert client.post("/api/tokens", json={"name": "a"}).status_code == 201
    assert client.post("/api/tokens", json={"name": "a"}).status_code == 409
    assert client.post("/api/tokens", json={"name": "a\nb"}).status_code == 400
    assert client.post("/api/tokens", json={"name": "b", "scope": "admin"}).status_code == 422


def test_revoked_and_expired_tokens_are_refused(client: TestClient) -> None:
    headers = _make_token(client, "read", expires_days=1)
    assert client.get("/api/v1/status", headers=headers).status_code == 200
    store = _store(client)
    [row] = store.list_api_tokens()
    assert row.last_used_at is not None
    store.delete_api_token(row.id)
    assert client.get("/api/v1/status", headers=headers).status_code == 401
    store.insert_api_token(row.model_copy(update={"expires_at": utcnow() - timedelta(seconds=1)}))
    assert client.get("/api/v1/status", headers=headers).status_code == 401
    assert client.delete(f"/api/tokens/{row.id}").status_code == 200
    assert client.delete(f"/api/tokens/{row.id}").status_code == 404


def _routes(c: TestClient) -> list[tuple[str, str]]:
    paths = c.get("/openapi.json").json()["paths"]
    return [(m.upper(), p) for p, ops in paths.items() for m in ops if p.startswith("/api/v1/")]


def test_every_route_needs_a_token_and_changes_need_deploy(client: TestClient) -> None:
    """Also for a signed-in user: a session is not a token."""
    routes = _routes(client)
    upload = ("PUT", "/api/v1/uploads/{filename}")  # takes a ticket: test_uploads.py
    assert upload in routes
    routes.remove(upload)
    # These need another scope, also to read: test_api_setup.py.
    routes = [r for r in routes if not r[1].startswith("/api/v1/setup/")]
    assert {path.rpartition("/")[2] for method, path in routes if method == "POST"} == {
        "refresh",
        "import",
        "import-cloud",
        "install",
        "uninstall",
        "agent-upgrade",
        "agent-cloud-update",
        "cancel",
        "keep",
        "delete",
        "uploads",
    }
    assert {method for method, _ in routes} == {"GET", "POST"}
    read = _make_token(client, "read")
    deploy = _make_token(client, "deploy")
    for method, path in routes:
        url = path.replace("{", "").replace("}", "")
        assert client.request(method, url).status_code == 401, path
        bad = {"Authorization": "Bearer convoy_nope"}
        assert client.request(method, url, headers=bad).status_code == 401, path
        got = client.request(method, url, headers=read).status_code
        assert (got == 403) == (method != "GET"), (path, got)
        # Nothing by these names exists: refused for that, not for the token.
        got = client.request(method, url, headers=deploy).status_code
        assert got in (200, 404, 409, 422), (path, got)


def test_unknown_paths_do_not_reach_the_static_files(client: TestClient) -> None:
    client.cookies.clear()
    assert client.get("/api/v1/nope").status_code == 401
    assert client.get("/api/v1/%2e%2e/%2e%2e/index.html").status_code == 401


def test_a_token_opens_nothing_else(client: TestClient) -> None:
    headers = _make_token(client, "deploy")
    client.cookies.clear()
    for path in ("/api/environments", "/api/tokens", "/api/jobs", "/api/env/default/credentials"):
        assert client.get(path, headers=headers).status_code == 401, path


def test_without_authentication_there_are_no_tokens_and_no_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BASIC_AUTH_DISABLE", "1")
    monkeypatch.setenv("CONVOY_ALLOW_NO_AUTH", "1")
    with TestClient(create_app(_config(tmp_path))) as c:
        assert c.get("/api/environments").status_code == 200
        assert c.post("/api/tokens", json={"name": "x"}).status_code == 409
        assert c.get("/api/v1/hosts").status_code == 401


# -- reading -----------------------------------------------------------------------


def test_status_and_hosts(client: TestClient, checked: dict[str, str]) -> None:
    status = client.get("/api/v1/status", headers=checked).json()
    assert status["token"] == "test deploy" and status["scope"] == "deploy"
    hosts = {h["name"]: h for h in client.get("/api/v1/hosts", headers=checked).json()}
    assert hosts["fw-01"]["kind"] == "firewall"
    assert hosts["fw-01"]["ready"] == [READY]
    assert hosts["fw-01"]["problem"] is None
    assert "fw_stat" in hosts["fw-01"]["flight_checks"]
    assert hosts["mgmt-01"]["kind"] == "management"
    assert hosts["mgmt-01"]["checked_at"] is None
    assert client.get("/api/v1/hosts?environment=x", headers=checked).status_code == 404


def test_only_deployment_jobs_are_shown(client: TestClient, deploy: dict[str, str]) -> None:
    store = _store(client)
    other = store.list_jobs(kinds=["cred.add"])[0]
    assert client.get(f"/api/v1/jobs/{other.id}", headers=deploy).status_code == 404
    assert client.get(f"/api/v1/jobs/{other.id}/events", headers=deploy).status_code == 404
    assert client.post(f"/api/v1/jobs/{other.id}/cancel", headers=deploy).status_code == 404
    mine = JobRecord(kind="cpuse.install", target="fw-01", params={"package_id": READY})
    store.insert_job(mine)
    found = client.get("/api/v1/jobs", headers=deploy).json()
    assert [j["id"] for j in found] == [mine.id]
    assert found[0]["package"] == READY


# -- deploying ---------------------------------------------------------------------


def test_install_is_a_dry_run_unless_told_otherwise(
    client: TestClient, checked: dict[str, str], transport: FakeTransport
) -> None:
    resp = client.post(f"{FW}/install", headers=checked, json={"package": READY})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["dry_run"] and body["ok"] and body["package"] == READY and body["job"] is None
    assert transport.commands == []
    assert client.get("/api/v1/jobs", headers=checked).json() == []


def test_misspelt_dry_run_is_refused(client: TestClient, checked: dict[str, str]) -> None:
    resp = client.post(f"{FW}/install", headers=checked, json={"package": READY, "dryrun": False})
    assert resp.status_code == 422


def test_install_runs_as_the_token(client: TestClient, checked: dict[str, str]) -> None:
    body = {"package": READY, "dry_run": False, "flight_checks": ["fw_stat"]}
    resp = client.post(f"{FW}/install", headers=checked, json=body)
    assert resp.status_code == 202, resp.text
    job = resp.json()["job"]
    assert job["kind"] == "cpuse.install" and job["username"] == "api:test deploy"
    stored = _store(client).get_job(job["id"])
    assert stored.params["package_id"] == READY
    assert stored.params["flight_checks"] == ["fw_stat"]
    assert _wait(client, checked, job["id"])["finished"]
    assert client.get(f"/api/v1/jobs/{job['id']}/events", headers=checked).json()
    assert client.post(f"/api/v1/jobs/{job['id']}/cancel", headers=checked).status_code == 409


def test_install_of_what_is_not_there_is_refused(
    client: TestClient, checked: dict[str, str]
) -> None:
    body = {"package": "nope.tgz"}
    dry = client.post(f"{FW}/install", headers=checked, json=body)
    assert dry.status_code == 200 and not dry.json()["ok"]
    real = client.post(f"{FW}/install", headers=checked, json={**body, "dry_run": False})
    assert real.status_code == 409 and "nope.tgz" in real.json()["detail"]
    assert client.get("/api/v1/jobs", headers=checked).json() == []


def test_busy_host_is_refused_in_the_dry_run_too(
    client: TestClient, checked: dict[str, str]
) -> None:
    _store(client).insert_job(
        JobRecord(kind="cpuse.import", target="fw-01", status=JobStatus.RUNNING)
    )
    dry = client.post(f"{FW}/install", headers=checked, json={"package": READY}).json()
    assert not dry["ok"] and "already running" in dry["blockers"][0]


def test_cluster_peer_that_is_down_refuses(client: TestClient, checked: dict[str, str]) -> None:
    store = _store(client)
    store.set_firewall_cluster_name("default", "fw-01", "edge")
    store.upsert_firewall(
        FirewallRow(
            environment="default", name="fw-02", address="192.0.2.21", role="cluster_member"
        )
    )
    store.set_firewall_cluster_name("default", "fw-02", "Edge")
    store.upsert_server_state(
        ServerStateRow(
            environment="default", host="fw-02", checked_at=utcnow(), cluster_role="DOWN"
        )
    )
    body = {"package": READY, "dry_run": False}
    resp = client.post(f"{FW}/install", headers=checked, json=body)
    assert resp.status_code == 409 and "fw-02 is DOWN" in resp.json()["detail"]


def test_import_and_refresh(client: TestClient, deploy: dict[str, str]) -> None:
    _upload_package(client)
    packages = client.get("/api/v1/packages", headers=deploy).json()
    assert [(p["filename"], p["kind"]) for p in packages] == [("jhf.tgz", "archive")]
    missing = client.post(f"{FW}/import", headers=deploy, json={"package": "no.tgz"})
    assert missing.status_code == 404
    resp = client.post(f"{FW}/import", headers=deploy, json={"package": "jhf.tgz"})
    assert resp.status_code == 202, resp.text
    job = _wait(client, deploy, resp.json()["id"])
    assert job["status"] == "succeeded", job
    host = client.post(f"{FW}/refresh", headers=deploy).json()
    assert host["checked_at"] and host["ready"] == ["jhf.tgz"]


def test_environment_without_stored_credentials(client: TestClient) -> None:
    client.post("/api/environments/default/credential-storage", json={"enabled": False})
    headers = _make_token(client, "deploy")
    url = "/api/v1/environments/default/hosts/mgmt-01"
    [host] = [
        h for h in client.get("/api/v1/hosts", headers=headers).json() if h["name"] == "mgmt-01"
    ]
    assert "does not store credentials" in host["problem"]
    for what, body in (("refresh", None), ("import", {"package": "jhf.tgz"})):
        resp = client.post(f"{url}/{what}", headers=headers, json=body)
        assert resp.status_code >= 400 and "does not store credentials" in resp.json()["detail"]


# -- who asks ----------------------------------------------------------------------


def test_the_user_is_shown_with_the_token(client: TestClient, checked: dict[str, str]) -> None:
    body = {"package": READY, "dry_run": False, "user": "alice"}
    job = client.post(f"{FW}/install", headers=checked, json=body).json()["job"]
    assert job["username"] == "alice via test deploy"
    assert _store(client).get_job(job["id"]).username == "alice via test deploy"


def test_the_user_permits_nothing(client: TestClient, checked: dict[str, str]) -> None:
    """Also not the name of someone who may sign in to the UI."""
    read = _make_token(client, "read")
    body = {"package": READY, "user": "operator"}
    assert client.post(f"{FW}/install", headers=read, json=body).status_code == 403


@pytest.mark.parametrize("user", ["", "  ", "a\nb", "a\u202eb", "x" * 65])
def test_odd_user_names_are_refused(client: TestClient, checked: dict[str, str], user: str) -> None:
    body = {"package": READY, "user": user}
    assert client.post(f"{FW}/install", headers=checked, json=body).status_code == 422


def test_a_token_name_cannot_look_like_a_user_with_a_token(client: TestClient) -> None:
    assert client.post("/api/tokens", json={"name": "alice via majakka"}).status_code == 400


def test_cancel_says_who_asked(client: TestClient, checked: dict[str, str]) -> None:
    job = JobRecord(kind="cpuse.import", target="fw-01", status=JobStatus.RUNNING)
    _store(client).insert_job(job)
    url = f"/api/v1/jobs/{job.id}"
    resp = client.post(f"{url}/cancel", headers=checked, json={"user": "alice"})
    assert resp.status_code == 202 and resp.json()["cancel_requested"]
    [line] = client.get(f"{url}/events", headers=checked).json()
    assert line["message"] == "cancel requested by alice via test deploy"


# -- uninstall ---------------------------------------------------------------------


@pytest.fixture
def installed(client: TestClient, deploy: dict[str, str]) -> dict[str, str]:
    _store(client).upsert_server_state(
        ServerStateRow(environment="default", host="fw-01", checked_at=utcnow(), installed=[READY])
    )
    return deploy


def test_uninstall_is_a_dry_run_unless_told_otherwise(
    client: TestClient, installed: dict[str, str], transport: FakeTransport
) -> None:
    dry = client.post(f"{FW}/uninstall", headers=installed, json={"package": READY})
    assert dry.status_code == 200, dry.text
    assert dry.json()["ok"] and dry.json()["dry_run"] and dry.json()["job"] is None
    assert "earlier version" in dry.json()["warnings"][0]
    assert transport.commands == [] and _store(client).list_jobs(kinds=["cpuse.uninstall"]) == []
    body = {"package": READY, "dry_run": False}
    real = client.post(f"{FW}/uninstall", headers=installed, json=body)
    assert real.status_code == 202 and real.json()["job"]["kind"] == "cpuse.uninstall"


def test_uninstall_of_what_is_not_installed_is_refused(
    client: TestClient, checked: dict[str, str]
) -> None:
    """READY is imported on this host, and not installed."""
    body = {"package": READY, "dry_run": False}
    resp = client.post(f"{FW}/uninstall", headers=checked, json=body)
    assert resp.status_code == 409 and "is not installed" in resp.json()["blockers"][0]


def test_spark_has_no_uninstall_cloud_or_agent(client: TestClient, deploy: dict[str, str]) -> None:
    store = _store(client)
    store.upsert_firewall(
        FirewallRow(
            environment="default", name="sp-01", address="192.0.2.30", role="spark_firewall"
        )
    )
    client.app.state.env_manager.rebuild()  # type: ignore[attr-defined]
    client.post("/api/env/default/firewalls/sp-01/credential", json={"set": "primary"})
    url = "/api/v1/environments/default/hosts/sp-01"
    dry = client.post(f"{url}/uninstall", headers=deploy, json={"package": "x"}).json()
    assert not dry["ok"] and "Spark" in dry["blockers"][0]
    for what, body in (
        ("import-cloud", {"package": "x"}),
        ("agent-upgrade", {"package": "x"}),
        ("agent-cloud-update", None),
    ):
        resp = client.post(f"{url}/{what}", headers=deploy, json=body)
        assert resp.status_code == 400 and "Spark" in resp.json()["detail"], what


# -- cloud, Deployment Agent and packages --------------------------------------------


def test_cloud_import_and_agent_updates_start_their_jobs(
    client: TestClient, deploy: dict[str, str]
) -> None:
    agent = "DeploymentAgent_000002705_1.tgz"
    _upload_package(client, agent)
    for what, body, kind in (
        ("import-cloud", {"package": READY}, "cpuse.cloudimport"),
        ("agent-upgrade", {"package": agent}, "cpuse.daupgrade"),
        ("agent-cloud-update", {}, "cpuse.dacloud"),
    ):
        # Not run: the agent's own waits are minutes long.
        client.app.state.runner._handlers[kind] = _nothing  # type: ignore[attr-defined]
        resp = client.post(f"{FW}/{what}", headers=deploy, json={**body, "user": "alice"})
        assert resp.status_code == 202, resp.text
        job = resp.json()
        assert job["kind"] == kind and job["username"] == "alice via test deploy"
        assert job["package"] == body.get("package")
        _wait(client, deploy, job["id"])


async def _nothing(ctx: object) -> None:
    return None


def test_keep_and_delete_a_package(client: TestClient, deploy: dict[str, str]) -> None:
    _upload_package(client)
    url = "/api/v1/packages/jhf.tgz"
    job = client.post(f"{url}/keep", headers=deploy, json={"keep": True, "user": "alice"}).json()
    assert job["finished"] and job["status"] == "succeeded"
    assert job["package"] == "jhf.tgz" and job["host"] is None and job["environment"] is None
    assert job["username"] == "alice via test deploy"
    [package] = client.get("/api/v1/packages", headers=deploy).json()
    assert package["kept"] and package["expires_at"] is None
    client.post(f"{url}/keep", headers=deploy, json={"keep": False})
    [package] = client.get("/api/v1/packages", headers=deploy).json()
    assert not package["kept"] and package["expires_at"]
    assert client.post(f"{url}/keep", headers=deploy).status_code == 422

    assert client.post(f"{url}/delete", headers=deploy).json()["status"] == "succeeded"
    assert client.get("/api/v1/packages", headers=deploy).json() == []
    assert client.post(f"{url}/delete", headers=deploy).status_code == 404


def test_package_jobs_belong_to_no_host(client: TestClient, deploy: dict[str, str]) -> None:
    _upload_package(client)
    kinds = [j["kind"] for j in client.get("/api/v1/jobs", headers=deploy).json()]
    assert kinds == ["pkgs.upload"]
    assert client.get("/api/v1/jobs?environment=default", headers=deploy).json() == []


# -- request ids -------------------------------------------------------------------


def test_a_repeated_request_id_returns_the_job_that_is_there(
    client: TestClient, checked: dict[str, str]
) -> None:
    body = {"package": READY, "dry_run": False, "request_id": "r-1"}
    first = client.post(f"{FW}/install", headers=checked, json=body).json()["job"]
    again = client.post(f"{FW}/install", headers=checked, json=body)
    assert again.status_code == 202 and again.json()["ok"]
    assert again.json()["job"]["id"] == first["id"] and again.json()["package"] == READY
    _wait(client, checked, first["id"])
    late = client.post(f"{FW}/install", headers=checked, json=body)
    assert late.json()["job"]["id"] == first["id"] and late.json()["job"]["finished"]
    assert len(_store(client).list_jobs(kinds=["cpuse.install"])) == 1


def test_every_route_that_starts_a_job_takes_a_request_id(
    client: TestClient, checked: dict[str, str]
) -> None:
    agent = "DeploymentAgent_000002705_1.tgz"
    _upload_package(client)
    _upload_package(client, agent)
    store = _store(client)
    for kind in ("import", "cloudimport", "daupgrade", "dacloud", "uninstall"):
        client.app.state.runner._handlers[f"cpuse.{kind}"] = _nothing  # type: ignore[attr-defined]
    state = ServerStateRow(
        environment="default", host="fw-01", checked_at=utcnow(), installed=[READY]
    )
    store.upsert_server_state(state)
    for n, (url, body) in enumerate(
        [
            (f"{FW}/uninstall", {"package": READY, "dry_run": False}),
            (f"{FW}/import", {"package": "jhf.tgz"}),
            (f"{FW}/import-cloud", {"package": READY}),
            (f"{FW}/agent-upgrade", {"package": agent}),
            (f"{FW}/agent-cloud-update", {}),
            ("/api/v1/packages/jhf.tgz/keep", {"keep": True}),
            ("/api/v1/packages/jhf.tgz/delete", {}),
        ]
    ):
        jobs = []
        for _ in range(2):
            resp = client.post(url, headers=checked, json={**body, "request_id": f"r{n}"})
            assert resp.status_code in (200, 202), resp.text
            jobs.append(resp.json().get("job") or resp.json())
            _wait(client, checked, jobs[-1]["id"])
        assert jobs[0]["id"] == jobs[1]["id"], url


def test_a_request_id_stands_for_one_request(client: TestClient, checked: dict[str, str]) -> None:
    # The one after the first job would race with the state that is set below.
    client.app.state.state_refresh.schedule = lambda *_, **__: None  # type: ignore[attr-defined]
    body = {"package": READY, "dry_run": False, "request_id": "r-1"}
    first = client.post(f"{FW}/install", headers=checked, json=body).json()["job"]
    other = client.post(
        "/api/v1/environments/default/hosts/mgmt-01/install", headers=checked, json=body
    )
    assert other.status_code == 409 and "different request" in other.json()["detail"]
    _wait(client, checked, first["id"])
    # Another client may count its requests in the same way.
    theirs = _make_token(client, "deploy", name="other")
    state = ServerStateRow(
        environment="default", host="fw-01", checked_at=utcnow(), installable=[READY]
    )
    _store(client).upsert_server_state(state)
    second = client.post(f"{FW}/install", headers=theirs, json=body).json()["job"]
    assert second["id"] != first["id"]


def test_a_refused_request_does_not_use_up_its_id(
    client: TestClient, checked: dict[str, str]
) -> None:
    store = _store(client)
    busy = JobRecord(kind="cpuse.import", target="fw-01", status=JobStatus.RUNNING)
    store.insert_job(busy)
    body = {"package": READY, "dry_run": False, "request_id": "r-1"}
    assert client.post(f"{FW}/install", headers=checked, json=body).status_code == 409
    store.finish_job(busy.id, JobStatus.SUCCEEDED)
    assert client.post(f"{FW}/install", headers=checked, json=body).status_code == 202


def test_the_same_request_twice_at_once_starts_one_job(
    client: TestClient, checked: dict[str, str]
) -> None:
    client.app.state.runner._handlers["cpuse.install"] = _nothing  # type: ignore[attr-defined]
    body = {"package": READY, "dry_run": False, "request_id": "r-1"}
    with ThreadPoolExecutor(8) as pool:
        answers = list(
            pool.map(lambda _: client.post(f"{FW}/install", headers=checked, json=body), range(16))
        )
    assert {r.status_code for r in answers} == {202}
    assert len({r.json()["job"]["id"] for r in answers}) == 1
    assert len(_store(client).list_jobs(kinds=["cpuse.install"])) == 1


def test_a_request_id_goes_with_its_archived_job(
    client: TestClient, checked: dict[str, str]
) -> None:
    store = _store(client)
    key = RequestKey("majakka", "r-1", "f")
    job = JobRecord(kind="cpuse.install", target="fw-01")
    store.insert_job(job, key)
    with pytest.raises(RepeatedRequestError):
        store.insert_job(JobRecord(kind="cpuse.install", target="fw-01"), key)
    store.delete_job(job.id)
    assert store.find_requested_job(key) is None


# -- with the UI -------------------------------------------------------------------


def test_a_job_from_the_ui_and_one_from_the_api_conflict(
    client: TestClient, checked: dict[str, str]
) -> None:
    release = threading.Event()

    async def wait(ctx: object) -> None:
        await asyncio.to_thread(release.wait, 10)

    runner = client.app.state.runner  # type: ignore[attr-defined]
    runner._handlers["cpuse.install"] = wait
    # It looks at the host after each job, which could undo the state that is set below.
    client.app.state.state_refresh.after_job = lambda job_id: None  # type: ignore[attr-defined]
    ui = "/api/env/default/firewalls/fw-01/install"
    api_body = {"package": READY, "dry_run": False}
    ui_body = {"package_id": READY, "confirmed": True}
    try:
        from_ui = client.post(ui, json=ui_body)
        assert from_ui.status_code == 202, from_ui.text
        refused = client.post(f"{FW}/install", headers=checked, json=api_body)
        assert refused.status_code == 409 and "already" in refused.json()["detail"]
        assert refused.json()["blockers"]
        # The API sees the UI's job, and who started it.
        seen = client.get(f"/api/v1/jobs/{from_ui.json()['id']}", headers=checked).json()
        assert seen["username"] == "operator"
        release.set()
        _wait(client, checked, seen["id"])
        release.clear()

        _store(client).upsert_server_state(
            ServerStateRow(
                environment="default", host="fw-01", checked_at=utcnow(), installable=[READY]
            )
        )
        from_api = client.post(f"{FW}/install", headers=checked, json=api_body)
        assert from_api.status_code == 202, from_api.text
        refused = client.post(ui, json=ui_body)
        assert refused.status_code == 409 and "already" in refused.json()["detail"]
    finally:
        release.set()


def test_match_ready() -> None:
    shown = "R82.10 Jumbo Hotfix Accumulator Recommended Jumbo Take 40"
    file = "Check_Point_R82_10_jumbo_hf_main_Bundle_T40_FULL.tgz"
    assert match_ready(shown, [shown]) == shown
    assert match_ready(file, [shown, "other.tgz"]) == shown
    assert match_ready(file, ["other.tgz"]) is None
    assert match_ready("a.tgz", ["a_1.tgz", "xa_2.tgz"]) is None  # two fit: no guessing
