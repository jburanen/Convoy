"""The automation API: who gets in, and that it deploys as the UI would."""

from __future__ import annotations

import time
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from convoy.services.automation import match_ready
from convoy.store import FirewallRow, JobRecord, JobStatus, ServerStateRow, Store, utcnow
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
    assert len(routes) >= 9
    read = _make_token(client, "read")
    for method, path in routes:
        url = path.replace("{", "").replace("}", "")
        assert client.request(method, url).status_code == 401, path
        bad = {"Authorization": "Bearer convoy_nope"}
        assert client.request(method, url, headers=bad).status_code == 401, path
        got = client.request(method, url, headers=read).status_code
        assert (got == 403) == (method != "GET"), (path, got)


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
    assert client.post(f"/api/v1/jobs/{job['id']}/cancel", headers=checked).status_code == 404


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


def test_match_ready() -> None:
    shown = "R82.10 Jumbo Hotfix Accumulator Recommended Jumbo Take 40"
    file = "Check_Point_R82_10_jumbo_hf_main_Bundle_T40_FULL.tgz"
    assert match_ready(shown, [shown]) == shown
    assert match_ready(file, [shown, "other.tgz"]) == shown
    assert match_ready(file, ["other.tgz"]) is None
    assert match_ready("a.tgz", ["a_1.tgz", "xa_2.tgz"]) is None  # two fit: no guessing
