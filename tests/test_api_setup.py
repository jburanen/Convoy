"""Setting up Convoy through the automation API: who may, that nothing secret
comes out, and that nobody's change is lost."""

from __future__ import annotations

import asyncio
import shlex
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from passlib.hash import sha512_crypt

from convoy.credentials import MASTER_KEY_ENV, CredentialKind
from convoy.services.provisioning import generate_password
from convoy.store import FirewallRow, Store
from convoy.web.api_tokens import ApiTokenManager, TokenScope
from convoy.web.app import create_app

from .fakes import FakeTransport, make_factory
from .test_web_api import (
    AUTH_SETTINGS,
    _config,
    _fake_auth,
    _login,
    _put_set,
    client,
    transport,
)

__all__ = ["client", "transport"]  # fixtures

SETUP = "/api/v1/setup/environments"
HQ = f"{SETUP}/HQ"
# One for each secret that goes in, to look for in what comes out.
SECRETS = {
    "ssh_password": "marker-ssh-1",
    "expert_password": "marker-expert-2",
    "login_password": "marker-login-3",
    "account_password": "marker-account-4",
    "api_key": "marker-apikey-5",
}
MADE_KEY = "generated-key-xyz"  # by the transport, for connect-primary


class FakeManagement:
    """The Management API of a primary with one more server and one firewall."""

    def __init__(self, host: Any, **auth: Any) -> None:
        self.auth = auth

    def __enter__(self) -> FakeManagement:
        return self

    def __exit__(self, *_: object) -> None: ...

    def show_firewalls_and_servers(self, *, details_level: str = "") -> list[dict[str, Any]]:
        return [
            {
                "name": "fw-01",
                "type": "simple-gateway",
                "ipv4-address": "192.0.2.20",
                "network-security-blades": {"firewall": True},
            },
            {
                "name": "log-01",
                "type": "checkpoint-host",
                "ipv4-address": "192.0.2.11",
                "management-blades": {"logging-and-status": True},
            },
        ]

    def show_simple_clusters(self, *, details_level: str = "") -> list[dict[str, Any]]:
        return []

    def show_domains(self) -> list[dict[str, Any]]:
        return [{"name": "Lab"}]


@pytest.fixture
def empty(
    tmp_path: Path, transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TestClient]:
    """A new Convoy that nobody has signed in to."""
    monkeypatch.setenv(MASTER_KEY_ENV, "api test master key")
    config = _config(tmp_path)
    config.paths.inventory_path.unlink()
    app = create_app(
        config,
        client_factory=make_factory(transport),
        authenticator=_fake_auth(),
        auth_settings=AUTH_SETTINGS,
        mgmt_client_factory=FakeManagement,
    )
    with TestClient(app) as c:
        yield c


def _store(c: TestClient) -> Store:
    store: Store = c.app.state.store  # type: ignore[attr-defined]
    return store


def _token(c: TestClient, scope: TokenScope = TokenScope.MANAGE) -> dict[str, str]:
    """As `convoy token create` does it."""
    raw, _ = ApiTokenManager(_store(c)).create(
        f"test {scope}", scope, created_by="cli", expires_days=1
    )
    return {"Authorization": f"Bearer {raw}"}


class Api:
    def __init__(self, c: TestClient, headers: dict[str, str]) -> None:
        self.c, self.headers = c, headers
        self.said = ""  # everything it ever answered

    def get(self, path: str, status: int = 200) -> Any:
        return self._ask("GET", path, None, status)

    def post(self, path: str, status: int = 200, **body: Any) -> Any:
        return self._ask("POST", path, body, status)

    def _ask(self, method: str, path: str, body: Any, status: int) -> Any:
        resp = self.c.request(method, path, json=body, headers=self.headers)
        self.said += resp.text
        assert resp.status_code == status, (path, resp.status_code, resp.text)
        return resp.json()

    def done(self, path: str, status: int = 200, **body: Any) -> dict[str, Any]:
        """Post, and wait for a job that succeeds."""
        job = self.post(path, status, **body)
        deadline = time.monotonic() + 10
        while not job["finished"] and time.monotonic() < deadline:
            time.sleep(0.05)
            job = self.get(f"/api/v1/jobs/{job['id']}")
        self.get(f"/api/v1/jobs/{job['id']}/events")
        assert job["status"] == "succeeded", job["error"]
        found: dict[str, Any] = job
        return found

    def item(self, kind: str, name: str) -> dict[str, Any]:
        found: dict[str, Any] = next(i for i in self.get(HQ)[kind] if i["name"] == name)
        return found


@pytest.fixture
def api(empty: TestClient) -> Api:
    return Api(empty, _token(empty))


@pytest.fixture
def hq(api: Api) -> Api:
    """With an environment that stores credentials, and a credential set."""
    api.post(SETUP, 201, name="HQ", store_credentials=True)
    api.done(
        f"{HQ}/credential-sets",
        name="svc",
        ssh_username="svc-patch",
        ssh_password=SECRETS["ssh_password"],
        expert_password=SECRETS["expert_password"],
        default_if_none=True,
    )
    return api


def _add_firewall(api: Api, name: str = "fw-01", address: str = "192.0.2.20") -> dict[str, Any]:
    api.done(f"{HQ}/firewalls", name=name, address=address, role="firewall")
    return api.item("firewalls", name)


def _install_dry_run(api: Api, host: str) -> dict[str, Any]:
    at = f"/api/v1/environments/HQ/hosts/{host}"
    ready = api.post(f"{at}/refresh")["ready"]
    assert ready
    found: dict[str, Any] = api.post(f"{at}/install", package=ready[0])
    return found


# -- from nothing to a dry run -------------------------------------------------------


def test_an_empty_convoy_is_set_up_with_only_the_api(
    empty: TestClient, api: Api, transport: FakeTransport
) -> None:
    assert empty.cookies.get("convoy_session") is None
    assert api.get("/api/v1/hosts") == []
    made = api.post(SETUP, 201, name="HQ", type="sms", store_credentials=True, user="alice")
    assert made["type"] == "sms" and made["store_credentials"]

    api.done(
        f"{HQ}/bootstrap-server",
        202,
        address="192.0.2.10",
        login_username="admin",
        login_password=SECRETS["login_password"],
        account_username="svc-patch",
        account_password=SECRETS["account_password"],
        expert_password=SECRETS["expert_password"],
        credential_set="svc",
    )
    [credentials] = api.get(HQ)["credential_sets"]
    assert credentials["default"] and credentials["ssh_username"] == "svc-patch"
    job = api.done(
        f"{HQ}/connect-primary",
        202,
        name="mgmt-01",
        address="192.0.2.10",
        credential_set="svc",
        user="alice",
    )
    assert job["username"] == "alice via test manage"
    [credentials] = api.get(HQ)["credential_sets"]
    assert credentials["has_api_key"] and credentials["used_by"] == ["mgmt-01"]

    [found] = api.post(f"{HQ}/discover-firewalls")["found"]
    assert found["name"] == "fw-01" and not found["already_there"]
    api.done(f"{HQ}/firewalls", name=found["name"], address=found["address"], role=found["role"])
    found = api.post(f"{HQ}/discover")["found"]
    assert "log-01" in [f["name"] for f in found]

    plan = _install_dry_run(api, "fw-01")
    assert plan["dry_run"] and plan["ok"] and plan["blockers"] == [] and plan["job"] is None
    assert not any("installer install" in c for c in transport.commands)

    for secret in [*SECRETS.values(), MADE_KEY]:
        assert secret not in api.said
    stored = b"".join(p.read_bytes() for p in _store(empty).path.parent.glob("orch.db*"))
    for secret in [*SECRETS.values(), MADE_KEY]:
        assert secret.encode() not in stored


# -- the account of a bootstrap ------------------------------------------------------

LOGIN = {
    "address": "192.0.2.10",
    "login_username": "admin",
    "login_password": SECRETS["login_password"],
}
ACCOUNT = {"account_username": "svc-new", "account_password": SECRETS["account_password"]}
EXPERT = {"expert_password": SECRETS["expert_password"]}


def _sets(api: Api) -> list[str]:
    return [s["name"] for s in api.get(HQ)["credential_sets"]]


def test_a_bootstrap_stores_its_account(hq: Api, transport: FakeTransport) -> None:
    path = f"{HQ}/bootstrap-server"
    hq.done(path, 202, **LOGIN, **ACCOUNT)
    assert _sets(hq) == ["svc"]  # as before: not without the expert password
    first = hq.done(path, 202, **LOGIN, **ACCOUNT, **EXPERT, request_id="r1")
    made = hq.item("credential_sets", "svc-new")  # called like the account
    assert made["has_expert_password"] and made["ssh_auth"] == "password"
    assert not made["default"]  # there was one
    jobs = len(hq.get("/api/v1/jobs"))
    again = hq.post(path, 202, **LOGIN, **ACCOUNT, **EXPERT, request_id="r1")
    assert again["id"] == first["id"] and len(hq.get("/api/v1/jobs")) == jobs
    for secret in SECRETS.values():
        assert secret not in hq.said


def test_a_bootstrap_replaces_no_credential_set_unasked(hq: Api, transport: FakeTransport) -> None:
    path, same = f"{HQ}/bootstrap-server", {"credential_set": "svc"}
    before = hq.item("credential_sets", "svc")
    hq.post(path, 409, **LOGIN, **ACCOUNT, **EXPERT, **same)
    hq.post(path, 409, **LOGIN, **ACCOUNT, **EXPERT, **same, credential_revision="old")
    assert hq.item("credential_sets", "svc") == before and transport.commands == []
    now = {"credential_revision": before["revision"]}
    hq.done(path, 202, **LOGIN, **ACCOUNT, **EXPERT, **same, **now)
    assert hq.item("credential_sets", "svc")["ssh_username"] == "svc-new"


def test_what_cannot_start_stores_nothing(hq: Api) -> None:
    path = f"{HQ}/bootstrap-server"
    short = ACCOUNT | {"account_password": "short"}
    resp = hq.c.post(path, json=LOGIN | short | EXPERT, headers=hq.headers)
    assert 400 <= resp.status_code < 500 and "short" not in resp.text.replace("shorter", "")
    for wrong in (
        {"account_username": "svc-new"},  # nothing to store a generated password with
        {"account_password": "marker-alone"},
        {},
        ACCOUNT | {"credential_set": "x"},  # without the expert password
        EXPERT | {"credential_set": "svc"},
    ):
        hq.post(path, 422, **LOGIN, **wrong)
    assert _sets(hq) == ["svc"]


def test_a_password_is_generated_and_stays_in_convoy(hq: Api, transport: FakeTransport) -> None:
    path = f"{HQ}/bootstrap-server"
    hq.done(path, 202, **LOGIN, account_username="svc-new", **EXPERT)
    store, credentials = _store(hq.c), hq.c.app.state.credentials  # type: ignore[attr-defined]
    row = store.get_credential_set_by_name("HQ", "svc-new")
    assert row is not None
    bundle = credentials.get_set_bundle(row.id, "x")
    password = bundle[CredentialKind.SSH_PASSWORD].reveal()
    assert len(password) == 24 and password not in hq.said
    sent = next(c for c in transport.commands if "password-hash" in c)
    assert sha512_crypt.verify(password, shlex.split(shlex.split(sent)[-1])[-1])
    assert len({generate_password() for _ in range(50)}) == 50


def test_an_existing_account_is_taken_over_only_with_claim(
    hq: Api, transport: FakeTransport
) -> None:
    table = "admin 0 0 /home/admin\nsvc-new 0 100 /home/svc-new\nsvc-patch 0 100 /home/x\n"
    transport.responses = {"show users": table} | transport.responses
    path = f"{HQ}/bootstrap-server"
    for account, exists in (
        ({"account_username": "svc-new"}, True),
        ({"account_username": "svc-other"}, False),
        ({"credential_set": "svc"}, True),
    ):
        assert hq.post(f"{path}/check", **LOGIN, **account) == {"exists": exists}
    hq.post(f"{path}/check", 422, **LOGIN)
    hq.post(f"{path}/check", 404, **LOGIN, credential_set="nope")
    assert {c for c in transport.commands} == {"clish -c 'show users'"}
    job = hq.post(path, 202, **LOGIN, **ACCOUNT)
    with pytest.raises(AssertionError, match="already exists"):
        hq.done(path, 202, **LOGIN, **ACCOUNT, request_id="again")
    assert job["kind"] == "prov.bootstrap"
    hq.done(path, 202, **LOGIN, **ACCOUNT, claim=True)
    assert SECRETS["login_password"] not in hq.said


def test_an_environment_that_stores_nothing_refuses_to(hq: Api) -> None:
    hq.post(SETUP, 201, name="Lab")
    path = f"{SETUP}/Lab/bootstrap-server"
    job = hq.post(path, 202, **LOGIN, **ACCOUNT)
    assert job["kind"] == "prov.bootstrap"
    resp = hq.c.post(path, json=LOGIN | ACCOUNT | EXPERT, headers=hq.headers)
    assert 400 <= resp.status_code < 500 and "does not store" in resp.text


def test_the_account_of_a_stored_set(hq: Api, transport: FakeTransport) -> None:
    """For the servers that discovery finds: nobody has to enter its password again."""
    path = f"{HQ}/bootstrap-server"
    hq.done(path, 202, **LOGIN, credential_set="svc")
    assert any("svc-patch" in c and "password-hash" in c for c in transport.commands)
    assert SECRETS["ssh_password"] not in hq.said
    hq.post(path, 404, **LOGIN, credential_set="nope")
    hq.done(f"{HQ}/credential-sets", name="only-key", api_key=SECRETS["api_key"])
    resp = hq.c.post(path, json=LOGIN | {"credential_set": "only-key"}, headers=hq.headers)
    assert 400 <= resp.status_code < 500 and "password" in resp.text


# -- who may -------------------------------------------------------------------------


def _setup_routes(c: TestClient) -> list[tuple[str, str]]:
    _login(c)
    paths = c.get("/openapi.json").json()["paths"]
    c.cookies.clear()
    return [
        (m.upper(), p) for p, ops in paths.items() for m in ops if p.startswith("/api/v1/setup")
    ]


def test_every_setup_route_needs_the_scope_manage(empty: TestClient) -> None:
    routes = _setup_routes(empty)
    assert len(routes) == 25
    manage = _token(empty)
    others = [_token(empty, TokenScope.READ), _token(empty, TokenScope.DEPLOY)]
    for method, path in routes:
        url = path.replace("{", "").replace("}", "")
        assert empty.request(method, url).status_code == 401, path
        for headers in others:
            resp = empty.request(method, url, headers=headers)
            assert resp.status_code == 403, path
            assert "manage" in resp.json()["detail"]
        # Nothing by these names exists: refused for that, not for the token.
        got = empty.request(method, url, headers=manage).status_code
        assert got in (200, 404, 422), (path, got)


def test_a_session_does_not_open_the_setup(client: TestClient) -> None:
    assert client.get("/api/environments").status_code == 200
    assert client.get(SETUP).status_code == 401


def test_manage_can_do_what_deploy_can(hq: Api) -> None:
    assert hq.get("/api/v1/status")["scope"] == "manage"
    _add_firewall(hq)
    assert _install_dry_run(hq, "fw-01")["ok"]


def test_scopes_include_those_below() -> None:
    read, deploy, manage = TokenScope
    assert [s.allows(deploy) for s in (read, deploy, manage)] == [False, True, True]
    assert [s.allows(manage) for s in (read, deploy, manage)] == [False, False, True]


def test_setup_jobs_are_only_shown_to_manage(hq: Api) -> None:
    [job] = hq.get("/api/v1/jobs")
    assert job["kind"] == "cred.add" and job["credential_set"] == "svc" and job["host"] is None
    deploy = Api(hq.c, _token(hq.c, TokenScope.DEPLOY))
    assert deploy.get("/api/v1/jobs") == []
    deploy.get(f"/api/v1/jobs/{job['id']}", 404)
    deploy.get(f"/api/v1/jobs/{job['id']}/events", 404)
    deploy.post(f"/api/v1/jobs/{job['id']}/cancel", 404)
    hq.post(f"/api/v1/jobs/{job['id']}/cancel", 409)  # finished


# -- secrets -------------------------------------------------------------------------


def test_what_is_refused_does_not_repeat_the_secrets(hq: Api) -> None:
    marker = "marker-typo"
    hq.post(f"{HQ}/credential-sets", 422, name="x", ssh_pasword=marker)
    hq.post(f"{HQ}/credential-sets", 422, name="x", api_key={"nested": marker})
    hq.post(f"{HQ}/smart1cloud", 422, api_key=marker)
    # A key pasted in two fields, which put_set refuses.
    job = hq.post(
        f"{HQ}/credential-sets",
        name="x",
        ssh_username="u",
        ssh_password=marker,
        ssh_private_key=marker,
        expert_password=marker,
    )
    assert job["status"] == "failed"
    assert marker not in hq.said


def test_a_secret_that_is_left_out_stays(hq: Api) -> None:
    now = hq.item("credential_sets", "svc")
    hq.done(
        f"{HQ}/credential-sets", name="svc", revision=now["revision"], api_key=SECRETS["api_key"]
    )
    after = hq.item("credential_sets", "svc")
    assert after["ssh_auth"] == "password" and after["has_expert_password"]
    assert after["has_api_key"] and not now["has_api_key"]
    assert SECRETS["api_key"] not in hq.said


def test_the_key_of_connect_primary_is_not_kept_for_the_ui(
    hq: Api, transport: FakeTransport
) -> None:
    job = hq.done(
        f"{HQ}/connect-primary", 202, name="m", address="192.0.2.10", credential_set="svc"
    )
    assert hq.c.app.state.primary_connect.reveal_api_key(job["id"]) is None  # type: ignore[attr-defined]


def test_without_stored_credentials_it_can_be_managed_but_not_deployed_to(api: Api) -> None:
    api.post(SETUP, 201, name="HQ")
    _add_firewall(api)
    [host] = api.get("/api/v1/hosts")
    assert "does not store credentials" in host["problem"]
    secret = {"ssh_username": "u", "ssh_password": "p", "expert_password": "e"}
    api.post(f"{HQ}/credential-sets", 409, name="svc", **secret)
    api.post(f"{HQ}/connect-primary", 409, name="m", address="192.0.2.10", credential_set="svc")
    assert api.get(HQ)["credential_sets"] == []


# -- changes that cross --------------------------------------------------------------


def _changes(api: Api) -> dict[str, tuple[str, dict[str, Any], str]]:
    """Every change that takes a revision: its path, the rest of its body, and
    the kind of item it is of."""
    return {
        "rename": (f"{HQ}/rename", {"name": "HQ2"}, "environment"),
        "type": (f"{HQ}/type", {"type": "mds"}, "environment"),
        "storage": (f"{HQ}/credential-storage", {"enabled": False}, "environment"),
        "delete": (f"{HQ}/delete", {}, "environment"),
        "server": (f"{HQ}/servers", {"name": "log-01", "address": "192.0.2.99"}, "servers"),
        "server delete": (f"{HQ}/servers/log-01/delete", {}, "servers"),
        "firewall": (f"{HQ}/firewalls", {"name": "fw-01", "address": "192.0.2.99"}, "firewalls"),
        "firewall delete": (f"{HQ}/firewalls/fw-01/delete", {}, "firewalls"),
        "host key": (f"{HQ}/hosts/fw-01/accept-host-key", {"confirmed": True}, "firewalls"),
        "set": (f"{HQ}/credential-sets", {"name": "svc", "api_key": "x"}, "credential_sets"),
        "set default": (f"{HQ}/credential-sets/svc/default", {}, "credential_sets"),
        "set delete": (f"{HQ}/credential-sets/svc/delete", {}, "credential_sets"),
    }


CHANGES = [*_changes(None)]  # type: ignore[arg-type]


@pytest.mark.parametrize("change", CHANGES)
def test_a_change_of_something_that_was_changed_meanwhile_is_refused(hq: Api, change: str) -> None:
    hq.done(f"{HQ}/servers", name="log-01", address="192.0.2.11", role="log_server")
    _add_firewall(hq)
    path, body, kind = _changes(hq)[change]
    read = hq.get(HQ)
    revision = (read[kind] if kind == "environment" else read[kind][0])["revision"]
    # In between, someone changes it in Convoy's own UI.
    _login(hq.c)
    ui = "/api/environments/HQ"
    if kind == "environment":
        hq.c.post(f"{ui}/skip-verify-default", json={"skip_verify_by_default": True})
    elif kind == "credential_sets":
        _put_set(hq.c, "HQ", "svc", ssh_username="someone-else")
    else:
        item = read[kind][0]
        theirs = {k: item[k] for k in ("name", "address", "role")} | {"ssh_port": 2222}
        assert hq.c.post(f"{ui}/{kind}", json=theirs).json()["status"] == "succeeded"
    hq.c.cookies.clear()

    before = hq.get(HQ)
    assert "since you read it" in hq.post(path, 409, **body, revision=revision)["detail"]
    assert hq.get(HQ) == before
    # Without one, it is taken for a new item where there can be one.
    hq.post(path, 409 if change in ("server", "firewall", "set") else 422, **body)
    assert hq.get(HQ) == before
    now = (before[kind] if kind == "environment" else before[kind][0])["revision"]
    hq.post(path, **body, revision=now)


def test_connecting_needs_the_revision_of_a_server_that_is_there(hq: Api) -> None:
    body = {"name": "m", "address": "192.0.2.10", "credential_set": "svc"}
    hq.done(f"{HQ}/connect-primary", 202, **body)
    hq.post(f"{HQ}/connect-primary", 409, **body)
    hq.done(f"{HQ}/connect-primary", 202, **body, revision=hq.item("servers", "m")["revision"])


def test_an_environment_is_not_deleted_with_a_host_that_came_later(hq: Api) -> None:
    revision = hq.get(HQ)["environment"]["revision"]
    _add_firewall(hq)
    hq.post(f"{HQ}/delete", 409, revision=revision)


def test_one_of_two_changes_at_once_is_refused(hq: Api) -> None:
    revision = _add_firewall(hq)["revision"]
    start = threading.Barrier(8)

    def change(port: int) -> int:
        start.wait()
        body = {"name": "fw-01", "ssh_port": port, "revision": revision}
        return hq.c.post(f"{HQ}/firewalls", json=body, headers=hq.headers).status_code

    with ThreadPoolExecutor(8) as pool:
        got = sorted(pool.map(change, range(2001, 2009)))
    assert got == [200] + [409] * 7


# -- Convoy's own pages ----------------------------------------------------------------


def test_the_ui_gets_revisions_and_is_refused_too(client: TestClient) -> None:
    env = "/api/environments/default"
    store = _store(client)
    store.upsert_firewall(
        FirewallRow(environment="default", name="fw-9", address="192.0.2.29", role="firewall")
    )
    client.post(f"{env}/credential-storage", json={"enabled": True})
    _put_set(client)
    old = "0" * 20

    def refused(method: str, path: str, **body: Any) -> None:
        params = {"revision": old} if method == "DELETE" or path.endswith("/default") else None
        resp = client.request(
            method, path, params=params, json=None if params else body | {"revision": old}
        )
        assert resp.status_code == 409, (path, resp.text)

    [fw] = client.get(f"{env}/firewalls").json()
    [server] = client.get(f"{env}/servers").json()
    [environment] = client.get("/api/environments").json()
    [login] = client.get("/api/env/default/credentials").json()
    assert all(i["revision"] for i in (fw, server, environment, login))

    refused("POST", f"{env}/rename", name="x")
    refused("POST", f"{env}/type", is_mds=True, api_only=False)
    refused("POST", f"{env}/credential-storage", enabled=False)
    refused("POST", f"{env}/skip-verify-default", skip_verify_by_default=True)
    refused("DELETE", env)
    refused("POST", f"{env}/servers", name="mgmt-01", address="192.0.2.1")
    refused("DELETE", f"{env}/servers/mgmt-01")
    refused("POST", f"{env}/firewalls", name="fw-9", address="192.0.2.1")
    refused("DELETE", f"{env}/firewalls/fw-9")
    refused("POST", "/api/env/default/firewalls/fw-9/cluster-name", cluster_name="c")
    refused("POST", "/api/env/default/firewalls/fw-9/mds-domain", mds_domain="d")
    refused("PUT", "/api/env/default/credentials", name="primary", api_key="k")
    refused("POST", "/api/env/default/credentials/primary/default")
    refused("DELETE", "/api/env/default/credentials/primary")
    refused("POST", f"{env}/connect-primary", name="mgmt-01", address="192.0.2.10")

    # null: it must be new.
    body = {"name": "fw-9", "address": "192.0.2.1", "revision": None}
    assert client.post(f"{env}/firewalls", json=body).status_code == 409
    body |= {"revision": fw["revision"]}
    assert client.post(f"{env}/firewalls", json=body).json()["status"] == "succeeded"


# -- details ---------------------------------------------------------------------------


def test_what_is_left_out_of_a_change_stays(hq: Api) -> None:
    hq.done(
        f"{HQ}/firewalls",
        name="fw-01",
        address="192.0.2.20",
        role="cluster_member",
        notes="rack 4",
        cluster_name="edge",
        mds_domain="Lab",
        tags=["prod"],
    )
    fw = hq.item("firewalls", "fw-01")
    assert fw["credential_set"] == "svc"  # the default
    hq.done(f"{HQ}/firewalls", name="fw-01", ssh_port=2222, revision=fw["revision"])
    after = hq.item("firewalls", "fw-01")
    assert after == fw | {"ssh_port": 2222, "revision": after["revision"]}
    hq.done(
        f"{HQ}/firewalls",
        name="fw-01",
        revision=after["revision"],
        credential_set=None,
        cluster_name=None,
        tags=[],
    )
    after = hq.item("firewalls", "fw-01")
    assert (after["credential_set"], after["cluster_name"], after["tags"]) == (None, None, [])
    assert after["notes"] == "rack 4" and after["mds_domain"] == "Lab"


def test_a_new_host_needs_an_address_and_a_role(hq: Api) -> None:
    hq.post(f"{HQ}/servers", 400, name="m")


def test_renaming_keeps_everything(hq: Api) -> None:
    _add_firewall(hq)
    before = hq.get(HQ)
    hq.post(f"{HQ}/rename", name="Lab", revision=before["environment"]["revision"])
    after = hq.get(f"{SETUP}/Lab")
    assert [f["name"] for f in after["firewalls"]] == ["fw-01"]
    assert after["credential_sets"][0]["used_by"] == ["fw-01"]
    hq.get(HQ, 404)


def test_smart1cloud(api: Api) -> None:
    api.post(SETUP, 201, name="HQ", type="smart1cloud", store_credentials=True)
    body = {"maas_prefix": "tenant", "tenant_uuid": "abc-123", "api_key": SECRETS["api_key"]}
    api.done(f"{HQ}/smart1cloud", **body)
    view = api.get(HQ)
    assert view["smart1cloud"]["has_api_key"] and view["smart1cloud"]["server"] == "smart-1-cloud"
    api.post(f"{HQ}/smart1cloud", 409, **body)
    [server] = view["servers"]
    api.done(f"{HQ}/smart1cloud", **body, revision=server["revision"])
    [server] = api.get(HQ)["servers"]
    # It would lose its tenant.
    change = {"name": server["name"], "address": "192.0.2.1", "revision": server["revision"]}
    api.post(f"{HQ}/servers", 400, **change)
    assert SECRETS["api_key"] not in api.said


def test_what_is_risky_needs_to_be_confirmed(hq: Api) -> None:
    revision = _add_firewall(hq)["revision"]
    key = f"{HQ}/hosts/fw-01/accept-host-key"
    hq.post(key, 422, revision=revision)
    hq.post(key, 422, revision=revision, confirmed=False)
    assert hq.post(key, revision=revision, confirmed=True)["cleared"] is False
    hq.post(f"{HQ}/firewalls/fw-01/bootstrap", 422)
    hq.post(f"{HQ}/api-access/repair", 422)


def test_a_repeated_request_changes_nothing_twice(hq: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    """Also though its revision is no longer the one of the item."""

    async def nothing(ctx: object) -> None:
        await asyncio.sleep(0)

    handlers = hq.c.app.state.runner._handlers  # type: ignore[attr-defined]
    for kind in ("prov.bootstrap", "prov.connect", "prov.apirepair", "cred.bootstrap"):
        monkeypatch.setitem(handlers, kind, nothing)
    bootstrap = {
        "address": "192.0.2.10",
        "login_username": "admin",
        "login_password": "marker-repeat",
        "account_username": "svc-patch",
        "account_password": "marker-repeat",
    }
    connect = {"name": "m", "address": "192.0.2.10", "credential_set": "svc"}
    yes = {"confirmed": True}
    steps: list[tuple[str, dict[str, Any], str | None]] = [
        (f"{HQ}/bootstrap-server", bootstrap, None),
        (f"{HQ}/connect-primary", connect, None),
        (f"{HQ}/api-access/repair", yes, None),
        (f"{HQ}/firewalls", {"name": "fw-01", "address": "192.0.2.20", "role": "firewall"}, None),
        (f"{HQ}/firewalls/fw-01/bootstrap", yes, None),
        (f"{HQ}/servers", {"name": "s", "address": "192.0.2.12", "role": "log_server"}, None),
        (f"{HQ}/servers/s/delete", {}, "servers"),
        (f"{HQ}/firewalls/fw-01/delete", {}, "firewalls"),
        (f"{HQ}/credential-sets", {"name": "two", "api_key": "k"}, None),
        (f"{HQ}/credential-sets/two/delete", {}, "credential_sets"),
    ]
    for n, (path, body, kind) in enumerate(steps):
        if kind:
            name = path.split("/")[-2]
            body = body | {"revision": hq.item(kind, name)["revision"]}
        status = 202 if path.endswith(("-server", "-primary", "repair", "bootstrap")) else 200
        first = hq.done(path, status, **body, request_id=f"r{n}")
        jobs = len(hq.get("/api/v1/jobs"))
        again = hq.post(path, status, **body, request_id=f"r{n}")
        assert again["id"] == first["id"], path
        assert len(hq.get("/api/v1/jobs")) == jobs
    stored = _store(hq.c)
    with stored._connect() as conn:
        prints = [r["fingerprint"] for r in conn.execute("SELECT fingerprint FROM job_requests")]
    assert len(prints) == len(steps) and not any("marker" in p for p in prints)


def test_domains_and_discovery_in_a_multi_domain_environment(hq: Api) -> None:
    hq.post(f"{HQ}/type", type="mds", revision=hq.get(HQ)["environment"]["revision"])
    hq.done(f"{HQ}/connect-primary", 202, name="m", address="192.0.2.10", credential_set="svc")
    assert hq.item("servers", "m")["role"] == "primary_mds"
    assert hq.get(f"{HQ}/domains")["domains"] == ["Lab"]
    assert hq.post(f"{HQ}/discover-firewalls")["warnings"]
    [found] = hq.post(f"{HQ}/discover-firewalls", domain="Lab")["found"]
    assert found["mds_domain"] == "Lab"
